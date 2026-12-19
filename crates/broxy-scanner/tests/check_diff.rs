use broxy_scanner::{
    FindingKind, PrivacyMode, ScannerEngine, check_commit_message, check_diff, check_text,
    parse_unified_diff,
};
use proptest::prelude::*;

#[test]
fn diff_catches_multiline_split_secrets_without_flagging_untouched_history() {
    let engine = ScannerEngine::new().expect("scanner engine");

    let historical_only = concat!(
        "diff --git a/a.rs b/a.rs\n",
        "--- a/a.rs\n",
        "+++ b/a.rs\n",
        "@@ -10,3 +10,4 @@\n",
        " const OLD: &str = \"ghp_1234567890abcdefghijklmnopqrstuvwx\";\n",
        " fn ok() {\n",
        "+    println!(\"hello\");\n",
        " }\n",
    );
    let rep = check_diff(&engine, historical_only.as_bytes(), PrivacyMode::Off);
    assert!(rep.is_clean(), "untouched context must not fire: {rep:?}");

    let split_pem = concat!(
        "diff --git a/key.pem b/key.pem\n",
        "--- a/key.pem\n",
        "+++ b/key.pem\n",
        "@@ -1,2 +1,4 @@\n",
        " -----BEGIN RSA PRIVATE KEY-----\n",
        "+MIIEpAIBAAKCAQEAt1234567890abcdef\n",
        "+-----END RSA PRIVATE KEY-----\n",
    );
    let rep_pem = check_diff(&engine, split_pem.as_bytes(), PrivacyMode::Off);
    assert_eq!(rep_pem.findings.len(), 1);
    assert_eq!(rep_pem.findings[0].kind, FindingKind::Pem);
    assert_eq!(rep_pem.findings[0].path.as_deref(), Some("key.pem"));
    assert_eq!(rep_pem.findings[0].line, 2);

    let split_json = concat!(
        "diff --git a/cfg.json b/cfg.json\n",
        "--- a/cfg.json\n",
        "+++ b/cfg.json\n",
        "@@ -1,3 +1,4 @@\n",
        " {\n",
        "   \"api_secret\":\n",
        "+    \"MySuperSecretValue12345\"\n",
        " }\n",
    );
    let rep_json = check_diff(&engine, split_json.as_bytes(), PrivacyMode::Off);
    assert_eq!(rep_json.findings.len(), 1);
    assert_eq!(rep_json.findings[0].kind, FindingKind::Secret);
    assert_eq!(rep_json.findings[0].line, 3);
}

#[test]
fn suppresses_rust_code_expressions_while_catching_real_secrets_and_handles() {
    let engine = ScannerEngine::new().expect("scanner engine");

    let clean_rust = concat!(
        "let token = op.map_or(\"\", |n| node_text(n, src));\n",
        "let passwd = String::from_utf8(entry.stdout)?;\n",
        "let secret = format!(\"{a}\");\n",
        "match kind { Token::Bearer | Token::EscapedDouble => {}, }\n",
        "struct Record { ip: Option<IpAddr>, host: Option<String> }\n",
        "const OID: &str = \"2.5.29.14\";\n",
        "const LOOPBACK: &str = \"127.0.0.1\";\n",
        "const CHECKSUM: &str = \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\";\n",
    );
    assert!(check_text(&engine, clean_rust, Some("src/lib.rs"), PrivacyMode::Off).is_clean());
    assert!(
        check_text(&engine, clean_rust, Some("src/lib.rs"), PrivacyMode::PublicRepo).is_clean()
    );

    let leaks = concat!(
        "const K: &str = \"sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456\";\n",
        "DATABASE_URL=postgres://admin:S3cr3tP4ssword!@db.example.com:5432/prod\n",
        "password = \"CorrectHorseBattery99!\"\n",
        "API_TOKEN=live_secret_token_987654321\n",
        "let leaked = \"{{ref:sec_a1b2c3d4}}\";\n",
        "let leaked_env = \"{{ref:env_1234}}\";\n",
    );
    let rep = check_text(&engine, leaks, Some("src/bad.rs"), PrivacyMode::Off);
    let kinds: Vec<FindingKind> = rep.findings.iter().map(|f| f.kind).collect();
    assert!(kinds.contains(&FindingKind::Secret));
    assert!(kinds.contains(&FindingKind::BroxyHandle));
    assert_eq!(rep.findings.len(), 6, "expected all 6 lines flagged: {rep:?}");
}

#[test]
fn privacy_mode_flags_paths_private_ips_and_internal_hosts_only_when_enabled() {
    let engine = ScannerEngine::new().expect("scanner engine");
    let text = concat!(
        "let cfg = \"/home/alice/.config/app.toml\";\n",
        "let peer = \"10.42.0.17:8080\";\n",
        "let host = \"db-prod.tailnet-abc.ts.net\";\n",
    );
    assert!(check_text(&engine, text, Some("cfg.rs"), PrivacyMode::Off).is_clean());

    let rep = check_text(&engine, text, Some("cfg.rs"), PrivacyMode::PublicRepo);
    let kinds: Vec<FindingKind> = rep.findings.iter().map(|f| f.kind).collect();
    assert!(kinds.contains(&FindingKind::PrivacyPath), "{rep:?}");
    assert!(kinds.contains(&FindingKind::PrivacyIp), "{rep:?}");
    assert!(kinds.contains(&FindingKind::PrivacyHost), "{rep:?}");
}

#[test]
fn diff_skips_binary_patches_and_handles_invalid_utf8_without_panicking() {
    let engine = ScannerEngine::new().expect("scanner engine");
    let mut raw = b"diff --git a/img.png b/img.png\nBinary files a/img.png and b/img.png differ\n"
        .to_vec();
    raw.extend_from_slice(
        b"diff --git a/bin.dat b/bin.dat\nGIT binary patch\nliteral 10\nsk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456\n",
    );
    raw.extend_from_slice(
        b"diff --git a/text.rs b/text.rs\n--- a/text.rs\n+++ b/text.rs\n@@ -1,1 +1,2 @@\n ok\n+\xff\xfe ghp_1234567890abcdefghijklmnopqrstuvwx\n",
    );
    let parsed = parse_unified_diff(&raw);
    assert_eq!(parsed.skipped_binaries, 2);
    assert_eq!(parsed.hunks.len(), 1);
    let rep = check_diff(&engine, &raw, PrivacyMode::Off);
    assert_eq!(rep.skipped_binaries, 2);
    assert_eq!(rep.findings.len(), 1);
    assert_eq!(rep.findings[0].path.as_deref(), Some("text.rs"));
    assert_eq!(rep.findings[0].line, 2);
}

#[test]
fn added_line_starting_with_double_plus_cannot_spoof_header_or_disclose_secret_as_path() {
    let engine = ScannerEngine::new().expect("scanner engine");
    let fake_val = concat!("sk-", "proj-SpoofedHeaderSecretValue123456");
    let fake_gh = concat!("gh", "p_1234567890abcdefghijklmnopqrstuvwx");
    // File adds `++ sk-proj-...`, which unified diff renders as `+++ sk-proj-...` inside a hunk!
    let spoof = format!(
        "diff --git a/doc.txt b/doc.txt\n--- a/doc.txt\n+++ b/doc.txt\n@@ -1,1 +1,3 @@\n ok\n+++ {fake_val}\n+const X = \"{fake_gh}\";\n"
    );
    let rep = check_diff(&engine, spoof.as_bytes(), PrivacyMode::Off);
    assert_eq!(rep.findings.len(), 2, "both added lines must be detected: {rep:?}");
    for finding in &rep.findings {
        assert_eq!(finding.path.as_deref(), Some("doc.txt"));
        assert!(!format!("{finding:?}").contains(fake_val));
    }
}

#[test]
fn multilanguage_yaml_dotenv_ts_python_precision_and_recall() {
    let engine = ScannerEngine::new().expect("scanner engine");
    let true_leaks = [
        concat!("database:\n  pass", "word: CorrectHorseBattery99!\n"),
        concat!("database:\n  pass", "word:    CorrectHorseBattery99!\n"),
        concat!("service:\n  api_", "key: prod_live_9876543210abc\n"),
        concat!("  DATABASE_URL: postgres://admin:", "P4ssw0rd!@db:5432/app\n"),
        concat!("DB_PASS", "WORD=SuperSecret99!\n"),
        concat!("DB_PASS", "WORD = SuperSecret99!\n"),
        concat!("pass", "word = \"$2b$12$abcdefghijklmnopqrstuv1234567890\"\n"),
        concat!("pass", "word = \"[Secr3tKey99!]\"\n"),
        concat!(
            "<img src=\"data:image/png;base64,AAAA==\"> const k=\"",
            "sk-",
            "proj-AfterMediaUriSecret1234567890\";\n"
        ),
        concat!("API_SEC", "RET = \"py_secret_987654321\"\n"),
        concat!("const cfg = { api_", "key: \"ts_secret_987654321\" };\n"),
        concat!("export AUTH_TOK", "EN=sh_live_token_987654\n"),
    ];
    for sample in true_leaks {
        assert!(
            !check_text(&engine, sample, Some("cfg"), PrivacyMode::Off).is_clean(),
            "missed real leak: {sample}"
        );
    }

    let clean_samples = [
        "env:\n  token: ${{ secrets.GITHUB_TOKEN }}\n  password: ${DB_PASS}\n",
        "auth:\n  password: {{ .Values.password }}\n",
        "interface Auth { token: string; api_key?: Optional<string>; }\n",
        "struct Auth { token: Option<String>, secret: Vec<u8>, passwd: Result<String, Err> }\n",
        "def f(token: Optional[str] = None, password: str = \"\") -> None:\n    pass\n",
        "auth:\n  password: changeme\n  api_key: placeholder\n",
        "site.confirm({ publicationId: row.id, token: letter.recipientToken, expectedToken: lib.current.token });\n",
        "const intent = { basisToken: basis?.afterToken ?? null, token: tokenSha256 };\n",
        "OKX_API_KEY=<owner value>\npin=$opt/grid-v2/transport.sha256\n",
        "<img src=\"data:image/jpeg;base64,/9j/4AAQsk-proj-RandomBase64ImageBytes1234567890ABCDEF==\">\n",
    ];
    for sample in clean_samples {
        let rep = check_text(&engine, sample, Some("clean"), PrivacyMode::Off);
        assert!(rep.is_clean(), "false positive on clean sample {sample:?}: {rep:?}");
    }
}

#[test]
fn commit_message_check_scans_above_scissor_verbatim_and_ignores_below() {
    let engine = ScannerEngine::new().expect("scanner engine");
    let clean_msg = concat!(
        "feat: tighten checks\n",
        "# Changes to be committed:\n",
        "#\tmodified: src/lib.rs\n",
        "# ------------------------ >8 ------------------------\n",
        "+const K = \"sk-proj-BelowScissor1234567890ABCDEF\";\n",
    );
    assert!(check_commit_message(&engine, clean_msg, PrivacyMode::Off).is_clean());

    let hash_val_msg = concat!("# ", "sk-", "proj-VerbatimHashSecret1234567890\n");
    let rep_hash = check_commit_message(&engine, hash_val_msg, PrivacyMode::Off);
    assert_eq!(rep_hash.findings.len(), 1);
    assert_eq!(rep_hash.findings[0].line, 1);

    let leaky_msg = "fix: auth\n\nused sk-proj-RealSecretValue9876543210ABCDEF in prod\n";
    let rep = check_commit_message(&engine, leaky_msg, PrivacyMode::Off);
    assert_eq!(rep.findings.len(), 1);
    assert_eq!(rep.findings[0].path.as_deref(), Some("COMMIT_EDITMSG"));
    assert_eq!(rep.findings[0].line, 3);
    assert_eq!(rep.findings[0].kind, FindingKind::Secret);
}

proptest! {
    #[test]
    fn unified_diff_parser_never_panics_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..1024)) {
        let parsed = parse_unified_diff(&bytes);
        for hunk in &parsed.hunks {
            for added in &hunk.added_lines {
                prop_assert!(added.range.start <= added.range.end);
                prop_assert!(added.range.end <= hunk.post_text.len());
                prop_assert!(added.file_line >= 1);
                prop_assert!(added.hunk_line >= 1);
            }
        }
    }
}
