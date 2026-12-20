use broxy_scanner::{ScanPolicy, ScannerEngine, StreamScanner, redact_text};
use broxy_vault::{RefKind, SessionSalt, Vault, VaultConfig};
use proptest::prelude::*;
use std::sync::OnceLock;

const SRI: &str = "sha256-LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=";
const OPAQUE: &str = "Zp2wAa9mFh7rVk4uSc6jYt0eNg8lBx";
const STRIPE: &str = concat!("sk_live_", "0123456789abcdefghijklmnop");
const AWS: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const SVG: &str = "PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciLz4=";

fn engine() -> &'static ScannerEngine {
    static ENGINE: OnceLock<ScannerEngine> = OnceLock::new();
    ENGINE.get_or_init(|| ScannerEngine::new().expect("compile scanner"))
}

fn vault() -> Vault {
    Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([7; 32]))
}

// Each fixture specifies its exact public bytes and its exact stored intervals. Surround it
// with other input so one-byte pushes also exercise real commits before EOF.
fn verify(parts: &[(&str, Option<RefKind>)], pad: usize) -> Result<(), TestCaseError> {
    let mut input = " ".repeat(pad);
    let mut expected = input.clone();
    let mut oracle = vault();
    for &(raw, kind) in parts {
        input.push_str(raw);
        if let Some(kind) = kind {
            expected.push_str(oracle.put(kind, raw.as_bytes(), 1)?.as_str());
        } else {
            expected.push_str(raw);
        }
    }
    let suffix = " public\n".repeat(45);
    input.push_str(&suffix);
    expected.push_str(&suffix);
    let policy = ScanPolicy::default();
    let batch = redact_text(engine(), &policy, &mut vault(), &input, 1)?;
    prop_assert_eq!(&batch, &expected, "batch output for {:?}", parts);
    let mut streamed = String::new();
    let mut storage = vault();
    let mut store = |kind, raw: &[u8]| storage.put(kind, raw, 1);
    let mut scanner = StreamScanner::new();
    for byte in input.as_bytes().chunks(1) {
        streamed.push_str(&scanner.push_bytes(byte, engine(), &policy, &mut store)?);
    }
    streamed.push_str(&scanner.flush(engine(), &policy, &mut store)?);
    prop_assert_eq!(streamed, expected, "one-byte output for {:?}", parts);
    Ok(())
}

#[test]
fn sri_requires_exact_canonical_standard_base64_and_token_edges() -> Result<(), TestCaseError> {
    for digest in [
        SRI.to_owned(),
        format!("sha384-{}", "aB9/".repeat(16)),
        format!("sha512-{}QQ==", "aB9/".repeat(21)),
    ] {
        verify(
            &[
                (r#"{"integrity":""#, None),
                (&digest, Some(RefKind::Sha256)),
                (r#""}"#, None),
            ],
            229,
        )?;
    }
    for invalid in [
        SRI.replace("CQ=", "CR="),
        SRI.replace('+', "-"),
        SRI.trim_end_matches('=').into(),
        format!("{SRI}X"),
        format!("sha512-{OPAQUE}"),
        format!("sha256-sk-proj-{OPAQUE}"),
        format!("sha256-ghp_{OPAQUE}"),
        format!("sha256-{OPAQUE}"),
    ] {
        verify(&[(&invalid, Some(RefKind::Secret))], 239)?;
    }
    for adjacent in [format!("X{SRI}"), format!("{SRI}-more")] {
        let spans = engine().find_spans(&adjacent, &ScanPolicy::default());
        assert!(!spans.iter().any(|s| s.kind == RefKind::Sha256));
        verify(&[(&adjacent, Some(RefKind::Secret))], 248)?;
    }
    Ok(())
}

#[test]
fn public_paths_and_urls_keep_their_structure() -> Result<(), TestCaseError> {
    for path in [
        "prototypes/directions/vendor/exports/licenses/xml-1.0.1-LICENSE",
        "xml-js-1.6.11-LICENSE",
        "evidence/tasks/w5-C08-20261017.json",
        "evidence/tasks/w5-L01-20261017.json",
        "linux-mips64el",
        "linux-s390x",
        r#""resolved": "https://registry.npmjs.org/w3c-xmlserializer/-/w3c-xmlserializer-5.0.0.tgz""#,
        "https://registry.npmjs.org/@typescript/typescript-linux-mips64el/-/typescript-linux-mips64el-7.0.2.tgz",
        "https://production-builds.metadata.example.company/releases/package-1.2.3.tgz",
    ] {
        verify(&[(path, None)], 233)?;
    }
    verify(
        &[
            ("evidence/tasks/", None),
            (OPAQUE, Some(RefKind::Secret)),
            ("/notes.md", None),
        ],
        232,
    )
}

#[test]
fn url_credentials_own_only_their_components() -> Result<(), TestCaseError> {
    for login in ["user", "username", "host", "account", "owner"] {
        let credentials = format!("{login}:s3cr3tPass!");
        verify(
            &[
                ("https://", None),
                (&credentials, Some(RefKind::Secret)),
                ("@example.com/path", None),
            ],
            249,
        )?;
    }
    for param in ["token", "api_key", "secret", "sig", "access_token", "key", "auth"] {
        let prefix = format!("http://api.example.com/v1?mode=live&{param}=");
        verify(
            &[
                (&prefix, None),
                ("abc%2F12", Some(RefKind::Secret)),
                ("&page=1#top", None),
            ],
            216,
        )?;
    }
    verify(
        &[
            ("https://api.example.com/v1?api_key=", None),
            (STRIPE, Some(RefKind::Secret)),
            ("&mode=live", None),
        ],
        241,
    )?;
    for url in [
        "https://example.com/v1/",
        "https://example.com/?id=",
        "https://hooks.slack.com/services/T123/B456/",
        "https://discord.com/api/webhooks/1234567/",
    ] {
        verify(
            &[(url, None), (OPAQUE, Some(RefKind::Secret)), ("#view", None)],
            241,
        )?;
    }
    for url in [
        "https://hooks.slack.com/services/T123/B456/",
        "https://discord.com/api/webhooks/1234567/",
    ] {
        verify(
            &[
                (url, None),
                ("lowercasesecret", Some(RefKind::Secret)),
                ("?wait=true", None),
            ],
            241,
        )?;
    }
    Ok(())
}

#[test]
fn credentials_keep_their_taint() -> Result<(), TestCaseError> {
    for prefix in ["", "AWS_SECRET_ACCESS_KEY=", "aws_secret_access_key: ", "key="] {
        verify(&[(prefix, None), (AWS, Some(RefKind::Secret))], 245)?;
    }
    for token in [
        "ghp_0123456789abcdefghijklmnop",
        "sk-proj-aB3dE5fG7hI9jK1lM3nO5p",
        "sk-ant-api-aB3dE5fG7hI9jK1lM3nO5p",
        STRIPE,
        "AKIAIOSFODNN7EXAMPLE",
        OPAQUE,
    ] {
        verify(&[(token, Some(RefKind::Secret))], 247)?;
    }
    verify(&[("Bearer ", None), (OPAQUE, Some(RefKind::Secret))], 247)?;
    verify(
        &[("eyJaaaaaaaaaa.eyJbbbbbbbbbb.cccccccccc", Some(RefKind::Jwt))],
        247,
    )?;
    verify(
        &[(
            "-----BEGIN PRIVATE KEY-----\nbody\n-----END PRIVATE KEY-----",
            Some(RefKind::Pem),
        )],
        247,
    )
}

#[test]
fn image_exception_requires_valid_public_data() -> Result<(), TestCaseError> {
    for mime in ["svg+xml", "png", "jpeg", "jpg", "gif", "webp", "x-icon"] {
        let uri = format!("data:image/{mime};base64,{SVG}");
        verify(&[(&uri, None)], 235)?;
        for (prefix, suffix) in [("token=", ""), ("password = \"", "\""), ("api_key='", "'")] {
            verify(
                &[(prefix, None), (&uri, Some(RefKind::Secret)), (suffix, None)],
                235,
            )?;
        }
    }
    // The decoded bytes start with a synthetic GitHub credential. No credential alphabet is
    // visible on the wire. Also check raw Base64 containing the AWS access-key prefix.
    for body in ["Z2hwXzAxMjM0NTY3ODlhYmNkZWZnaGlqa2xtbm9w", "QUJDAKIAQUJDQUJD"] {
        verify(
            &[("data:image/png;base64,", None), (body, Some(RefKind::Secret))],
            235,
        )?;
    }
    for mime in ["application/x-pkcs12", "text/plain"] {
        let prefix = format!("data:{mime};base64,");
        verify(&[(&prefix, None), (SVG, Some(RefKind::Secret))], 233)?;
    }
    let invalid = SVG.replace("Lz4=", "Lz5=");
    verify(
        &[
            ("data:image/png;base64,", None),
            (&invalid, Some(RefKind::Secret)),
        ],
        235,
    )
}

#[test]
fn only_unquoted_unambiguous_code_expressions_are_exempt() -> Result<(), TestCaseError> {
    for receiver in [
        "self", "this", "cls", "super", "props", "state", "config", "cfg", "settings", "options", "opts",
        "env", "req", "res", "ctx", "args", "params",
    ] {
        let code = format!("let token = {receiver}.credentials._apiKey");
        verify(&[(&code, None)], 247)?;
    }
    for code in [
        "let token = self.token",
        "let token = UUID(uuidString: raw)",
        "let token = UUID(uuidString: arguments[index + 1])?.uuidString else { exit(2) }",
        "secret = lookup(raw)",
    ] {
        verify(&[(code, None)], 247)?;
    }
    for (prefix, raw, suffix) in [
        ("token = \"", "self.token", "\""),
        ("token = '", "my_secret_value_123", "'"),
        ("token = ", "ghp_0123456789abcdefghijklmnop", ""),
        ("token = ", "sk-proj-0123456789abcdefghijklmnop", ""),
        ("token = ", "aB3dE5fG7hI9jK1lM3nO5p", ""),
        ("password = ", "hunter2Secret!", ""),
        ("token = ", "self.bad-member", ""),
        ("token = ", "self.9token", ""),
        ("token = ", "other.token", ""),
    ] {
        verify(
            &[(prefix, None), (raw, Some(RefKind::Secret)), (suffix, None)],
            247,
        )?;
    }
    verify(
        &[
            ("token = resolve(", None),
            (STRIPE, Some(RefKind::Secret)),
            (")", None),
        ],
        247,
    )
}

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&n| n > 0)
        .map_or(default, |n| n.max(default))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(96)))]
    #[test]
    fn structural_records_match_the_oracle_at_frame_boundaries(
        body in "[A-Za-z0-9+/]{42}", pad in 0usize..800,
        id in "[A-Z][0-9]{2}", name in "[a-z]{2,12}",
    ) {
        let digest = format!("sha256-{body}Q=");
        let code = format!("\nlet token = self.{name}\nevidence/tasks/w5-{id}-20261017.json ");
        let url = format!("https://{name}.example/releases/{name}-1.2.3.tgz?sig=");
        verify(&[(&digest,Some(RefKind::Sha256)),(&code,None),(&url,None),("s=%26",Some(RefKind::Secret)),("&page=1",None)],pad)?;
    }
}

#[test]
fn long_public_syntax_keeps_context_through_bounded_stream_cuts() -> Result<(), TestCaseError> {
    let uri = format!("data:image/png;base64,{}", "MmQ9aXJ4".repeat(1743));
    verify(&[(&uri, None)], 231)?;
    let path = format!(
        "https://example.com/{}/",
        "release/w5-C08-20261017.json/".repeat(185)
    );
    verify(
        &[
            (&path, None),
            (OPAQUE, Some(RefKind::Secret)),
            ("?mode=live&auth=", None),
            ("short", Some(RefKind::Secret)),
            ("#top", None),
        ],
        223,
    )?;
    let slack = format!("https://hooks.slack.com/services/{}/B123/", "T".repeat(5000));
    verify(
        &[
            (&slack, None),
            ("quietsecret", Some(RefKind::Secret)),
            ("?view=1", None),
        ],
        251,
    )?;
    let svg = format!("data:image/svg+xml;base64,{}", "QUJD".repeat(1280));
    verify(
        &[
            (&svg, None),
            ("Z2hwXzAxMjM0NTY3ODlhYmNkZWZnaGlqa2xtbm9w", Some(RefKind::Secret)),
        ],
        237,
    )
}

#[test]
fn split_encoded_credential_prefix_taints_both_blocks() -> Result<(), TestCaseError> {
    // "QUdn" decodes to "AGg", then "aHBf" to "hp_": the credential introducer
    // "ghp_" straddles two 1024-symbol blocks.
    let prefix = format!("data:image/png;base64,{}", "QUJD".repeat(1024));
    let first = format!("{}QUdn", "QUJD".repeat(255));
    verify(
        &[
            (&prefix, None),
            (&first, Some(RefKind::Secret)),
            ("aHBfQUJDQUJDQUJDQUJDQUJD", Some(RefKind::Secret)),
        ],
        211,
    )
}

#[test]
fn structural_context_preserves_embedded_handles_and_adjacent_secrets() -> Result<(), TestCaseError> {
    let hole = "{{ref:env_a31f}}";
    verify(
        &[
            ("https://example.com/?token=", None),
            ("private_before", Some(RefKind::Secret)),
            (hole, None),
            ("private_after", Some(RefKind::Secret)),
            ("&page=1", None),
        ],
        243,
    )?;
    verify(
        &[(
            "token = self.AutomatedUserAuthenticationStrategy._currentCredential",
            None,
        )],
        246,
    )?;
    verify(
        &[(
            "let token = VeryLongIdentifierWithVariedUpperAndLowerCase(raw)",
            None,
        )],
        254,
    )?;
    verify(&[("token = ", None), (SRI, Some(RefKind::Sha256))], 249)?;
    let forbidden = "AAAAghp_not_a_valid_image";
    verify(
        &[
            ("data:image/png;base64,", None),
            (forbidden, Some(RefKind::Secret)),
        ],
        244,
    )?;
    verify(
        &[
            ("https://", None),
            ("u:pa'ss!", Some(RefKind::Secret)),
            ("@example.test", None),
        ],
        238,
    )?;
    verify(
        &[
            ("https://discord.com/api/v10/webhooks/123456/", None),
            ("shorttoken", Some(RefKind::Secret)),
            ("/messages/42", None),
        ],
        241,
    )?;
    Ok(())
}

#[test]
fn assigned_images_keep_every_byte_through_the_stream_carry_limit() -> Result<(), TestCaseError> {
    let block = "QUJD".repeat(768);
    let first = format!("data:image/png;base64,{block}");
    let last = "QUJD".repeat(107);
    for (key, tail, suffix) in [
        ("token=", last.clone(), " "),
        ("password=\"", format!("{last} still private"), "\""),
        ("api_key='", format!("{last} still private"), "'"),
    ] {
        verify(
            &[
                (key, None),
                (&first, Some(RefKind::Secret)),
                (&block, Some(RefKind::Secret)),
                (&tail, Some(RefKind::Secret)),
                (suffix, None),
            ],
            241,
        )?;
    }
    Ok(())
}

#[test]
fn entropy_primitive_respects_structural_separators() {
    use broxy_scanner::domain::entropy::find_high_entropy_spans;
    for value in [SRI.to_owned(),format!("data:image/png;base64,{SVG}"),
        "https://registry.npmjs.org/@typescript/typescript-linux-mips64el/-/typescript-linux-mips64el-7.0.2.tgz".into()] {
        assert!(find_high_entropy_spans(&value,24,4200,&[]).is_empty());
    }
}

#[test]
fn hash_shaped_suffix_after_bad_uuid_and_slash_encodings() -> Result<(), TestCaseError> {
    let hash = "a13bd67f42089cea328d5cf1486eb079c91e45a7";
    verify(
        &[("aabbccdd-aabb-aabb-aabb-", None), (hash, Some(RefKind::Hash))],
        248,
    )?;
    verify(
        &[("aB3dE5f/G7hI9jK1lM3nO5pQrS8tUvWX", Some(RefKind::Secret))],
        249,
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(64)))]
    #[test]
    fn generated_images_change_ownership_only_in_credential_context(
        n in 1usize..180, pad in 0usize..512, quoted in any::<bool>(),
        mime in prop::sample::select(vec!["svg+xml","png","jpeg","jpg","gif","webp","x-icon"])
    ) {
        let image = format!("data:image/{mime};base64,{}QQ==", "QUJD".repeat(n));
        let (key,end) = if quoted {("secret = \"", "\"")} else {("api_key=", "")};
        verify(&[(&image,None),(" | ",None),(key,None),(&image,Some(RefKind::Secret)),(end,None)],pad)?;
    }
}

#[test]
fn clean_only_restores_the_checksum_and_keeps_the_credential_sealed() -> Result<(), TestCaseError> {
    use broxy_scanner::{RehydratePolicy, rehydrate_text};
    let mut storage = vault();
    let input = format!("{SRI} | token = {OPAQUE}");
    let wire = redact_text(engine(), &ScanPolicy::default(), &mut storage, &input, 1)?;
    let clean = rehydrate_text(RehydratePolicy::CleanOnly, &mut storage, &wire, 1)?;
    assert!(clean.starts_with(&format!("{SRI} | token = ")));
    assert!(!clean.contains(OPAQUE));
    let spans = broxy_vault::extract_handles(&wire);
    assert_eq!(spans.len(), 2);
    assert!(storage.verify_stored_eq(&spans[1].handle, OPAQUE.as_bytes(), 1)?);
    Ok(())
}

#[test]
fn echelon2_code_receiver_local_and_camel_case_filenames_preserve_data_while_catching_hosts_and_secrets()
-> Result<(), TestCaseError> {
    // E2-3 (overkill): Python `args.local` / `self.internal` stay literal; real hosts still scrub as Env.
    verify(
        &[
            ("if args.local:\n    use(self.internal, config.lan)\n", None),
            ("http://", None),
            ("args.local", Some(RefKind::Env)),
            ("/health ", None),
            ("user@", None),
            ("config.internal", Some(RefKind::Env)),
            (" ", None),
            ("db-prod.local", Some(RefKind::Env)),
            (" ", None),
            ("api.args.local", Some(RefKind::Env)),
        ],
        251,
    )?;

    // E2-4 (piripiri): kebab+camelCase JSON filename stays literal; random secret-like filename still redacts.
    verify(
        &[
            ("demo/data/wb-api-v5-supplier-reportDetailByPeriod.json\n", None),
            ("demo/data/", None),
            ("wb-aB3dE5fG7hI9jK1lM3nO5p.json", Some(RefKind::Secret)),
            ("\n", None),
            ("demo/data/", None),
            ("wb-AbCdEfGhIjKlMnOpQrSt.json", Some(RefKind::Secret)),
        ],
        252,
    )
}
