use broxy_scanner::{
    RehydratePolicy, ScanPolicy, ScanToggle, ScannerEngine, ScannerError, StreamScanner, redact_text,
    rehydrate_text,
};
use broxy_vault::{RefHandle, RefKind, Vault, VaultConfig, VaultError};
use proptest::prelude::*;
use std::error::Error;
use std::sync::LazyLock;

static ENGINE: LazyLock<ScannerEngine> = LazyLock::new(|| ScannerEngine::new().expect("scanner"));

fn bytewise(input: &str, vault: &mut Vault) -> Result<String, ScannerError> {
    let mut stream = StreamScanner::new();
    let policy = ScanPolicy::default();
    let mut actual = String::new();
    let mut store = |kind, bytes: &[u8]| vault.put(kind, bytes, 1);
    for byte in input.as_bytes().chunks(1) {
        actual.push_str(&stream.push_bytes(byte, &ENGINE, &policy, &mut store)?);
    }
    actual.push_str(&stream.flush(&ENGINE, &policy, &mut store)?);
    Ok(actual)
}

#[test]
fn roots_and_prompts_are_irreversible_across_frames() -> Result<(), Box<dyn Error>> {
    let policy = ScanPolicy::default();
    let mut vault = Vault::new(VaultConfig::default())?;
    let root = "/srv/agents/fixture-home/.t3-vint/projects/проект-42";
    for offset in [0, 191, 240, 253, 256, 489] {
        let pad = ".".repeat(offset);
        let input = format!(
            "{pad}\nuser_42@node-1:~/src\n{{\"cwd\":\"{root}/src/main.rs:27\"}}\n/srv/agents/fixture-home/cache\n{pad}"
        );
        let expected =
            format!("{pad}\n$USER@$HOST:~/src\n{{\"cwd\":\"$REPO/src/main.rs:27\"}}\n$HOME/cache\n{pad}");
        let whole = redact_text(&ENGINE, &policy, &mut vault, &input, 1)?;
        assert_eq!(whole, expected);
        assert_eq!(
            rehydrate_text(RehydratePolicy::CleanOnly, &mut vault, &whole, 2)?,
            expected
        );
        assert_eq!(bytewise(&input, &mut vault)?, expected);
    }
    Ok(())
}

#[test]
fn preserve_addresses_versions_and_nearby_paths() -> Result<(), Box<dyn Error>> {
    let mut vault = Vault::new(VaultConfig::default())?;
    let text = "git@example.com:team/project a@b.org alice@node:443 src/foo.rs:15 v1.2.3 /srv/agents-extra/a";
    // A standalone mailbox is private even between two public endpoint specifications.
    let masked = redact_text(&ENGINE, &ScanPolicy::default(), &mut vault, text, 1)?;
    assert!(!masked.contains("a@b.org"));
    assert!(masked.starts_with("git@example.com:team/project {{ref:sec_"));
    assert!(masked.ends_with("}} alice@node:443 src/foo.rs:15 v1.2.3 /srv/agents-extra/a"));
    let spans = broxy_vault::extract_handles(&masked);
    assert_eq!(spans.len(), 1);
    assert!(vault.verify_stored_eq(&spans[0].handle, b"a@b.org", 2)?);
    Ok(())
}

#[test]
fn project_identity_takes_precedence_over_nested_identifiers() -> Result<(), Box<dyn Error>> {
    let mut vault = Vault::new(VaultConfig::default())?;
    for name in [
        "0123456789abcdef0123456789abcdef01234567",
        "demo+tools",
        "demo@org",
        "demo tests",
    ] {
        let input = format!(r#""/srv/agents/user/.t3-vint/projects/{name}/src/lib.rs""#);
        let result = redact_text(&ENGINE, &ScanPolicy::default(), &mut vault, &input, 1)?;
        assert_eq!(result, r#""$REPO/src/lib.rs""#);
    }
    Ok(())
}

// A pair of | delimiters marks exactly one private byte sequence. Expected
// references come from the vault, independently of scanner decisions.
fn fixture(marked: &str, vault: &mut Vault) -> Result<(String, String), Box<dyn Error>> {
    let mut expected = String::new();
    for (i, part) in marked.split('|').enumerate() {
        if i % 2 == 0 {
            expected.push_str(part);
        } else {
            expected.push_str(vault.put(RefKind::Secret, part.as_bytes(), 1)?.as_str());
        }
    }
    Ok((marked.replace('|', ""), expected))
}

#[test]
fn only_marked_bytes_change_across_frame_offsets() -> Result<(), Box<dyn Error>> {
    let policy = ScanPolicy::default();
    let mut vault = Vault::new(VaultConfig::default())?;
    let cases = [
        r#"{"label":"|Quiet Lab|","status":"reachable"}"#,
        "{\n \"lastReachedAt\":null,\n \"label\" : \"|Лаборатория 7|\"\n}",
        r#"{"userName":"|a|","owner":"|A \"B\" C|","host_name":"|node-07|"}"#,
        r#"{"deviceName":"|Личная машина|","computerName":"|pine|","machineName":"|mint|"}"#,
        r#"{"label":"|DESKTOP-X7W2FG9|","extra":true}"#,
        r#"{"label":"|Demo’s MacBook Air|","status":"unknown"}"#,
        r#"{"username":"|before|{{ref:sec_a1b2c3d4}}|after|"}"#,
        "hostname=|bluebox|",
        r#"{"msg":"enter username:","next":"hello"}"#,
        r#"{"label":"|Hidden room|","meta":{"n":1},"status":"reachable"}"#,
        r#"{"label":"Cancel","meta":{"status":"reachable"}}"#,
        r#"{"user\u006Eame":"|PrivateFixture|"}"#,
        "X-API-Key: |tiny|",
        "host: |build-03|:8080",
        "username: |operator|",
        "email: |user@example.net|",
        "https://[|fe80::f00%eth0|]:443/",
        "[|::ffff:192.0.2.22|]:443",
        "host=localhost:8080 host=[::1]:8080 host=0.0.0.0",
        "hmac_key = \"|aabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccdd|\"",
        "|DESKTOP-8P2X7YZ|",
        "|LAPTOP-0A1BC9Z|",
        "|Demo-MacBook-Pro|",
        "|MacBook-Air-Demo|",
        "|demo-macbook-pro-2|",
        "|Demo's MacBook Pro|",
        r#"{"label":"|Jane River’s MacBook Air|"}"#,
        r#"{"username":"|mira|","label":"|Studio|","status":"unreachable"}"#,
        "feature/update-macbook-drivers",
        "docs/macbook-setup",
        "release/macbook-air-20261216",
        r#"[{"status":"reachable"},{"label":"Save","status":"ready","username":null,"owner":{"id":1},"hostname":false,"deviceName":42,"usernameHint":"ok","owner":""}]"#,
    ];
    let mut batch = String::new();
    let mut masked = String::new();
    for marked in cases {
        let (input, expected) = fixture(marked, &mut vault)?;
        assert_eq!(redact_text(&ENGINE, &policy, &mut vault, &input, 1)?, expected);
        assert_eq!(
            rehydrate_text(RehydratePolicy::CleanOnly, &mut vault, &expected, 2)?,
            expected
        );
        assert_eq!(redact_text(&ENGINE, &policy, &mut vault, &expected, 2)?, expected);
        // Each row starts at the same frame offset. The scanner receives one
        // continuous stream, including the transition between distinct rows.
        let padding = format!("\n{}", " ".repeat(255 - input.len() % 256));
        batch.push_str(&input);
        batch.push_str(&padding);
        masked.push_str(&expected);
        masked.push_str(&padding);
    }
    for offset in [0, 192, 245, 254, 256, 486, 511, 4090] {
        let pad = " ".repeat(offset);
        let tail = " ".repeat(530);
        let input = format!("{pad}{batch}{tail}");
        assert_eq!(
            bytewise(&input, &mut vault)?,
            format!("{pad}{masked}{tail}"),
            "offset {offset}"
        );
    }
    Ok(())
}

proptest! {
    // A successful flush starts a new document. On either a push or a flush
    // failure, the first vault error must win over every later operation.
    #[test]
    fn identity_stream_obeys_document_and_failure_boundaries(
        key in prop::sample::select(&["username", "OWNER", "login", "host-name", "device_name", "machineName", "computerName"]),
        marker in prop::sample::select(&[r#""status":"unreachable""#, r#""lastReachedAt":null"#, r#""deviceId":"7""#]),
        first in any::<bool>(), width in 1usize..65, fail_at in 1usize..=2, during_push in any::<bool>(),
    ) {
        let policy = ScanPolicy::default();
        let off = ScanPolicy { fingerprint: ScanToggle::Disabled, ..policy };
        let mut stream = StreamScanner::new();
        let label = r#""label":"Studio""#;
        let pair = if first { format!("{marker},{label}") } else { format!("{label},{marker}") };
        let input = format!(r#"{{"{key}":"mira",{pair}}}"#);
        let mut calls = 0;
        let mut store = |kind, value: &[u8]| {
            let expected: [&[u8]; 2] = [b"mira", b"Studio"];
            assert_eq!(kind, RefKind::Secret);
            assert_eq!(value, expected[calls]);
            calls += 1;
            if calls == fail_at {
                return Err(VaultError::CapacityExceeded { limit: fail_at });
            }
            RefHandle::build(kind, "a1b2c3d4", value)
        };
        let mut public = stream.push_bytes(input.as_bytes(), &ENGINE, &off, &mut store)?;
        public.push_str(&stream.flush(&ENGINE, &off, &mut store)?);
        prop_assert_eq!(&public, &input);

        let preview = input.replace("mira", "{{ref:sec_a1b2c3d4}}");
        let allowed = preview.split(if fail_at == 1 { "{{ref:" } else { "Studio" }).next().unwrap_or("");
        let mut prefix = String::new();
        let mut failed = input;
        if during_push { failed.push_str(&" ".repeat(512)); }
        let cause = || ScannerError::Vault(VaultError::CapacityExceeded { limit: fail_at });
        let mut chunks = failed.as_bytes().chunks(width);
        let result = chunks.try_for_each(|chunk| {
            stream.push_bytes(chunk, &ENGINE, &policy, &mut store).map(|part| prefix.push_str(&part))
        });
        prop_assert!(allowed.starts_with(&prefix));
        if during_push {
            prop_assert_eq!(result, Err(cause()));
        } else {
            result?;
        }
        prop_assert_eq!(stream.flush(&ENGINE, &policy, &mut store), Err(cause()));
        prop_assert_eq!(calls, fail_at);
        let mut recovered = |kind, value: &[u8]| RefHandle::build(kind, "a1b2c3d4", value);
        prop_assert_eq!(stream.push_bytes(b"tail", &ENGINE, &policy, &mut recovered), Err(cause()));
        prop_assert_eq!(stream.flush(&ENGINE, &policy, &mut recovered), Err(cause()));
    }
}

#[test]
fn oversized_identity_hides_the_tail_and_resumes() -> Result<(), Box<dyn Error>> {
    let mut vault = Vault::new(VaultConfig::default())?;
    let policy = ScanPolicy::default();
    let input = format!(r#"{{"username":"{}private-tail","ok":true}}"#, "b".repeat(9000));
    let mut store = |kind, bytes: &[u8]| vault.put(kind, bytes, 1);
    let mut stream = StreamScanner::new();
    let mut actual = stream.push_bytes(input.as_bytes(), &ENGINE, &policy, &mut store)?;
    actual.push_str(&stream.flush(&ENGINE, &policy, &mut store)?);
    assert!(actual.starts_with("{\"username\":\"{{ref:sec_"));
    assert!(actual.ends_with("}}\",\"ok\":true}"));
    assert!(!actual.contains("private-tail"));
    Ok(())
}

proptest! {
    #[test]
    fn endpoint_context_keeps_ports_and_public_diagnostics(
        octet in any::<u8>(), port in any::<u16>(), shift in 0usize..257
    ) {
        let mut vault = Vault::new(VaultConfig::default())?;
        let pad = ".".repeat(shift);
        let gap = " ".repeat(320 + shift);
        let input = format!("{pad} host=build-a:{port} \"hostname\"{gap}:{gap}\"build-a\" user=operator email=ops@example.net\n\
            peer=203.0.113.{octet}:{port} [2001:db8::cafe]:{port} /home/Ю/src/lib.rs:9\n\
            host=localhost:{port} hostname=127.0.0.1 [::1]:{port} 0.0.0.0:{port} :: v2.0.1.4 HTTP 502");
        let output = redact_text(&ENGINE, &ScanPolicy::default(), &mut vault, &input, 1)?;
        let host = vault.put(RefKind::Secret, b"build-a", 1)?;
        prop_assert!(output.contains(&format!("host={}:{port} \"hostname\"{gap}:{gap}\"{}\"", host.as_str(), host.as_str())), "different host aliases");
        for private in ["build-a", "operator", "ops@example.net", "203.0.113.", "2001:db8", "Ю"] {
            prop_assert!(!output.contains(private), "private field survived");
        }
        prop_assert!(output.contains(&format!("]:{port} /home/")), "ipv6 port lost");
        prop_assert!(output.contains("/src/lib.rs:9"));
        let suffix = input.split('\n').next_back().expect("missing diagnostics");
        prop_assert!(output.ends_with(suffix));
        prop_assert_eq!(bytewise(&input, &mut vault)?, output);
    }
}

#[test]
fn worktree_root_is_private_but_the_diagnostic_suffix_survives() -> Result<(), Box<dyn Error>> {
    let mut v = Vault::new(VaultConfig::default())?;
    let input = "/srv/agents/unit/.t3-test/worktrees/CanaryName/src/report.rs:44";
    let display = "$REPO/src/report.rs:44";
    assert_eq!(redact_text(&ENGINE, &ScanPolicy::default(), &mut v, input, 1)?, display);
    assert_eq!(bytewise(input, &mut v)?, display);
    Ok(())
}
