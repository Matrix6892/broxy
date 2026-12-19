use broxy_vault::{MIN_VAULT_CHECK_SECRET_LEN, RefKind, Vault, VaultConfig};
use proptest::prelude::*;

#[test]
fn detects_exact_tainted_leaks_and_resists_prefix_and_short_oracle_probes() {
    let mut vault = Vault::new(VaultConfig {
        ttl_ms: 10_000,
        ..VaultConfig::default()
    })
    .expect("vault");

    let custom_secret = "MyCorp-Internal-Token-9918!";
    let short_secret = "short123456"; // 11 bytes < MIN_VAULT_CHECK_SECRET_LEN (12)
    assert!(short_secret.len() < MIN_VAULT_CHECK_SECRET_LEN);
    let clean_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    let _ = vault.put(RefKind::Secret, custom_secret.as_bytes(), 100).expect("put secret");
    let _ = vault.put(RefKind::Secret, short_secret.as_bytes(), 100).expect("put short");
    let _ = vault.put(RefKind::Sha256, clean_hash.as_bytes(), 100).expect("put sha");

    let leak_contexts = [
        format!("line 1 ok\nlet key = \"{custom_secret}\";\n"),
        format!("line 1 ok\nSECRET={custom_secret}\n"),
        format!("line 1 ok\nhttps://example.com/{custom_secret}/info\n"),
        format!("line 1 ok\nhttps://example.com/?key={custom_secret}&a=1\n"),
        format!("line 1 ok\npassword: {custom_secret}\n"),
    ];
    for doc in &leak_contexts {
        assert_eq!(
            vault.detect_tainted_leak_lines(doc, 200),
            vec![2],
            "failed to catch leak in context: {doc}"
        );
    }

    // Prefix, missing-last-char, wrapped alnum/underscore/dash, short secret, and clean hash must NOT fire.
    let probes = [
        "MyCorp-Internal",
        "MyCorp-Internal-Token-9918",
        "XXMyCorp-Internal-Token-9918!YY",
        "a_MyCorp-Internal-Token-9918!_b",
        "pre-MyCorp-Internal-Token-9918!-post",
        "let x = \"short123456\";",
        &format!("const H: &str = \"{clean_hash}\";"),
    ];
    for probe in probes {
        assert!(
            vault.detect_tainted_leak_lines(probe, 200).is_empty(),
            "probe must not match: {probe}"
        );
    }

    // Expired secret must NOT match after TTL elapses.
    assert!(vault.detect_tainted_leak_lines(&leak_contexts[0], 10_200).is_empty());
}

#[test]
fn detects_multiline_pem_vault_secret_across_all_touched_lines() {
    let mut vault = Vault::new(VaultConfig::default()).expect("vault");
    let pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----";
    let _ = vault.put(RefKind::Pem, pem.as_bytes(), 100).expect("put pem");

    let doc = format!("header\n{pem}\ntrailer\n");
    assert_eq!(vault.detect_tainted_leak_lines(&doc, 200), vec![2, 3, 4]);
}

proptest! {
    #[test]
    fn proper_prefixes_of_any_vaulted_secret_never_trigger_match(
        secret in "[A-Za-z0-9]{12,40}",
        cut in 1usize..12,
    ) {
        let mut vault = Vault::new(VaultConfig::default()).expect("vault");
        let _ = vault.put(RefKind::Secret, secret.as_bytes(), 100).expect("put");
        let prefix = &secret[..secret.len() - (cut.min(secret.len() - 1))];
        prop_assert!(vault.detect_tainted_leak_lines(prefix, 200).is_empty());
        let env_line = format!("KEY={secret}\n");
        prop_assert_eq!(vault.detect_tainted_leak_lines(&env_line, 200), vec![1]);
    }
}
