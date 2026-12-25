use broxy_vault::{
    LockStatus, MlockedBuffer, RefHandle, RefKind, SessionSalt, TaintLevel, Vault, VaultConfig,
    VaultError, extract_handles, is_tainted_text,
};
use proptest::prelude::*;

#[test]
fn mlocked_buffer_pins_zeroizes_isolates_pages_and_redacts_debug() {
    let secret_a = b"sk-live-super-secret-value-1234567890";
    let secret_b = b"sk-live-second-secret-value-0987654321";
    let mut buf_a = MlockedBuffer::new(secret_a);
    let buf_b = MlockedBuffer::new(secret_b);
    assert_eq!(buf_a.as_bytes(), secret_a);
    assert_eq!(buf_b.as_bytes(), secret_b);
    // Dedicated page isolation: page-aligned and non-overlapping pages
    assert_eq!(buf_a.base_addr() % 4096, 0, "buffer A must be page-aligned");
    assert_eq!(buf_b.base_addr() % 4096, 0, "buffer B must be page-aligned");
    assert!(
        buf_a.base_addr().abs_diff(buf_b.base_addr()) >= 4096,
        "two secrets MUST NOT share an OS page"
    );

    let dbg = format!("{buf_a:?}");
    assert!(!dbg.contains("sk-live"), "Debug leaked secret: {dbg}");
    assert!(dbg.contains("REDACTED"));
    assert!(matches!(
        buf_a.lock_status(),
        LockStatus::Locked | LockStatus::UnlockedFallback { .. }
    ));

    // Burning A releases A's dedicated page while B stays intact & locked
    buf_a.burn();
    assert!(buf_a.is_empty());
    assert_eq!(buf_b.as_bytes(), secret_b);
}

#[test]
fn utf8_multibyte_near_handle_window_end_never_hides_handle() {
    // Place a valid handle followed by Cyrillic text whose UTF-8 char straddles byte offset +96.
    let handle = "{{ref:sec_a1b2c3d4}}";
    for pad_len in 0..8usize {
        let padding = "x".repeat(pad_len);
        let cyrillic = "Я".repeat(60); // 2-byte UTF-8 chars
        let text = format!("{handle}{padding}{cyrillic}");
        let spans = extract_handles(&text);
        assert_eq!(
            spans.len(),
            1,
            "UTF-8 boundary hid valid handle at pad_len={pad_len}"
        );
        assert_eq!(spans[0].handle.as_str(), handle);
    }
}

#[test]
fn vault_zero_trace_debug_ttl_and_burn() {
    let mut vault = Vault::new(VaultConfig {
        ttl_ms: 1_000,
        max_entries: 16,
        ..VaultConfig::default()
    })
    .expect("vault creation");

    let secret = b"ghp_99887766554433221100aabbccddeeff1234";
    let handle = vault.put(RefKind::Secret, secret, 100).expect("put secret");
    assert!(handle.is_tainted());
    assert_eq!(handle.taint(), TaintLevel::Tainted);
    assert!(handle.as_str().starts_with("{{ref:sec_"));
    assert!(
        !handle.as_str().contains('|'),
        "Secret handle must never include plaintext preview"
    );
    assert!(
        !format!("{vault:?}").contains("ghp_"),
        "Vault Debug must never expose secret"
    );

    // Deduplication returns identical handle inside same session
    let handle2 = vault.put(RefKind::Secret, secret, 200).expect("put dedup");
    assert_eq!(handle, handle2);

    // Verify before TTL succeeds without exposing plaintext bytes
    assert!(vault.verify_stored_eq(&handle, secret, 500).expect("verify"));

    // Verify after TTL automatically evicts and returns NotFound
    assert!(matches!(vault.verify_stored_eq(&handle, secret, 1_500), Err(VaultError::NotFound(_))));
    assert_eq!(vault.stats().live_entries, 0);

    // Put again and explicitly burn -> seals vault until reseed
    let h3 = vault.put(RefKind::Pem, b"-----BEGIN KEY-----", 2_000).expect("put pem");
    let burned = vault.burn();
    assert_eq!(burned, 1);
    assert!(vault.stats().sealed);
    assert!(matches!(
        vault.put(RefKind::Secret, b"after-burn", 2_001),
        Err(VaultError::Sealed)
    ));
    assert!(matches!(
        vault.verify_stored_eq(&h3, b"-----BEGIN KEY-----", 2_001),
        Err(VaultError::NotFound(_))
    ));
    // Single-transition burn_and_reseed re-activates with fresh session salt
    let _b2 = vault.burn_and_reseed().expect("burn and reseed");
    assert!(!vault.stats().sealed);
    let _h4 = vault.put(RefKind::Secret, b"fresh-session", 2_002).expect("put fresh");
}

#[test]
fn sha256_passport_format_and_cross_session_salting() {
    let hash = b"d7b90123456789abcdef0123456789abcdef0123456789abcdef01234567e22b";
    let mut v1 = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([1u8; 32]));
    let mut v2 = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([2u8; 32]));

    let h1 = v1.put(RefKind::Sha256, hash, 10).expect("put v1");
    let h2 = v2.put(RefKind::Sha256, hash, 10).expect("put v2");

    assert!(!h1.is_tainted());
    assert!(
        h1.as_str().contains("|len=64|d7b9..e22b}}"),
        "passport preview mismatch: got {}",
        h1.as_str()
    );
    assert_ne!(h1.lookup_key(), h2.lookup_key(), "cross-session handles must differ");
    let c1 = broxy_vault::CleanResolveCap::try_new(RefHandle::parse(h1.as_str()).expect("parse")).expect("clean");
    assert_eq!(v1.resolve_clean(c1, 20).expect("resolve"), hash);

    // Extraction & taint check
    let s1 = v1.put(RefKind::Secret, b"sk-1234567890abcdef", 10).expect("sec");
    let combined = format!("hash={} secret={}", h1.as_str(), s1.as_str());
    let spans = extract_handles(&combined);
    assert_eq!(spans.len(), 2);
    assert!(!spans[0].handle.is_tainted());
    assert!(spans[1].handle.is_tainted());
    assert!(is_tainted_text(&combined));
    assert!(!is_tainted_text(h1.as_str()));
}

#[test]
fn malformed_handles_are_rejected() {
    for bad in [
        "{{ref:}}",
        "{{ref:sec}}",
        "{{ref:unknown_abcd}}",
        "{{ref:sec_abcd|len=10|ab..cd}}", // secrets cannot carry passport previews
        "{{ref:sec_ZZZZ}}",              // non-hex
        "ref:sec_abcd",
    ] {
        assert!(RefHandle::parse(bad).is_err(), "should fail: {bad}");
    }
}

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&n| n > 0)
        .map_or(default, |n| n.max(default))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(256)))]
    #[test]
    fn prop_arbitrary_secret_round_trip_and_zero_preview_leak(
        raw in proptest::collection::vec(any::<u8>(), 1..1024),
        salt in any::<[u8; 32]>()
    ) {
        let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes(salt));
        let handle = vault.put(RefKind::Secret, &raw, 100).expect("put");
        prop_assert!(handle.is_tainted());
        prop_assert!(handle.as_str().starts_with("{{ref:sec_"));
        prop_assert!(handle.as_str().ends_with("}}"));
        prop_assert!(!handle.as_str().contains('|'));
        prop_assert!(vault.verify_stored_eq(&handle, &raw, 101).expect("verify"));
        // Parsed string round-trip
        let reparsed = RefHandle::parse(handle.as_str()).expect("parse");
        prop_assert_eq!(reparsed, handle);
    }

    #[test]
    fn prop_sha256_passport_preserves_exact_bytes(
        bytes in any::<[u8; 32]>(),
        salt in any::<[u8; 32]>()
    ) {
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes(salt));
        let handle = vault.put(RefKind::Sha256, hex.as_bytes(), 100).expect("put");
        let expected_preview = format!("|len=64|{}..{}}}}}", &hex[..4], &hex[60..]);
        prop_assert!(handle.as_str().ends_with(&expected_preview));
        let parsed = RefHandle::parse(handle.as_str()).expect("parse");
        let cap = broxy_vault::CleanResolveCap::try_new(parsed).expect("clean");
        let resolved = vault.resolve_clean(cap, 101).expect("resolve");
        prop_assert_eq!(resolved, hex.as_bytes());
    }

    #[test]
    fn prop_built_passport_handles_always_round_trip_through_parse_and_extract(
        raw in proptest::collection::vec(any::<u8>(), 1..256),
        kind_idx in 0u8..8u8,
        salt in any::<[u8; 32]>()
    ) {
        let kind = match kind_idx {
            0 => RefKind::Secret,
            1 => RefKind::Pem,
            2 => RefKind::Jwt,
            3 => RefKind::Sha256,
            4 => RefKind::Hash,
            5 => RefKind::Uuid,
            6 => RefKind::Log,
            _ => RefKind::Env,
        };
        let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes(salt));
        let handle = vault.put(kind, &raw, 100).expect("put");
        let reparsed = RefHandle::parse(handle.as_str()).expect("built handle must always parse");
        prop_assert_eq!(&reparsed, &handle);
        let spans = extract_handles(handle.as_str());
        prop_assert_eq!(spans.len(), 1);
        prop_assert_eq!(&spans[0].handle, &handle);
        if handle.is_tainted() {
            prop_assert!(vault.verify_stored_eq(&reparsed, &raw, 101).expect("verify"));
        } else {
            let cap = broxy_vault::CleanResolveCap::try_new(reparsed).expect("clean");
            let resolved = vault.resolve_clean(cap, 101).expect("resolve");
            prop_assert_eq!(resolved, raw.as_slice());
        }
    }
}

#[test]
fn sri_digests_with_plus_or_slash_in_preview_round_trip_cleanly() {
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([7u8; 32]));
    let sri_slash_tail = format!("sha384-{}", "aB9/".repeat(16));
    let sri_plus_tail = format!("sha384-{}", "aB9+".repeat(16));
    let sri_hello = "sha256-LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=";

    for sri in [sri_slash_tail.as_str(), sri_plus_tail.as_str(), sri_hello] {
        let handle = vault.put(RefKind::Sha256, sri.as_bytes(), 10).expect("put sri");
        assert!(!handle.is_tainted());
        let reparsed = RefHandle::parse(handle.as_str()).expect("sri handle must parse");
        assert_eq!(reparsed, handle);
        let extracted = extract_handles(handle.as_str());
        assert_eq!(extracted.len(), 1);
        let cap = broxy_vault::CleanResolveCap::try_new(reparsed).expect("clean");
        assert_eq!(vault.resolve_clean(cap, 11).expect("resolve"), sri.as_bytes());
    }
    let slash_handle = vault.put(RefKind::Sha256, sri_slash_tail.as_bytes(), 10).expect("slash");
    assert!(
        slash_handle.as_str().ends_with(&format!("|len={}}}}}", sri_slash_tail.len())),
        "non-passport tail must emit len-only passport, got {}",
        slash_handle.as_str()
    );
    let hello_handle = vault.put(RefKind::Sha256, sri_hello.as_bytes(), 10).expect("hello");
    assert!(
        hello_handle.as_str().ends_with("|len=51|sha2..mCQ=}}"),
        "safe head/tail SRI keeps preview, got {}",
        hello_handle.as_str()
    );
}

#[test]
fn scoped_ids_validate_before_use() {
    use broxy_vault::SessionId;
    for invalid in ["", "a b", "a/b", "é", &"x".repeat(129)] {
        assert!(SessionId::parse(invalid).is_err());
    }
    let minted = SessionId::mint().expect("OS entropy");
    assert_eq!(SessionId::parse(minted.as_str()).expect("valid token").as_str(), minted.as_str());
}

#[test]
fn byte_budget_counts_unique_live_values_only() {
    let mut vault = broxy_vault::Vault::new(broxy_vault::VaultConfig {ttl_ms: 3, ..Default::default()}).expect("vault");
    vault.set_storage_limits(10, 4);
    for now in 1..=2 {
        vault.put(broxy_vault::RefKind::Secret, b"aaaa", now).expect("dedup");
        assert_eq!(vault.retained_bytes(), 4);
        assert!(vault.put(broxy_vault::RefKind::Secret, b"b", now).is_err());
    }
    assert_eq!(vault.evict_expired(5), 1);
    assert_eq!(vault.retained_bytes(), 0);
    vault.put(broxy_vault::RefKind::Secret, b"bbbb", 5).expect("room after expiry");
    assert_eq!(vault.burn(), 1);
    assert_eq!(vault.retained_bytes(), 0);
}
