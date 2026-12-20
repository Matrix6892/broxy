use broxy_vault::{
    CleanResolveCap, RefHandle, RefKind, SinkId, SinkPolicy, TaintLevel, Vault, VaultConfig,
    VaultError,
};

#[test]
fn rejects_each_tainted_kind() -> Result<(), VaultError> {
    for kind in [RefKind::Secret, RefKind::Pem, RefKind::Jwt] {
        let handle = RefHandle::build(kind, "abcd", b"fixture")?;
        assert!(matches!(
            CleanResolveCap::try_new(handle),
            Err(VaultError::TaintedHandle)
        ));
    }
    Ok(())
}

#[test]
fn approval_requires_a_live_entry_at_resolution() -> Result<(), VaultError> {
    let mut vault = Vault::new(VaultConfig {
        ttl_ms: 2,
        ..VaultConfig::default()
    })?;
    let handle = vault.put(RefKind::Env, b"value", 10)?;
    let cap = CleanResolveCap::try_new(handle.clone())?;
    assert_eq!(vault.resolve_clean(cap, 11)?, b"value");
    let cap = CleanResolveCap::try_new(handle)?;
    assert!(matches!(
        vault.resolve_clean(cap, 12),
        Err(VaultError::NotFound(_))
    ));
    Ok(())
}

#[test]
fn retired_generation_handle_never_resolves_even_with_identical_salt() -> Result<(), VaultError> {
    let fixed_salt = broxy_vault::SessionSalt::from_bytes([0x42; 32]);
    let mut vault = Vault::new_scoped(VaultConfig::default(), std::num::NonZeroU32::MIN)?;
    let _ = vault.burn_and_reseed_with(|| Ok(fixed_salt.clone()))?;
    let old = vault.put(RefKind::Env, b"value", 10)?;
    let _ = vault.burn_and_reseed_with(|| Ok(fixed_salt))?;
    let fresh = vault.put(RefKind::Env, b"value", 11)?;
    assert_ne!(old.lookup_key(), fresh.lookup_key());
    assert!(matches!(
        vault.resolve_clean(CleanResolveCap::try_new(old)?, 11),
        Err(VaultError::NotFound(_))
    ));
    assert_eq!(vault.resolve_clean(CleanResolveCap::try_new(fresh)?, 11)?, b"value");
    Ok(())
}

#[test]
fn scoped_log_and_secret_handles_preserve_full_width_and_monotonic_disambiguators()
-> Result<(), VaultError> {
    let vault = Vault::new_scoped(VaultConfig::default(), std::num::NonZeroU32::MIN)?;
    let log1 = RefHandle::build(RefKind::Log, &vault.derive_handle_id(RefKind::Log, b"same", 1), b"log")?;
    let log2 = RefHandle::build(RefKind::Log, &vault.derive_handle_id(RefKind::Log, b"same", 2), b"log")?;
    let sec = RefHandle::build(
        RefKind::Secret,
        &vault.derive_handle_id(RefKind::Secret, b"secret", 0),
        b"secret",
    )?;
    assert_ne!(log1, log2);
    assert_eq!(log1.lookup_key().len(), 4 + 23);
    assert_eq!(sec.lookup_key().len(), 4 + 19);
    let combined = format!("a={} b={} c={}", log1.as_str(), log2.as_str(), sec.as_str());
    let extracted = broxy_vault::extract_handles(&combined);
    assert_eq!(extracted.len(), 3);
    assert_eq!(extracted[0].handle, log1);
    assert_eq!(extracted[1].handle, log2);
    assert_eq!(extracted[2].handle, sec);
    Ok(())
}

#[test]
fn scoped_pii_handles_are_sealed_against_clean_resolution_and_passport_preview()
-> Result<(), VaultError> {
    for kind in [
        RefKind::Pii,
        RefKind::Org,
        RefKind::Patient,
        RefKind::Account,
    ] {
        assert_eq!(kind.taint(), TaintLevel::ScopedPii);
        assert!(!kind.allows_passport_preview());
        let handle = RefHandle::build(kind, "a1b2c3d4", b"7712345671")?;
        assert!(handle.is_tainted());
        assert!(handle.is_scoped_pii());
        assert!(!handle.is_strictly_tainted());
        assert!(!handle.as_str().contains('|'));
        assert!(matches!(
            CleanResolveCap::try_new(handle),
            Err(VaultError::TaintedHandle)
        ));
    }
    Ok(())
}

#[test]
fn scoped_cap_enforces_sink_policy_mismatch_generation_and_monotonic_narrowing()
-> Result<(), VaultError> {
    let sink_1c = SinkId::parse("1c-odata-local")?;
    let sink_ui = SinkId::parse("local-user-ui")?;
    let sink_evil = SinkId::parse("evil-exfil")?;

    for bad in ["", "UPPER", "has space", "../escape", "a..b", "-leading"] {
        assert!(matches!(SinkId::parse(bad), Err(VaultError::InvalidSinkId(_))));
    }

    let policy = SinkPolicy::from_allowed([sink_1c.clone(), sink_ui.clone()]);
    let fixed_salt = broxy_vault::SessionSalt::from_bytes([0x77; 32]);
    let mut vault = Vault::with_salt(VaultConfig::default(), fixed_salt.clone())
        .with_sink_policy(policy);

    let pii = vault.put(RefKind::Pii, b"synthetic-fio-value", 10)?;
    let sec = vault.put(RefKind::Secret, b"secret-fixture-value", 10)?;
    let env = vault.put(RefKind::Env, b"/home/dev", 10)?;

    // Tainted secrets and Clean handles can never mint ScopedResolveCap.
    assert!(matches!(
        vault.mint_scoped_cap(sec, sink_1c.clone()),
        Err(VaultError::TaintedHandle)
    ));
    assert!(matches!(
        vault.mint_scoped_cap(env, sink_1c.clone()),
        Err(VaultError::NotScopedPii)
    ));
    // Unauthorized sink is rejected at mint time.
    assert!(matches!(
        vault.mint_scoped_cap(pii.clone(), sink_evil.clone()),
        Err(VaultError::SinkNotAuthorized)
    ));

    // Bound to 1c-odata-local: succeeds ONLY for 1c-odata-local, fails for local-user-ui.
    let cap_for_1c = vault.mint_scoped_cap(pii.clone(), sink_1c.clone())?;
    assert_eq!(
        vault.resolve_scoped(cap_for_1c, &sink_1c, 11)?,
        b"synthetic-fio-value"
    );

    let cap_wrong_target = vault.mint_scoped_cap(pii.clone(), sink_1c.clone())?;
    assert!(matches!(
        vault.resolve_scoped(cap_wrong_target, &sink_ui, 11),
        Err(VaultError::SinkMismatch)
    ));

    // Retired generation invalidates pre-burn capability even with identical salt.
    let stale_cap = vault.mint_scoped_cap(pii.clone(), sink_1c.clone())?;
    let _ = vault.burn_and_reseed_with(|| Ok(fixed_salt))?;
    let _re_inserted = vault.put(RefKind::Pii, b"synthetic-fio-value", 12)?;
    assert!(matches!(
        vault.resolve_scoped(stale_cap, &sink_1c, 12),
        Err(VaultError::SinkMismatch)
    ));

    // Armored Lock monotonic narrowing: revoking sink_1c invalidates future mints.
    vault.restrict_sink_policy(&SinkPolicy::from_allowed([sink_ui, sink_evil]));
    assert!(!vault.sink_policy().allows(&sink_1c));
    assert!(!vault.sink_policy().allows(&SinkId::parse("evil-exfil")?));
    Ok(())
}
