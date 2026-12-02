use broxy_vault::{CleanResolveCap, RefHandle, RefKind, Vault, VaultConfig, VaultError};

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
    assert!(matches!(vault.resolve(&old, 11), Err(VaultError::NotFound(_))));
    assert_eq!(vault.resolve(&fresh, 11)?, b"value");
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
