use broxy_vault::{RefHandle, RefKind, Vault, VaultConfig, VaultError};

#[test]
fn failed_reseed_destroys_old_pages_and_seals_further_issuance() {
    let mut vault = Vault::new(VaultConfig::default()).expect("vault");
    let h = vault
        .put(RefKind::Secret, b"SyntheticCanarySecret", 1)
        .expect("value");
    let failure = VaultError::EntropyUnavailable("injected".into());
    assert_eq!(
        vault.burn_and_reseed_with(|| Err(failure.clone())),
        Err(failure)
    );
    assert_eq!(vault.ensure_active(), Err(VaultError::Sealed));
    assert_eq!(vault.retained_bytes(), 0);
    assert!(matches!(
        vault.verify_stored_eq(&h, b"SyntheticCanarySecret", 2),
        Err(VaultError::NotFound(_))
    ));
    assert_eq!(
        vault.put(RefKind::Secret, b"again", 2),
        Err(VaultError::Sealed)
    );
    vault.burn_and_reseed().expect("fresh entropy");
    assert_eq!(vault.ensure_active(), Ok(()));
}

#[test]
fn malformed_handles_and_passport_metadata_are_private_in_debug() -> Result<(), VaultError> {
    let canary = "SyntheTicCanary";
    let handle = RefHandle::parse(&format!("{{{{ref:sha_abcd|{canary}}}}}"))?;
    let diagnostics: Vec<Box<dyn std::fmt::Debug>> = vec![
        Box::new(handle),
        Box::new(RefHandle::parse(canary).expect_err("fixture has no handle delimiters")),
        Box::new(VaultError::UnknownKind(canary.into())),
        Box::new(VaultError::NotFound(canary.into())),
        Box::new(VaultError::EntropyUnavailable(canary.into())),
    ];
    for diagnostic in diagnostics {
        assert!(!format!("{diagnostic:?} {diagnostic:#?}").contains(canary));
    }
    Ok(())
}

#[test]
fn strict_mlock_failure_never_installs_an_entry_or_charges_capacity() {
    use broxy_vault::MlockPolicy;
    let mut vault = Vault::new(VaultConfig {
        mlock_policy: MlockPolicy::Strict,
        ..Default::default()
    })
    .expect("vault");
    match vault.put(RefKind::Secret, b"synthetic", 1) {
        Ok(_) => assert_eq!(vault.stats().mlocked_entries, 1),
        Err(VaultError::MlockFailed { .. }) => {
            assert_eq!(vault.stats().live_entries, 0);
            assert_eq!(vault.retained_bytes(), 0);
        }
        Err(other) => panic!("unexpected strict mlock outcome: {other:?}"),
    }
}

#[test]
fn byte_pressure_reclaims_expired_entries_before_rejecting_a_write() -> Result<(), VaultError> {
    let mut vault = Vault::new(VaultConfig {
        ttl_ms: 2,
        ..VaultConfig::default()
    })?;
    vault.set_storage_limits(8, 4);
    vault.put(RefKind::Secret, b"old!", 1)?;
    let next = vault.put(RefKind::Secret, b"new!", 3)?;
    assert!(vault.verify_stored_eq(&next, b"new!", 3)?);
    assert_eq!(
        (
            vault.entry_count(),
            vault.retained_bytes(),
            vault.stats().burned_total
        ),
        (1, 4, 1)
    );
    Ok(())
}
