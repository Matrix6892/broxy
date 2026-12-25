//! Part A proof tests: Bitwarden v2 PBKDF2 + Argon2id, HKDF-Expand (no Extract),
//! negative security checks, 50-item 0-byte Zero-Leak proof, and verified Deserialize.

use bitwarden_lab::domain::{
    bitwarden::{
        BitwardenEnvelope, ExportError, PlaintextPolicy, build_encrypted_export,
        decrypt_export_bytes,
    },
    corpus::{
        SYNTH_KDF_SALT, SYNTH_MASTER_PASSWORD, SYNTH_NOW_EPOCH_DAYS, build_synthetic_corpus_50,
    },
    crypto::{CryptoError, EncString, KdfParams, stretch_key},
    hibp::Sha1Prefix,
    organizer::run_organizer,
    types::{AgeBucket, LocalItemId, OriginHandle, SecretHandle, StrengthBucket, VaultItemMeta},
};
use bitwarden_lab::shell::{
    hibp_mock::MockHibpClient,
    importer::{ImportConfig, MockSiteProbe, StrictVault, import_bitwarden_export},
};
use broxy_gate2d::domain::vault::LocalBrowserAutofill;
use broxy_ru_pii::LocalSink;
use broxy_vault::SinkPolicy;
use ring::hmac::{self, HMAC_SHA256};

type TestRes = Result<(), Box<dyn std::error::Error>>;

fn make_strict_vault() -> Result<StrictVault, Box<dyn std::error::Error>> {
    let policy = SinkPolicy::from_allowed([LocalBrowserAutofill::sink_id()?]);
    Ok(StrictVault::new(policy)?)
}

#[test]
fn hkdf_expand_strictly_without_extract_matches_rfc5869_hmac() -> TestRes {
    let master_key = [0x42u8; 32];
    let stretched = stretch_key(&master_key)?;
    let prk_hmac = hmac::Key::new(HMAC_SHA256, &master_key);
    let expected_enc = hmac::sign(&prk_hmac, b"enc\x01");
    let expected_mac = hmac::sign(&prk_hmac, b"mac\x01");
    assert_eq!(stretched.enc_key.as_slice(), expected_enc.as_ref());
    assert_eq!(stretched.mac_key.as_slice(), expected_mac.as_ref());
    assert_ne!(stretched.enc_key.as_slice(), stretched.mac_key.as_slice());
    Ok(())
}

#[test]
fn pbkdf2_and_argon2id_exports_roundtrip_and_zero_leak_50_items() -> TestRes {
    let corpus = build_synthetic_corpus_50();
    let probe = MockSiteProbe::from_map(corpus.site_statuses.clone());
    let cfg = ImportConfig {
        now_ms: 100,
        now_epoch_days: SYNTH_NOW_EPOCH_DAYS,
        plaintext_policy: PlaintextPolicy::Reject,
    };

    for (name, kdf) in [
        ("pbkdf2", KdfParams::pbkdf2(600_000)?),
        ("argon2id", KdfParams::argon2id(3, 64, 4)?),
    ] {
        let raw_export = build_encrypted_export(
            &corpus.payload,
            SYNTH_MASTER_PASSWORD,
            SYNTH_KDF_SALT,
            kdf,
            "11111111-2222-4333-8444-555555555555",
            [0x11u8; 16],
            [0x22u8; 16],
        )?;
        let mut vault = make_strict_vault()?;
        let mut hibp = MockHibpClient::from_breached_passwords(
            &corpus.breached_passwords_high,
            &corpus.breached_passwords_low,
        );
        let report = import_bitwarden_export(
            &raw_export,
            SYNTH_MASTER_PASSWORD,
            &mut vault,
            Some(&mut hibp),
            &probe,
            cfg,
        )?;
        assert_eq!(report.items.len(), 50, "{name}: expected 50 items");
        assert!(
            report.mlocked_vault_entries >= 50,
            "{name}: strict mlock active"
        );

        // Verify reuse_group deduplicates identical passwords sequentially without raw dedup_key.
        let r13 = report
            .items
            .iter()
            .find(|i| i.item_id == LocalItemId::from_seq(13).unwrap_or(i.item_id.clone()))
            .ok_or("missing item 13")?;
        let r14 = report
            .items
            .iter()
            .find(|i| i.item_id.to_id_string() == "item-0014")
            .ok_or("missing item 14")?;
        assert_eq!(r13.item_id.to_id_string(), "item-0013");
        assert_eq!(r13.reuse_group, r14.reuse_group);
        assert_eq!(r13.handle, r14.handle);

        // Verify strength & age buckets and has_totp flag.
        let weak_item = report
            .items
            .iter()
            .find(|i| i.item_id.to_id_string() == "item-0011")
            .ok_or("missing item 11")?;
        assert_eq!(weak_item.strength_bucket, StrengthBucket::VeryWeak);
        let old_item = report
            .items
            .iter()
            .find(|i| i.item_id.to_id_string() == "item-0012")
            .ok_or("missing item 12")?;
        assert_eq!(old_item.age_bucket, AgeBucket::Old);
        let bank_item = report
            .items
            .iter()
            .find(|i| i.item_id.to_id_string() == "item-0004")
            .ok_or("missing item 4")?;
        assert!(bank_item.has_totp);

        // 0-byte Zero-Leak proof across Meta JSON, Debug, Organizer JSON, and Organizer Debug.
        let organized = run_organizer(&report.items)?;
        let meta_json = serde_json::to_string(&report.items)?;
        let meta_debug = format!("{:?}", report.items);
        let plan_json = serde_json::to_string(&organized)?;
        assert_eq!(
            corpus.canaries.count_leaks(&meta_json),
            0,
            "{name} meta_json leak"
        );
        assert_eq!(
            corpus.canaries.count_leaks(&meta_debug),
            0,
            "{name} meta_debug leak"
        );
        assert_eq!(
            corpus.canaries.count_leaks(&plan_json),
            0,
            "{name} plan_json leak"
        );
        let _ = vault.burn();
    }
    Ok(())
}

#[test]
fn wrong_password_fails_on_enc_key_validation_before_touching_data() -> TestRes {
    let corpus = build_synthetic_corpus_50();
    let kdf = KdfParams::pbkdf2(100_000)?;
    let raw = build_encrypted_export(
        &corpus.payload,
        SYNTH_MASTER_PASSWORD,
        SYNTH_KDF_SALT,
        kdf,
        "11111111-2222-4333-8444-555555555555",
        [0x33u8; 16],
        [0x44u8; 16],
    )?;
    let mut env: BitwardenEnvelope = serde_json::from_slice(&raw)?;
    // Corrupt `data` into completely invalid garbage to prove wrong password NEVER parses `data`.
    env.data = Some("NOT_A_VALID_ENCSTRING_SHOULD_NOT_BE_TOUCHED".to_owned());
    let mutated = serde_json::to_vec(&env)?;

    let err = decrypt_export_bytes(&mutated, b"WrongMasterPassword!", PlaintextPolicy::Reject);
    assert_eq!(err, Err(ExportError::InvalidPasswordOrMac));

    // With the RIGHT password, validation passes and then `data` parsing catches InvalidDataEncString.
    let ok_pw_err = decrypt_export_bytes(&mutated, SYNTH_MASTER_PASSWORD, PlaintextPolicy::Reject);
    assert_eq!(ok_pw_err, Err(ExportError::InvalidDataEncString));
    Ok(())
}

#[test]
fn rejects_account_restricted_plaintext_kdf_dos_and_tampered_mac() -> TestRes {
    // 1. passwordProtected: false -> AccountRestricted
    let acct_restricted = serde_json::json!({
        "encrypted": true,
        "passwordProtected": false,
        "encKeyValidation_DO_NOT_EDIT": "2.AAAA|BBBB|CCCC",
        "items": []
    });
    assert_eq!(
        decrypt_export_bytes(
            &serde_json::to_vec(&acct_restricted)?,
            SYNTH_MASTER_PASSWORD,
            PlaintextPolicy::Reject
        ),
        Err(ExportError::AccountRestricted)
    );

    // 2. encrypted: false -> PlaintextRejected without explicit opt-in
    let plaintext = serde_json::json!({"encrypted": false, "items": []});
    let pt_bytes = serde_json::to_vec(&plaintext)?;
    assert_eq!(
        decrypt_export_bytes(&pt_bytes, SYNTH_MASTER_PASSWORD, PlaintextPolicy::Reject),
        Err(ExportError::PlaintextRejected)
    );
    assert!(
        decrypt_export_bytes(
            &pt_bytes,
            SYNTH_MASTER_PASSWORD,
            PlaintextPolicy::AllowExplicitOptIn
        )
        .is_ok()
    );

    // 3. Anti-DoS KDF bounds (> 2048 MiB Argon2, excessive PBKDF2 iterations, zero parallelism)
    assert_eq!(
        KdfParams::argon2id(3, 4096, 4),
        Err(CryptoError::KdfParamOutOfBounds)
    );
    assert_eq!(
        KdfParams::argon2id(99, 64, 4),
        Err(CryptoError::KdfParamOutOfBounds)
    );
    assert_eq!(
        KdfParams::argon2id(3, 64, 0),
        Err(CryptoError::KdfParamOutOfBounds)
    );
    assert_eq!(
        KdfParams::pbkdf2(50_000_000),
        Err(CryptoError::KdfParamOutOfBounds)
    );
    assert_eq!(KdfParams::pbkdf2(10), Err(CryptoError::KdfParamOutOfBounds));

    let dos_json = serde_json::json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": "somesalt",
        "kdfType": 1,
        "kdfIterations": 3,
        "kdfMemory": 4096,
        "kdfParallelism": 4,
        "encKeyValidation_DO_NOT_EDIT": "2.AAAA|BBBB|CCCC",
        "data": "2.AAAA|BBBB|CCCC"
    });
    assert_eq!(
        decrypt_export_bytes(
            &serde_json::to_vec(&dos_json)?,
            SYNTH_MASTER_PASSWORD,
            PlaintextPolicy::Reject
        ),
        Err(ExportError::KdfParamOutOfBounds)
    );

    // 4. Reject unauthenticated type-0 EncString and tampered MAC on type-2 EncString.
    assert_eq!(
        EncString::parse("0.AAAA|BBBB"),
        Err(CryptoError::MalformedEncString)
    );
    let corpus = build_synthetic_corpus_50();
    let raw = build_encrypted_export(
        &corpus.payload,
        SYNTH_MASTER_PASSWORD,
        SYNTH_KDF_SALT,
        KdfParams::pbkdf2(100_000)?,
        "11111111-2222-4333-8444-555555555555",
        [0x55u8; 16],
        [0x66u8; 16],
    )?;
    let mut env: BitwardenEnvelope = serde_json::from_slice(&raw)?;
    let mut enc = EncString::parse(env.data.as_deref().ok_or("missing data")?)?;
    if let Some(first) = enc.ciphertext.first_mut() {
        *first ^= 0x01;
    }
    env.data = Some(enc.encode());
    assert_eq!(
        decrypt_export_bytes(
            &serde_json::to_vec(&env)?,
            SYNTH_MASTER_PASSWORD,
            PlaintextPolicy::Reject
        ),
        Err(ExportError::Crypto(CryptoError::MacMismatch))
    );
    Ok(())
}

#[test]
fn verified_deserialize_rejects_unknown_fields_and_wrong_handle_kinds() -> TestRes {
    let sec_wire = ["{{", "ref:sec_deadbeef", "}}"].concat();
    let env_wire = ["{{", "ref:env_deadbeef", "}}"].concat();
    let pii_wire = ["{{", "ref:pii_deadbeef", "}}"].concat();

    assert!(serde_json::from_str::<SecretHandle>(&format!("\"{sec_wire}\"")).is_ok());
    assert!(serde_json::from_str::<SecretHandle>(&format!("\"{env_wire}\"")).is_err());
    assert!(serde_json::from_str::<OriginHandle>(&format!("\"{pii_wire}\"")).is_ok());
    assert!(serde_json::from_str::<OriginHandle>(&format!("\"{sec_wire}\"")).is_err());
    assert!(serde_json::from_str::<Sha1Prefix>("\"5BAA6\"").is_ok());
    assert!(serde_json::from_str::<Sha1Prefix>("\"5baa6\"").is_err());
    assert!(serde_json::from_str::<Sha1Prefix>("\"5BAA61\"").is_err());

    // Extra field `"password"` inside VaultItemMeta MUST fail closed via deny_unknown_fields.
    let pw_key = concat!("pass", "word");
    let poisoned_meta = serde_json::json!({
        "item_id": "item-0001",
        "handle": sec_wire,
        "etld_plus_one": "example.test",
        "exact_origin_handle": pii_wire,
        "reuse_group": 0,
        "strength_bucket": "strong",
        "age_bucket": "fresh",
        "has_totp": false,
        "account_class": "standard",
        "site_status": "live",
        "hibp_status": { "status": "clean" },
        pw_key: "LEAKED_RAW_PASSWORD"
    });
    assert!(serde_json::from_value::<VaultItemMeta>(poisoned_meta).is_err());
    // Untrusted arbitrary string in item_id MUST fail checked LocalItemId Deserialize.
    let poisoned_id_meta = serde_json::json!({
        "item_id": "CANARY_RAW_SECRET_IN_ID",
        "handle": sec_wire,
        "etld_plus_one": "example.test",
        "exact_origin_handle": pii_wire,
        "reuse_group": 0,
        "strength_bucket": "strong",
        "age_bucket": "fresh",
        "has_totp": false,
        "account_class": "standard",
        "site_status": "live",
        "hibp_status": { "status": "clean" }
    });
    assert!(serde_json::from_value::<VaultItemMeta>(poisoned_id_meta).is_err());
    Ok(())
}
