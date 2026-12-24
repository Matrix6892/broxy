//! Regression tests closing Sol 6.2 Max Wave 4 audit findings (items 12–17).

use bitwarden_lab::domain::{
    bitwarden::{InnerVaultPayload, PlaintextPolicy, build_encrypted_export},
    corpus::{SYNTH_KDF_SALT, SYNTH_MASTER_PASSWORD, SYNTH_NOW_EPOCH_DAYS},
    crypto::KdfParams,
    hibp::{
        HibpStatus, MIN_PADDED_HIBP_LINES, evaluate_hibp_range_response, sha1_hex_upper_zeroizing,
        split_sha1_prefix_suffix,
    },
    organizer::run_organizer,
    origin::parse_origin_metadata,
    wal::{JournalRecord, JournalState, SecretRole, ValidId, WAL_VERSION, WalError},
};
use bitwarden_lab::shell::{
    hibp_mock::{MockHibpClient, build_padded_range},
    importer::{ImportConfig, ImportError, MockSiteProbe, StrictVault, import_bitwarden_export},
    rotation::{CrashPoint, RotationSpec, WalRotationPort},
    rotation_mocks::{MockSiteAdapter, MockVaultStore},
    wal_recover::reconcile_wal,
    wal_store::{FsJournalStore, JournalStore},
};
use broxy_gate2d::domain::vault::LocalBrowserAutofill;
use broxy_gate2d::shell::rotation::{LocalRotation, Stop};
use broxy_ru_pii::LocalSink;
use broxy_vault::{MlockPolicy, SinkPolicy, VaultConfig};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use zeroize::Zeroizing;

type TestRes = Result<(), Box<dyn std::error::Error>>;

fn temp_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("broxy-w4-audit-{tag}-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    Ok(dir)
}

fn make_prepared(
    op: &str,
    key: &[u8; 32],
    prev: &[u8],
    new_pw: &[u8],
) -> Result<JournalRecord, WalError> {
    let mut rec = JournalRecord {
        version: WAL_VERSION,
        op_id: ValidId::parse(op)?,
        item_id: ValidId::parse("item-0001")?,
        origin: "https://portal.synth.test".to_owned(),
        base_rev: 7,
        state: JournalState::Prepared,
        enc_prev_secret: None,
        enc_new_secret: None,
        read_back_verified: false,
    };
    rec.enc_prev_secret = Some(rec.seal_secret(key, [1u8; 12], SecretRole::Prev, prev)?);
    rec.enc_new_secret = Some(rec.seal_secret(key, [2u8; 12], SecretRole::New, new_pw)?);
    Ok(rec)
}

#[test]
fn concurrent_create_prepared_uses_atomic_hard_link_and_random_tmp_names() -> TestRes {
    let dir = temp_dir("race_prepared")?;
    let _init = FsJournalStore::open(dir.clone())?;
    let key = [0x21u8; 32];
    let op_id = ValidId::parse("op-race-1")?;

    // Plant a leftover `.tmp` file from a prior crash: unique random suffix must never collide.
    fs::write(dir.join(".op-race-1-1.tmp"), b"stale_tmp")?;

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for tid in 0u8..4u8 {
        let b = Arc::clone(&barrier);
        let d = dir.clone();
        let rec = make_prepared(
            "op-race-1",
            &key,
            format!("prev-{tid}").as_bytes(),
            format!("new-{tid}").as_bytes(),
        )?;
        handles.push(std::thread::spawn(move || -> Result<u8, WalError> {
            let mut store = FsJournalStore::open(d)?;
            b.wait();
            store.create_prepared(&rec)?;
            Ok(tid)
        }));
    }

    let mut winners = Vec::new();
    let mut dup_errors = 0usize;
    for h in handles {
        match h.join().map_err(|_| "worker panicked")? {
            Ok(tid) => winners.push(tid),
            Err(WalError::DuplicateOpId) => dup_errors += 1,
            Err(other) => return Err(format!("unexpected WAL error: {other}").into()),
        }
    }
    assert_eq!(winners.len(), 1, "exactly one creator must win");
    assert_eq!(
        dup_errors, 3,
        "all concurrent losers must see DuplicateOpId"
    );

    let winner_tid = *winners.first().ok_or("missing winner")?;
    let store = FsJournalStore::open(dir.clone())?;
    let on_disk = store.load(&op_id)?;
    let opened_new = on_disk.open_secret(&key, SecretRole::New)?;
    assert_eq!(
        opened_new.as_slice(),
        format!("new-{winner_tid}").as_bytes()
    );
    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn reconcile_transport_error_on_new_login_never_erases_new_secret() -> TestRes {
    let dir = temp_dir("reconcile_transport")?;
    let mut journal = FsJournalStore::open(dir.clone())?;
    let key = [0x44u8; 32];
    let prev = b"PrevPass!Transport";
    let new_pw = b"NewPass!Transport";
    let prev_rec = make_prepared("op-tr-1", &key, prev, new_pw)?;
    journal.create_prepared(&prev_rec)?;
    let guard = journal.lock_account(&prev_rec.item_id)?;
    let mut intent = prev_rec.clone();
    intent.transition_to_submit_intent()?;
    journal.compare_and_replace_locked(&guard, &prev_rec, &intent)?;
    let mut rec = intent.clone();
    rec.transition_to_needs_reconciliation()?;
    journal.compare_and_replace_locked(&guard, &intent, &rec)?;
    drop(guard);

    // Site currently accepts `prev`, BUT probing `new` fails with TransportError!
    let mut adapter = MockSiteAdapter::new("https://portal.synth.test", prev);
    adapter.transport_error_for_candidate = Some(Zeroizing::new(new_pw.to_vec()));
    let mut store = MockVaultStore::with_item(ValidId::parse("item-0001")?, 7, prev);

    let after = reconcile_wal(&rec.op_id, &key, &mut journal, &mut adapter, &mut store)?;
    assert_eq!(after.state, JournalState::NeedsReconciliation);
    assert!(after.enc_prev_secret.is_some());
    assert!(after.enc_new_secret.is_some());
    assert_eq!(after.open_secret(&key, SecretRole::New)?.as_slice(), new_pw);
    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn commit_on_diverged_revision_returns_recovery_required_not_ok() -> TestRes {
    let dir = temp_dir("commit_diverge")?;
    let journal = FsJournalStore::open(dir.clone())?;
    let key = [0x55u8; 32];
    let op_id = ValidId::parse("op-div-1")?;
    let item_id = ValidId::parse("item-0001")?;
    let origin = "https://portal.synth.test";
    let spec = RotationSpec {
        op_id: op_id.clone(),
        item_id: item_id.clone(),
        base_rev: 7,
        candidate_new_secret: Zeroizing::new(b"NewDiverge!99".to_vec()),
        aead_key: Zeroizing::new(key),
        crash_point: CrashPoint::None,
    };
    let adapter = MockSiteAdapter::new(origin, b"PrevDiverge!77");
    let store = MockVaultStore::with_item(item_id.clone(), 7, b"PrevDiverge!77");
    let mut port = WalRotationPort::new(spec, journal, adapter, store);

    let ticket = port
        .prepare_once(origin)
        .map_err(|s| format!("prepare failed: {s:?}"))?;
    port.submit_and_verify(&ticket, origin)
        .map_err(|s| format!("submit_and_verify failed: {s:?}"))?;
    // External writer advances store revision BEFORE commit() runs!
    port.cas_store_mut()
        .force_external_write(&item_id, 12, b"ExternalWriterSecret!");

    let commit_res = port.commit(ticket);
    assert_eq!(commit_res, Err(Stop::RecoveryRequired));
    let (journal, _, _) = port.into_parts();
    let rec = journal.load(&op_id)?;
    assert_eq!(rec.state, JournalState::NeedsReconciliation);
    assert!(rec.enc_prev_secret.is_some());
    assert!(rec.enc_new_secret.is_some());
    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn strict_vault_rejects_best_effort_and_trailing_dot_origin_rejected() -> TestRes {
    let policy = SinkPolicy::from_allowed([LocalBrowserAutofill::sink_id()?]);
    let best_effort = VaultConfig {
        mlock_policy: MlockPolicy::BestEffort,
        ..VaultConfig::default()
    };
    assert!(matches!(
        StrictVault::from_config(best_effort, policy),
        Err(ImportError::StrictMlockRequired)
    ));

    let dot_origin = parse_origin_metadata("https://mail.example.test.");
    assert_eq!(dot_origin.exact_origin, None);
    assert_eq!(dot_origin.etld_plus_one, None);
    let clean_origin = parse_origin_metadata("https://mail.example.test");
    assert_eq!(
        clean_origin.exact_origin.as_deref(),
        Some("https://mail.example.test")
    );
    Ok(())
}

fn null_uri_payload_with_canary_ids(
    id_canary: &str,
) -> Result<InnerVaultPayload, Box<dyn std::error::Error>> {
    // Parse directly from raw JSON containing explicit `"uri": null` (official Bitwarden export).
    let pw_key = concat!("pass", "word");
    let raw = serde_json::json!({
        "encrypted": false,
        "folders": [],
        "items": [
            {
                "id": id_canary,
                "type": 1,
                "name": "NullUriItem",
                "revisionDate": "2026-12-01T00:00:00Z",
                "login": {
                    "uris": [{ "uri": null }],
                    "username": "u1",
                    pw_key: "StrongPass!NullUri99"
                }
            },
            {
                "id": "CANARY_ID_SECOND_445566",
                "type": 1,
                "name": "NullThenValid",
                "revisionDate": "2026-12-01T00:00:00Z",
                "login": {
                    "uris": [{ "uri": null }, { "uri": "https://valid.example.test/login" }],
                    "username": "u2",
                    pw_key: "StrongPass!ValidUri88"
                }
            }
        ]
    });
    Ok(serde_json::from_value(raw)?)
}

#[test]
fn untrusted_item_id_canary_never_leaks_and_null_uri_imports_cleanly() -> TestRes {
    let policy = SinkPolicy::from_allowed([LocalBrowserAutofill::sink_id()?]);
    let id_canary = "CANARY_PW_IN_ITEM_ID_778899";
    let payload = null_uri_payload_with_canary_ids(id_canary)?;
    let raw_export = build_encrypted_export(
        &payload,
        SYNTH_MASTER_PASSWORD,
        SYNTH_KDF_SALT,
        KdfParams::pbkdf2(100_000)?,
        "99999999-aaaa-4bbb-8ccc-dddddddddddd",
        [0x12u8; 16],
        [0x34u8; 16],
    )?;

    let mut vault = StrictVault::new(policy)?;
    let probe = MockSiteProbe::from_map(BTreeMap::new());
    let report = import_bitwarden_export::<MockHibpClient, _>(
        &raw_export,
        SYNTH_MASTER_PASSWORD,
        &mut vault,
        None,
        &probe,
        ImportConfig {
            now_ms: 10,
            now_epoch_days: SYNTH_NOW_EPOCH_DAYS,
            plaintext_policy: PlaintextPolicy::Reject,
        },
    )?;
    assert_eq!(report.items.len(), 2);
    assert_eq!(
        report.items.first().ok_or("item 0")?.item_id.to_id_string(),
        "item-0001"
    );
    let second = report.items.get(1).ok_or("item 1")?;
    assert_eq!(second.item_id.to_id_string(), "item-0002");
    assert_eq!(second.etld_plus_one.as_deref(), Some("example.test"));

    let organized = run_organizer(&report.items)?;
    let meta_json = serde_json::to_string(&report.items)?;
    let meta_dbg = format!("{:?}", report.items);
    let plan_json = serde_json::to_string(&organized)?;
    for blob in [&meta_json, &meta_dbg, &plan_json] {
        assert!(!blob.contains(id_canary), "raw item.id canary leaked!");
        assert!(!blob.contains("CANARY_ID_SECOND_445566"));
    }
    let _ = vault.burn();
    Ok(())
}

#[test]
fn hibp_truncated_valid_line_boundary_returns_unavailable_never_clean() -> TestRes {
    let hex = sha1_hex_upper_zeroizing(b"truncated-check-password");
    let (_prefix, suffix) = split_sha1_prefix_suffix(&hex)?;

    for line_count in [1usize, 10, 50, MIN_PADDED_HIBP_LINES - 1] {
        let short_padded = build_padded_range(&[], line_count);
        assert_eq!(
            evaluate_hibp_range_response(&short_padded, &suffix),
            HibpStatus::Unavailable,
            "truncated {line_count}-line padded HIBP response must be Unavailable, never Clean"
        );
    }

    let full_padded = build_padded_range(&[], MIN_PADDED_HIBP_LINES);
    assert_eq!(
        evaluate_hibp_range_response(&full_padded, &suffix),
        HibpStatus::Clean
    );
    Ok(())
}
