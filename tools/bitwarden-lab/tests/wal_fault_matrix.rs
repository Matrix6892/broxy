//! Part D proof tests: all 14 WAL fault-injection scenarios, 4 universal invariants,
//! POSIX `0700`/`0600` permission enforcement, and Barrier A -> Barrier B crash recovery.

use bitwarden_lab::domain::wal::{
    JournalRecord, JournalState, SecretRole, ValidId, WAL_VERSION, WalError,
};
use bitwarden_lab::shell::{
    rotation_mocks::MockVaultStore,
    wal_matrix::run_all_14_wal_scenarios,
    wal_recover::recover_wal,
    wal_store::{FsJournalStore, JournalStore},
};
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

type TestRes = Result<(), Box<dyn std::error::Error>>;

fn temp_wal_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("broxy-w4-wal-test-{tag}-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    Ok(dir)
}

#[test]
fn all_14_wal_fault_injection_scenarios_satisfy_all_four_invariants() -> TestRes {
    let base = temp_wal_dir("matrix14")?;
    let outcomes = run_all_14_wal_scenarios(&base)?;
    assert_eq!(outcomes.len(), 14);
    for out in &outcomes {
        assert!(
            out.zero_password_loss.is_pass(),
            "scenario {} ({}) lost password",
            out.id,
            out.name
        );
        assert!(
            out.zero_duplicate_submits.is_pass(),
            "scenario {} ({}) duplicated submit (count={})",
            out.id,
            out.name,
            out.submit_count
        );
        assert!(
            out.prev_kept_until_committed_readback.is_pass(),
            "scenario {} ({}) cleared enc_prev early",
            out.id,
            out.name
        );
        assert!(
            out.zero_plaintext_on_disk.is_pass(),
            "scenario {} ({}) leaked plaintext to WAL disk",
            out.id,
            out.name
        );
        assert!(
            out.overall.is_pass(),
            "scenario {} ({}) failed assertions",
            out.id,
            out.name
        );
    }
    fs::remove_dir_all(&base)?;
    Ok(())
}

#[test]
fn fs_journal_store_enforces_0700_dir_and_0600_file_permissions() -> TestRes {
    let dir = temp_wal_dir("perms")?;
    let mut store = FsJournalStore::open(dir.clone())?;
    let dir_mode = fs::metadata(&dir)?.permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);

    let key = [0x33u8; 32];
    let op_id = ValidId::parse("op-perms-1")?;
    let item_id = ValidId::parse("item-perms-1")?;
    let mut rec = JournalRecord {
        version: WAL_VERSION,
        op_id: op_id.clone(),
        item_id,
        origin: "https://perms.synth.test".to_owned(),
        base_rev: 1,
        state: JournalState::Prepared,
        enc_prev_secret: None,
        enc_new_secret: None,
        read_back_verified: false,
    };
    rec.enc_prev_secret =
        Some(rec.seal_secret(&key, [1u8; 12], SecretRole::Prev, b"PrevSecret99")?);
    rec.enc_new_secret = Some(rec.seal_secret(&key, [2u8; 12], SecretRole::New, b"NewSecret99")?);
    store.create_prepared(&rec)?;

    let file_path = store.record_path(&op_id);
    let file_mode = fs::metadata(&file_path)?.permissions().mode() & 0o777;
    assert_eq!(file_mode, 0o600);
    assert_eq!(
        store.count_plaintext_secret_hits_on_disk(&[b"PrevSecret99", b"NewSecret99"])?,
        0
    );

    // Loosening WAL file permissions to 0644 MUST fail closed with PermissionDenied on load.
    fs::set_permissions(&file_path, Permissions::from_mode(0o644))?;
    assert_eq!(store.load(&op_id), Err(WalError::PermissionDenied));

    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn crash_between_committed_barrier_a_and_cleanup_barrier_b_recovers_cleanly() -> TestRes {
    let dir = temp_wal_dir("barrier_ab")?;
    let mut journal = FsJournalStore::open(dir.clone())?;
    let key = [0x77u8; 32];
    let op_id = ValidId::parse("op-barrier-ab")?;
    let item_id = ValidId::parse("item-barrier-ab")?;
    let mut rec = JournalRecord {
        version: WAL_VERSION,
        op_id: op_id.clone(),
        item_id: item_id.clone(),
        origin: "https://barrier.synth.test".to_owned(),
        base_rev: 4,
        state: JournalState::Prepared,
        enc_prev_secret: None,
        enc_new_secret: None,
        read_back_verified: false,
    };
    rec.enc_prev_secret = Some(rec.seal_secret(&key, [3u8; 12], SecretRole::Prev, b"OldPass!4")?);
    rec.enc_new_secret = Some(rec.seal_secret(&key, [4u8; 12], SecretRole::New, b"NewPass!5")?);
    journal.create_prepared(&rec)?;

    // Advance step-by-step to Barrier A persisted on disk (Committed + read_back_verified=true, secrets retained).
    let guard = journal.lock_account(&rec.item_id)?;
    let mut intent = rec.clone();
    intent.transition_to_submit_intent()?;
    journal.compare_and_replace_locked(&guard, &rec, &intent)?;
    let mut verified = intent.clone();
    verified.transition_to_verified()?;
    journal.compare_and_replace_locked(&guard, &intent, &verified)?;
    let mut barrier_a = verified.clone();
    barrier_a.transition_to_committed_verified()?;
    journal.compare_and_replace_locked(&guard, &verified, &barrier_a)?;
    drop(guard);

    // Simulate process restart after Barrier A before Barrier B: store already has rev=5, NewPass!5.
    let mut cas_store = MockVaultStore::with_item(item_id, 5, b"NewPass!5");
    let recovered = recover_wal(&op_id, &key, &mut journal, &mut cas_store)?;
    assert_eq!(recovered.state, JournalState::Committed);
    assert!(recovered.read_back_verified);
    assert!(recovered.enc_prev_secret.is_none());
    assert!(recovered.enc_new_secret.is_none());

    fs::remove_dir_all(&dir)?;
    Ok(())
}
