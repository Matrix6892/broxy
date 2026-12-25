//! Shared setup and invariant-checking helpers for the 14-scenario WAL fault-injection matrix.

use crate::domain::wal::{JournalRecord, JournalState, SecretRole, ValidId};
use crate::shell::rotation::{CrashPoint, RotationSpec};
use crate::shell::rotation_mocks::MockVaultStore;
use crate::shell::wal_matrix::{CheckStatus, ScenarioOutcome};
use crate::shell::wal_store::{FaultyJournalStore, FsJournalStore, WalIoFault};
use broxy_gate2d::domain::vault::{LocalBrowserAutofill, Pending};
use broxy_ru_pii::{LocalSink, TypedScopedCap};
use broxy_vault::{MlockPolicy, RefKind, SinkPolicy, Vault, VaultConfig};
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

pub const WAL_ORIGIN: &str = "https://portal.synth-wal.test";
pub const WAL_PREV_PW: &[u8] = b"PrevSecret!WalCanary#2026A";
pub const WAL_NEW_PW: &[u8] = b"NewSecret!WalCanary#2026B";
pub const WAL_AEAD_KEY: [u8; 32] = [0x5Au8; 32];

pub(crate) struct FinishMeta {
    pub id: u8,
    pub name: &'static str,
    pub final_state: Option<JournalState>,
    pub submit_count: usize,
    pub zero_password_loss: bool,
    pub zero_duplicate_submits: bool,
    pub extra_ok: bool,
}

pub(crate) fn make_vault_and_pending(origin: &str) -> Result<(Vault, Pending), String> {
    let sink = LocalBrowserAutofill::sink_id().map_err(|e| e.to_string())?;
    let policy = SinkPolicy::from_allowed([sink]);
    let cfg = VaultConfig {
        mlock_policy: MlockPolicy::Strict,
        ..VaultConfig::default()
    };
    let mut vault = Vault::new(cfg)
        .map_err(|e| e.to_string())?
        .with_sink_policy(policy);
    let h = vault
        .put(RefKind::Pii, origin.as_bytes(), 1)
        .map_err(|e| e.to_string())?;
    let cap = TypedScopedCap::<LocalBrowserAutofill>::mint(&vault, h).map_err(|e| e.to_string())?;
    let pending = Pending::bind(cap, origin.to_owned()).map_err(str::to_owned)?;
    Ok((vault, pending))
}

pub(crate) fn make_spec(op: &str, crash: CrashPoint) -> Result<RotationSpec, String> {
    Ok(RotationSpec {
        op_id: ValidId::parse(op).map_err(|e| e.to_string())?,
        item_id: ValidId::parse("item-wal-01").map_err(|e| e.to_string())?,
        base_rev: 7,
        candidate_new_secret: Zeroizing::new(WAL_NEW_PW.to_vec()),
        aead_key: Zeroizing::new(WAL_AEAD_KEY),
        crash_point: crash,
    })
}

pub(crate) fn open_faulty(
    base: &Path,
    sub: &str,
    fault: WalIoFault,
) -> Result<FaultyJournalStore<FsJournalStore>, String> {
    let dir = base.join(sub);
    if dir.exists() {
        fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
    }
    let fs_store = FsJournalStore::open(dir).map_err(|e| e.to_string())?;
    Ok(FaultyJournalStore::new(fs_store, fault))
}

pub(crate) fn has_recoverable_password(
    rec: Option<&JournalRecord>,
    store: &MockVaultStore,
    item_id: &ValidId,
    expected_active: &[u8],
) -> bool {
    let in_store = store
        .inspect(item_id)
        .is_some_and(|(_, sec)| sec == expected_active);
    let in_wal = rec.is_some_and(|r| {
        let p_ok = r
            .open_secret(&WAL_AEAD_KEY, SecretRole::Prev)
            .is_ok_and(|s| s.as_slice() == expected_active);
        let n_ok = r
            .open_secret(&WAL_AEAD_KEY, SecretRole::New)
            .is_ok_and(|s| s.as_slice() == expected_active);
        p_ok || n_ok
    });
    in_store || in_wal
}

pub(crate) fn check_disk_clean(store: &FaultyJournalStore<FsJournalStore>) -> Result<bool, String> {
    let hits = store
        .inner()
        .count_plaintext_secret_hits_on_disk(&[WAL_PREV_PW, WAL_NEW_PW])
        .map_err(|e| e.to_string())?;
    Ok(hits == 0)
}

pub(crate) fn finish_scenario(
    input: &FinishMeta,
    journal: &FaultyJournalStore<FsJournalStore>,
) -> Result<ScenarioOutcome, String> {
    let prev_ok = journal.prev_secret_never_cleared_early();
    let disk_ok = check_disk_clean(journal)?;
    let passed = input.zero_password_loss
        && input.zero_duplicate_submits
        && prev_ok
        && disk_ok
        && input.extra_ok;
    Ok(ScenarioOutcome {
        id: input.id,
        name: input.name,
        final_state: input.final_state,
        submit_count: input.submit_count,
        zero_password_loss: CheckStatus::from_ok(input.zero_password_loss),
        zero_duplicate_submits: CheckStatus::from_ok(input.zero_duplicate_submits),
        prev_kept_until_committed_readback: CheckStatus::from_ok(prev_ok),
        zero_plaintext_on_disk: CheckStatus::from_ok(disk_ok),
        overall: CheckStatus::from_ok(passed),
    })
}
