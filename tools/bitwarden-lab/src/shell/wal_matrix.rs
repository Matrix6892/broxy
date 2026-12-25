//! Executable 14-scenario WAL fault-injection matrix (scenarios 1..=7 + entrypoint).

use crate::domain::wal::JournalState;
use crate::shell::rotation::{CrashPoint, WalRotationPort};
use crate::shell::rotation_mocks::{MockSiteAdapter, MockVaultStore};
use crate::shell::wal_matrix_helpers::{
    FinishMeta, WAL_AEAD_KEY, WAL_NEW_PW, WAL_ORIGIN, WAL_PREV_PW, finish_scenario,
    has_recoverable_password, make_spec, make_vault_and_pending, open_faulty,
};
use crate::shell::wal_matrix_tail::{
    run_s08_lost_response_after_submit_intent, run_s09_reconcile_new_ok, run_s10_reconcile_prev_ok,
    run_s11_reconcile_neither_ok, run_s12_crash_after_verified,
    run_s13_lost_commit_and_diverged_rev, run_s14_duplicate_op_and_tamper_aad,
};
use crate::shell::wal_recover::recover_wal;
use crate::shell::wal_store::{JournalStore, WalIoFault};
use broxy_gate2d::shell::rotation::{Stop, rotate};
use serde::Serialize;
use std::path::Path;

/// Typed pass/fail status for WAL security invariants (replaces raw bool flag bags).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Fail,
}

impl CheckStatus {
    #[must_use]
    pub const fn from_ok(ok: bool) -> Self {
        if ok { Self::Pass } else { Self::Fail }
    }

    #[must_use]
    pub const fn is_pass(self) -> bool {
        matches!(self, Self::Pass)
    }
}

/// Empirical result of one WAL fault-injection scenario.
#[derive(Debug, Clone, Serialize)]
pub struct ScenarioOutcome {
    pub id: u8,
    pub name: &'static str,
    pub final_state: Option<JournalState>,
    pub submit_count: usize,
    pub zero_password_loss: CheckStatus,
    pub zero_duplicate_submits: CheckStatus,
    pub prev_kept_until_committed_readback: CheckStatus,
    pub zero_plaintext_on_disk: CheckStatus,
    pub overall: CheckStatus,
}

/// Runs all 14 mandatory WAL fault-injection scenarios on real `0700`/`0600` filesystem storage.
pub fn run_all_14_wal_scenarios(base_dir: &Path) -> Result<Vec<ScenarioOutcome>, String> {
    Ok(vec![
        run_s01_happy_path(base_dir)?,
        run_s02_origin_mismatch(base_dir)?,
        run_s03_owner_cancel(base_dir)?,
        run_s04_io_fail_before_prepared(base_dir)?,
        run_s05_crash_after_prepared(base_dir)?,
        run_s06_redirect_before_submit_intent(base_dir)?,
        run_s07_io_fail_before_submit_intent(base_dir)?,
        run_s08_lost_response_after_submit_intent(base_dir)?,
        run_s09_reconcile_new_ok(base_dir)?,
        run_s10_reconcile_prev_ok(base_dir)?,
        run_s11_reconcile_neither_ok(base_dir)?,
        run_s12_crash_after_verified(base_dir)?,
        run_s13_lost_commit_and_diverged_rev(base_dir)?,
        run_s14_duplicate_op_and_tamper_aad(base_dir)?,
    ])
}

fn run_s01_happy_path(base: &Path) -> Result<ScenarioOutcome, String> {
    let (mut vault, pending) = make_vault_and_pending(WAL_ORIGIN)?;
    let spec = make_spec("op-s01", CrashPoint::None)?;
    let (op_id, item_id) = (spec.op_id.clone(), spec.item_id.clone());
    let journal = open_faulty(base, "s01", WalIoFault::None)?;
    let adapter = MockSiteAdapter::new(WAL_ORIGIN, WAL_PREV_PW);
    let store = MockVaultStore::with_item(item_id.clone(), 7, WAL_PREV_PW);
    let mut port = WalRotationPort::new(spec, journal, adapter, store);
    let res = rotate(&mut port, pending, &mut vault, 10);
    let (journal, adapter, store) = port.into_parts();
    let rec = journal.load(&op_id).map_err(|e| e.to_string())?;
    let extra = res.is_ok()
        && rec.state == JournalState::Committed
        && rec.read_back_verified
        && rec.enc_prev_secret.is_none()
        && rec.enc_new_secret.is_none()
        && store.inspect(&item_id) == Some((8, WAL_NEW_PW));
    let no_loss = has_recoverable_password(Some(&rec), &store, &item_id, WAL_NEW_PW);
    finish_scenario(
        &FinishMeta {
            id: 1,
            name: "happy_path_commit_readback_cleanup",
            final_state: Some(rec.state),
            submit_count: adapter.submit_count,
            zero_password_loss: no_loss,
            zero_duplicate_submits: adapter.submit_count == 1,
            extra_ok: extra,
        },
        &journal,
    )
}

fn run_s02_origin_mismatch(base: &Path) -> Result<ScenarioOutcome, String> {
    let (mut vault, pending) = make_vault_and_pending(WAL_ORIGIN)?;
    let spec = make_spec("op-s02", CrashPoint::None)?;
    let (op_id, item_id) = (spec.op_id.clone(), spec.item_id.clone());
    let journal = open_faulty(base, "s02", WalIoFault::None)?;
    let adapter = MockSiteAdapter::new("https://other.synth-wal.test", WAL_PREV_PW);
    let store = MockVaultStore::with_item(item_id.clone(), 7, WAL_PREV_PW);
    let mut port = WalRotationPort::new(spec, journal, adapter, store);
    let res = rotate(&mut port, pending, &mut vault, 10);
    let (journal, adapter, store) = port.into_parts();
    let extra = res == Err(Stop::Origin) && !journal.exists(&op_id);
    let no_loss = has_recoverable_password(None, &store, &item_id, WAL_PREV_PW);
    finish_scenario(
        &FinishMeta {
            id: 2,
            name: "origin_subdomain_mismatch_before_prepared",
            final_state: None,
            submit_count: adapter.submit_count,
            zero_password_loss: no_loss,
            zero_duplicate_submits: adapter.submit_count == 0,
            extra_ok: extra,
        },
        &journal,
    )
}

fn run_s03_owner_cancel(base: &Path) -> Result<ScenarioOutcome, String> {
    let (mut vault, pending) = make_vault_and_pending(WAL_ORIGIN)?;
    let spec = make_spec("op-s03", CrashPoint::None)?;
    let (op_id, item_id) = (spec.op_id.clone(), spec.item_id.clone());
    let journal = open_faulty(base, "s03", WalIoFault::None)?;
    let mut adapter = MockSiteAdapter::new(WAL_ORIGIN, WAL_PREV_PW);
    adapter.cancel_owner = true;
    let store = MockVaultStore::with_item(item_id.clone(), 7, WAL_PREV_PW);
    let mut port = WalRotationPort::new(spec, journal, adapter, store);
    let res = rotate(&mut port, pending, &mut vault, 10);
    let (journal, adapter, store) = port.into_parts();
    let extra = res == Err(Stop::OwnerRequired) && !journal.exists(&op_id);
    let no_loss = has_recoverable_password(None, &store, &item_id, WAL_PREV_PW);
    finish_scenario(
        &FinishMeta {
            id: 3,
            name: "owner_cancel_confirm",
            final_state: None,
            submit_count: adapter.submit_count,
            zero_password_loss: no_loss,
            zero_duplicate_submits: adapter.submit_count == 0,
            extra_ok: extra,
        },
        &journal,
    )
}

fn run_s04_io_fail_before_prepared(base: &Path) -> Result<ScenarioOutcome, String> {
    let (mut vault, pending) = make_vault_and_pending(WAL_ORIGIN)?;
    let spec = make_spec("op-s04", CrashPoint::None)?;
    let (op_id, item_id) = (spec.op_id.clone(), spec.item_id.clone());
    let journal = open_faulty(base, "s04", WalIoFault::FailBeforePreparedFsync)?;
    let adapter = MockSiteAdapter::new(WAL_ORIGIN, WAL_PREV_PW);
    let store = MockVaultStore::with_item(item_id.clone(), 7, WAL_PREV_PW);
    let mut port = WalRotationPort::new(spec, journal, adapter, store);
    let res = rotate(&mut port, pending, &mut vault, 10);
    let (journal, adapter, store) = port.into_parts();
    let extra = res == Err(Stop::Storage) && !journal.exists(&op_id);
    let no_loss = has_recoverable_password(None, &store, &item_id, WAL_PREV_PW);
    finish_scenario(
        &FinishMeta {
            id: 4,
            name: "io_fail_before_prepared_fsync",
            final_state: None,
            submit_count: adapter.submit_count,
            zero_password_loss: no_loss,
            zero_duplicate_submits: adapter.submit_count == 0,
            extra_ok: extra,
        },
        &journal,
    )
}

fn run_s05_crash_after_prepared(base: &Path) -> Result<ScenarioOutcome, String> {
    let (mut vault, pending) = make_vault_and_pending(WAL_ORIGIN)?;
    let spec = make_spec("op-s05", CrashPoint::AfterPreparedBeforeSubmit)?;
    let (op_id, item_id) = (spec.op_id.clone(), spec.item_id.clone());
    let journal = open_faulty(base, "s05", WalIoFault::None)?;
    let adapter = MockSiteAdapter::new(WAL_ORIGIN, WAL_PREV_PW);
    let store = MockVaultStore::with_item(item_id.clone(), 7, WAL_PREV_PW);
    let mut port = WalRotationPort::new(spec, journal, adapter, store);
    let res = rotate(&mut port, pending, &mut vault, 10);
    let (mut journal, adapter, mut store) = port.into_parts();
    let rec =
        recover_wal(&op_id, &WAL_AEAD_KEY, &mut journal, &mut store).map_err(|e| e.to_string())?;
    let extra = res == Err(Stop::RecoveryRequired)
        && rec.state == JournalState::AbortedBeforeSubmit
        && rec.enc_prev_secret.is_some()
        && rec.enc_new_secret.is_none();
    let no_loss = has_recoverable_password(Some(&rec), &store, &item_id, WAL_PREV_PW);
    finish_scenario(
        &FinishMeta {
            id: 5,
            name: "crash_after_prepared_recover_abort",
            final_state: Some(rec.state),
            submit_count: adapter.submit_count,
            zero_password_loss: no_loss,
            zero_duplicate_submits: adapter.submit_count == 0,
            extra_ok: extra,
        },
        &journal,
    )
}

fn run_s06_redirect_before_submit_intent(base: &Path) -> Result<ScenarioOutcome, String> {
    let (mut vault, pending) = make_vault_and_pending(WAL_ORIGIN)?;
    let spec = make_spec("op-s06", CrashPoint::None)?;
    let (op_id, item_id) = (spec.op_id.clone(), spec.item_id.clone());
    let journal = open_faulty(base, "s06", WalIoFault::None)?;
    let mut adapter = MockSiteAdapter::new(WAL_ORIGIN, WAL_PREV_PW);
    adapter.origin_after_confirm = Some("https://phish.synth-wal.test".to_owned());
    let store = MockVaultStore::with_item(item_id.clone(), 7, WAL_PREV_PW);
    let mut port = WalRotationPort::new(spec, journal, adapter, store);
    let res = rotate(&mut port, pending, &mut vault, 10);
    let (mut journal, adapter, mut store) = port.into_parts();
    let rec =
        recover_wal(&op_id, &WAL_AEAD_KEY, &mut journal, &mut store).map_err(|e| e.to_string())?;
    let extra = res == Err(Stop::RecoveryRequired)
        && rec.state == JournalState::AbortedBeforeSubmit
        && rec.enc_prev_secret.is_some()
        && rec.enc_new_secret.is_none();
    let no_loss = has_recoverable_password(Some(&rec), &store, &item_id, WAL_PREV_PW);
    finish_scenario(
        &FinishMeta {
            id: 6,
            name: "redirect_between_prepared_and_submit_intent",
            final_state: Some(rec.state),
            submit_count: adapter.submit_count,
            zero_password_loss: no_loss,
            zero_duplicate_submits: adapter.submit_count == 0,
            extra_ok: extra,
        },
        &journal,
    )
}

fn run_s07_io_fail_before_submit_intent(base: &Path) -> Result<ScenarioOutcome, String> {
    let (mut vault, pending) = make_vault_and_pending(WAL_ORIGIN)?;
    let spec = make_spec("op-s07", CrashPoint::None)?;
    let (op_id, item_id) = (spec.op_id.clone(), spec.item_id.clone());
    let journal = open_faulty(base, "s07", WalIoFault::FailBeforeSubmitIntentFsync)?;
    let adapter = MockSiteAdapter::new(WAL_ORIGIN, WAL_PREV_PW);
    let store = MockVaultStore::with_item(item_id.clone(), 7, WAL_PREV_PW);
    let mut port = WalRotationPort::new(spec, journal, adapter, store);
    let res = rotate(&mut port, pending, &mut vault, 10);
    let (mut journal, adapter, mut store) = port.into_parts();
    journal.set_fault(WalIoFault::None);
    let rec =
        recover_wal(&op_id, &WAL_AEAD_KEY, &mut journal, &mut store).map_err(|e| e.to_string())?;
    let extra =
        res == Err(Stop::RecoveryRequired) && rec.state == JournalState::AbortedBeforeSubmit;
    let no_loss = has_recoverable_password(Some(&rec), &store, &item_id, WAL_PREV_PW);
    finish_scenario(
        &FinishMeta {
            id: 7,
            name: "io_fail_before_submit_intent_fsync",
            final_state: Some(rec.state),
            submit_count: adapter.submit_count,
            zero_password_loss: no_loss,
            zero_duplicate_submits: adapter.submit_count == 0,
            extra_ok: extra,
        },
        &journal,
    )
}
