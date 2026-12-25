//! Executable WAL fault-injection matrix scenarios 8..=14 (reconciliation, crash, CAS, AEAD tamper).

use crate::domain::wal::{JournalRecord, JournalState, SecretRole, WalError};
use crate::shell::rotation::{CrashPoint, WalRotationPort};
use crate::shell::rotation_mocks::{
    MockCasFault, MockSiteAdapter, MockSubmitBehavior, MockVaultStore,
};
use crate::shell::wal_matrix::ScenarioOutcome;
use crate::shell::wal_matrix_helpers::{
    FinishMeta, WAL_AEAD_KEY, WAL_NEW_PW, WAL_ORIGIN, WAL_PREV_PW, check_disk_clean,
    finish_scenario, has_recoverable_password, make_spec, make_vault_and_pending, open_faulty,
};
use crate::shell::wal_recover::{reconcile_wal, recover_wal};
use crate::shell::wal_store::{JournalStore, WalIoFault};
use broxy_gate2d::shell::rotation::{Stop, rotate};
use std::fs;
use std::path::Path;

pub(crate) fn run_s08_lost_response_after_submit_intent(
    base: &Path,
) -> Result<ScenarioOutcome, String> {
    let (mut vault, pending) = make_vault_and_pending(WAL_ORIGIN)?;
    let spec = make_spec("op-s08", CrashPoint::None)?;
    let (op_id, item_id) = (spec.op_id.clone(), spec.item_id.clone());
    let journal = open_faulty(base, "s08", WalIoFault::None)?;
    let mut adapter = MockSiteAdapter::new(WAL_ORIGIN, WAL_PREV_PW);
    adapter.submit_behavior = MockSubmitBehavior::ApplyThenLostResponse;
    let store = MockVaultStore::with_item(item_id.clone(), 7, WAL_PREV_PW);
    let mut port = WalRotationPort::new(spec, journal, adapter, store);
    let res = rotate(&mut port, pending, &mut vault, 10);
    let (mut journal, adapter, mut store) = port.into_parts();
    let rec =
        recover_wal(&op_id, &WAL_AEAD_KEY, &mut journal, &mut store).map_err(|e| e.to_string())?;
    let extra = res == Err(Stop::RecoveryRequired)
        && rec.state == JournalState::NeedsReconciliation
        && rec.enc_prev_secret.is_some()
        && rec.enc_new_secret.is_some();
    let no_loss = has_recoverable_password(Some(&rec), &store, &item_id, WAL_NEW_PW)
        && has_recoverable_password(Some(&rec), &store, &item_id, WAL_PREV_PW);
    finish_scenario(
        &FinishMeta {
            id: 8,
            name: "lost_response_after_submit_intent_recover",
            final_state: Some(rec.state),
            submit_count: adapter.submit_count,
            zero_password_loss: no_loss,
            zero_duplicate_submits: adapter.submit_count == 1,
            extra_ok: extra,
        },
        &journal,
    )
}

pub(crate) fn run_s09_reconcile_new_ok(base: &Path) -> Result<ScenarioOutcome, String> {
    let (mut vault, pending) = make_vault_and_pending(WAL_ORIGIN)?;
    let spec = make_spec("op-s09", CrashPoint::None)?;
    let (op_id, item_id) = (spec.op_id.clone(), spec.item_id.clone());
    let journal = open_faulty(base, "s09", WalIoFault::None)?;
    let mut adapter = MockSiteAdapter::new(WAL_ORIGIN, WAL_PREV_PW);
    adapter.submit_behavior = MockSubmitBehavior::ApplyThenLostResponse;
    let store = MockVaultStore::with_item(item_id.clone(), 7, WAL_PREV_PW);
    let mut port = WalRotationPort::new(spec, journal, adapter, store);
    let rot_res = rotate(&mut port, pending, &mut vault, 10);
    let (mut journal, mut adapter, mut store) = port.into_parts();
    let mid =
        recover_wal(&op_id, &WAL_AEAD_KEY, &mut journal, &mut store).map_err(|e| e.to_string())?;
    let rec = reconcile_wal(
        &op_id,
        &WAL_AEAD_KEY,
        &mut journal,
        &mut adapter,
        &mut store,
    )
    .map_err(|e| e.to_string())?;
    let extra = rot_res == Err(Stop::RecoveryRequired)
        && mid.state == JournalState::NeedsReconciliation
        && rec.state == JournalState::Committed
        && rec.read_back_verified
        && store.inspect(&item_id) == Some((8, WAL_NEW_PW));
    let no_loss = has_recoverable_password(Some(&rec), &store, &item_id, WAL_NEW_PW);
    finish_scenario(
        &FinishMeta {
            id: 9,
            name: "reconcile_login_new_ok_commit",
            final_state: Some(rec.state),
            submit_count: adapter.submit_count,
            zero_password_loss: no_loss,
            zero_duplicate_submits: adapter.submit_count == 1,
            extra_ok: extra,
        },
        &journal,
    )
}

pub(crate) fn run_s10_reconcile_prev_ok(base: &Path) -> Result<ScenarioOutcome, String> {
    let (mut vault, pending) = make_vault_and_pending(WAL_ORIGIN)?;
    let spec = make_spec("op-s10", CrashPoint::None)?;
    let (op_id, item_id) = (spec.op_id.clone(), spec.item_id.clone());
    let journal = open_faulty(base, "s10", WalIoFault::None)?;
    let mut adapter = MockSiteAdapter::new(WAL_ORIGIN, WAL_PREV_PW);
    adapter.submit_behavior = MockSubmitBehavior::KeepPrevThenLostResponse;
    let store = MockVaultStore::with_item(item_id.clone(), 7, WAL_PREV_PW);
    let mut port = WalRotationPort::new(spec, journal, adapter, store);
    let rot_res = rotate(&mut port, pending, &mut vault, 10);
    let (mut journal, mut adapter, mut store) = port.into_parts();
    let mid =
        recover_wal(&op_id, &WAL_AEAD_KEY, &mut journal, &mut store).map_err(|e| e.to_string())?;
    let rec = reconcile_wal(
        &op_id,
        &WAL_AEAD_KEY,
        &mut journal,
        &mut adapter,
        &mut store,
    )
    .map_err(|e| e.to_string())?;
    let extra = rot_res == Err(Stop::RecoveryRequired)
        && mid.state == JournalState::NeedsReconciliation
        && rec.state == JournalState::AbortedBeforeSubmit
        && rec.enc_prev_secret.is_some()
        && store.inspect(&item_id) == Some((7, WAL_PREV_PW));
    let no_loss = has_recoverable_password(Some(&rec), &store, &item_id, WAL_PREV_PW);
    finish_scenario(
        &FinishMeta {
            id: 10,
            name: "reconcile_login_prev_ok_confirmed_abort",
            final_state: Some(rec.state),
            submit_count: adapter.submit_count,
            zero_password_loss: no_loss,
            zero_duplicate_submits: adapter.submit_count == 1,
            extra_ok: extra,
        },
        &journal,
    )
}

pub(crate) fn run_s11_reconcile_neither_ok(base: &Path) -> Result<ScenarioOutcome, String> {
    let (mut vault, pending) = make_vault_and_pending(WAL_ORIGIN)?;
    let spec = make_spec("op-s11", CrashPoint::None)?;
    let (op_id, item_id) = (spec.op_id.clone(), spec.item_id.clone());
    let journal = open_faulty(base, "s11", WalIoFault::None)?;
    let mut adapter = MockSiteAdapter::new(WAL_ORIGIN, WAL_PREV_PW);
    adapter.submit_behavior = MockSubmitBehavior::LostResponseNeitherWorks;
    let store = MockVaultStore::with_item(item_id.clone(), 7, WAL_PREV_PW);
    let mut port = WalRotationPort::new(spec, journal, adapter, store);
    let rot_res = rotate(&mut port, pending, &mut vault, 10);
    let (mut journal, mut adapter, mut store) = port.into_parts();
    let mid =
        recover_wal(&op_id, &WAL_AEAD_KEY, &mut journal, &mut store).map_err(|e| e.to_string())?;
    let rec = reconcile_wal(
        &op_id,
        &WAL_AEAD_KEY,
        &mut journal,
        &mut adapter,
        &mut store,
    )
    .map_err(|e| e.to_string())?;
    let extra = rot_res == Err(Stop::RecoveryRequired)
        && mid.state == JournalState::NeedsReconciliation
        && rec.state == JournalState::NeedsReconciliation
        && rec.enc_prev_secret.is_some()
        && rec.enc_new_secret.is_some();
    let no_loss = has_recoverable_password(Some(&rec), &store, &item_id, WAL_PREV_PW)
        && has_recoverable_password(Some(&rec), &store, &item_id, WAL_NEW_PW);
    finish_scenario(
        &FinishMeta {
            id: 11,
            name: "reconcile_neither_ok_keeps_both_secrets",
            final_state: Some(rec.state),
            submit_count: adapter.submit_count,
            zero_password_loss: no_loss,
            zero_duplicate_submits: adapter.submit_count == 1,
            extra_ok: extra,
        },
        &journal,
    )
}

pub(crate) fn run_s12_crash_after_verified(base: &Path) -> Result<ScenarioOutcome, String> {
    let (mut vault, pending) = make_vault_and_pending(WAL_ORIGIN)?;
    let spec = make_spec("op-s12", CrashPoint::AfterVerifiedBeforeCommit)?;
    let (op_id, item_id) = (spec.op_id.clone(), spec.item_id.clone());
    let journal = open_faulty(base, "s12", WalIoFault::None)?;
    let adapter = MockSiteAdapter::new(WAL_ORIGIN, WAL_PREV_PW);
    let store = MockVaultStore::with_item(item_id.clone(), 7, WAL_PREV_PW);
    let mut port = WalRotationPort::new(spec, journal, adapter, store);
    let res = rotate(&mut port, pending, &mut vault, 10);
    let (mut journal, adapter, mut store) = port.into_parts();
    let rec =
        recover_wal(&op_id, &WAL_AEAD_KEY, &mut journal, &mut store).map_err(|e| e.to_string())?;
    let extra = res == Err(Stop::RecoveryRequired)
        && rec.state == JournalState::Committed
        && rec.read_back_verified
        && store.inspect(&item_id) == Some((8, WAL_NEW_PW));
    let no_loss = has_recoverable_password(Some(&rec), &store, &item_id, WAL_NEW_PW);
    finish_scenario(
        &FinishMeta {
            id: 12,
            name: "crash_after_verified_recover_cas_commit",
            final_state: Some(rec.state),
            submit_count: adapter.submit_count,
            zero_password_loss: no_loss,
            zero_duplicate_submits: adapter.submit_count == 1,
            extra_ok: extra,
        },
        &journal,
    )
}

pub(crate) fn run_s13_lost_commit_and_diverged_rev(base: &Path) -> Result<ScenarioOutcome, String> {
    // 13a: LostCommit (store wrote rev 8 = new, client lost ack) -> recover finalizes Committed
    let (mut v1, p1) = make_vault_and_pending(WAL_ORIGIN)?;
    let s1 = make_spec("op-s13a", CrashPoint::None)?;
    let (op1, item1) = (s1.op_id.clone(), s1.item_id.clone());
    let j1 = open_faulty(base, "s13a", WalIoFault::None)?;
    let a1 = MockSiteAdapter::new(WAL_ORIGIN, WAL_PREV_PW);
    let mut st1 = MockVaultStore::with_item(item1.clone(), 7, WAL_PREV_PW);
    st1.cas_fault = MockCasFault::ApplyThenLostCommitOnce;
    let mut port1 = WalRotationPort::new(s1, j1, a1, st1);
    let r1 = rotate(&mut port1, p1, &mut v1, 10);
    let (mut j1, a1, mut st1) = port1.into_parts();
    let rec1 = recover_wal(&op1, &WAL_AEAD_KEY, &mut j1, &mut st1).map_err(|e| e.to_string())?;
    let ok_13a = r1 == Err(Stop::RecoveryRequired)
        && rec1.state == JournalState::Committed
        && st1.inspect(&item1) == Some((8, WAL_NEW_PW))
        && a1.submit_count == 1
        && j1.prev_secret_never_cleared_early()
        && check_disk_clean(&j1)?;

    // 13b: Diverged base_rev -> recover transitions to NeedsReconciliation retaining both secrets
    let (mut v2, p2) = make_vault_and_pending(WAL_ORIGIN)?;
    let s2 = make_spec("op-s13b", CrashPoint::None)?;
    let (op2, item2) = (s2.op_id.clone(), s2.item_id.clone());
    let j2 = open_faulty(base, "s13b", WalIoFault::None)?;
    let a2 = MockSiteAdapter::new(WAL_ORIGIN, WAL_PREV_PW);
    let mut st2 = MockVaultStore::with_item(item2.clone(), 7, WAL_PREV_PW);
    st2.cas_fault = MockCasFault::SimulateExternalConcurrentWriteOnce;
    let mut port2 = WalRotationPort::new(s2, j2, a2, st2);
    let r2 = rotate(&mut port2, p2, &mut v2, 10);
    let (mut j2, a2, mut st2) = port2.into_parts();
    let rec2 = recover_wal(&op2, &WAL_AEAD_KEY, &mut j2, &mut st2).map_err(|e| e.to_string())?;
    let ok_13b = r2 == Err(Stop::RecoveryRequired)
        && rec2.state == JournalState::NeedsReconciliation
        && rec2.enc_prev_secret.is_some()
        && rec2.enc_new_secret.is_some();
    let no_loss = has_recoverable_password(Some(&rec2), &st2, &item2, WAL_NEW_PW)
        && has_recoverable_password(Some(&rec2), &st2, &item2, WAL_PREV_PW)
        && has_recoverable_password(Some(&rec1), &st1, &item1, WAL_NEW_PW);
    finish_scenario(
        &FinishMeta {
            id: 13,
            name: "lost_commit_and_diverged_base_rev",
            final_state: Some(rec2.state),
            submit_count: a2.submit_count,
            zero_password_loss: no_loss,
            zero_duplicate_submits: a1.submit_count == 1 && a2.submit_count == 1,
            extra_ok: ok_13a && ok_13b,
        },
        &j2,
    )
}

pub(crate) fn run_s14_duplicate_op_and_tamper_aad(base: &Path) -> Result<ScenarioOutcome, String> {
    let (mut v1, p1) = make_vault_and_pending(WAL_ORIGIN)?;
    let s1 = make_spec("op-s14", CrashPoint::AfterPreparedBeforeSubmit)?;
    let (op_id, item_id) = (s1.op_id.clone(), s1.item_id.clone());
    let j1 = open_faulty(base, "s14", WalIoFault::None)?;
    let a1 = MockSiteAdapter::new(WAL_ORIGIN, WAL_PREV_PW);
    let st1 = MockVaultStore::with_item(item_id.clone(), 7, WAL_PREV_PW);
    let mut port1 = WalRotationPort::new(s1, j1, a1, st1);
    let first_res = rotate(&mut port1, p1, &mut v1, 10);
    let (j1, a1, st1) = port1.into_parts();

    // 14a: Reusing existing op_id MUST fail closed with Stop::RecoveryRequired
    let (mut v2, p2) = make_vault_and_pending(WAL_ORIGIN)?;
    let s2 = make_spec("op-s14", CrashPoint::None)?;
    let a2 = MockSiteAdapter::new(WAL_ORIGIN, WAL_PREV_PW);
    let mut port2 = WalRotationPort::new(s2, j1, a2, st1);
    let dup_res = rotate(&mut port2, p2, &mut v2, 20);
    let (mut j2, a2, mut st2) = port2.into_parts();
    let dup_rejected = dup_res == Err(Stop::RecoveryRequired) && a2.submit_count == 0;

    // 14b: Swap prev<->new (AAD role), flip base_rev (AAD), AND flip ciphertext byte -> AEAD reject
    let path = j2.inner().record_path(&op_id);
    let orig_bytes = fs::read(&path).map_err(|e| e.to_string())?;
    let mut tampered: JournalRecord =
        serde_json::from_slice(&orig_bytes).map_err(|e| e.to_string())?;
    std::mem::swap(&mut tampered.enc_prev_secret, &mut tampered.enc_new_secret);
    let swapped_err = tampered.open_secret(&WAL_AEAD_KEY, SecretRole::Prev);

    let mut ct_tampered: JournalRecord =
        serde_json::from_slice(&orig_bytes).map_err(|e| e.to_string())?;
    if let Some(ref mut sec) = ct_tampered.enc_prev_secret {
        let mut raw_ct = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &sec.ciphertext_b64,
        )
        .map_err(|e| e.to_string())?;
        if let Some(b) = raw_ct.first_mut() {
            *b ^= 0x80;
        }
        sec.ciphertext_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &raw_ct);
    }
    let ct_err = ct_tampered.open_secret(&WAL_AEAD_KEY, SecretRole::Prev);

    let mut aad_tampered: JournalRecord =
        serde_json::from_slice(&orig_bytes).map_err(|e| e.to_string())?;
    aad_tampered.base_rev = 99;
    let aad_err = aad_tampered.open_secret(&WAL_AEAD_KEY, SecretRole::Prev);

    let tampered_bytes = serde_json::to_vec(&aad_tampered).map_err(|e| e.to_string())?;
    fs::write(&path, &tampered_bytes).map_err(|e| e.to_string())?;
    let recover_err = recover_wal(&op_id, &WAL_AEAD_KEY, &mut j2, &mut st2);
    fs::write(&path, &orig_bytes).map_err(|e| e.to_string())?;

    let extra = first_res == Err(Stop::RecoveryRequired)
        && dup_rejected
        && swapped_err == Err(WalError::AeadAuthFailed)
        && ct_err == Err(WalError::AeadAuthFailed)
        && aad_err == Err(WalError::AeadAuthFailed)
        && recover_err == Err(WalError::AeadAuthFailed);
    let rec = j2.load(&op_id).map_err(|e| e.to_string())?;
    let no_loss = has_recoverable_password(Some(&rec), &st2, &item_id, WAL_PREV_PW);
    finish_scenario(
        &FinishMeta {
            id: 14,
            name: "duplicate_op_id_and_aead_aad_tamper_reject",
            final_state: Some(rec.state),
            submit_count: a1.submit_count + a2.submit_count,
            zero_password_loss: no_loss,
            zero_duplicate_submits: a1.submit_count == 0 && a2.submit_count == 0,
            extra_ok: extra,
        },
        &j2,
    )
}
