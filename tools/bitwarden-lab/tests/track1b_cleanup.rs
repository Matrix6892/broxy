//! Regression tests for Track 1B bitwarden-lab cleanup:
//! - A6: Per-account `flock` + expected-state CAS 2-handle barrier concurrency race, `op_id`
//!   verification on load, `Committed` with `read_back_verified=false` & read-back mismatch fail-closed.
//! - A8: Atomic per-item vault admission (capacity-1 test), Unicode `.to_lowercase()` for Cyrillic
//!   folders, Gregorian calendar month-length & leap-year validation, HIBP `Unavailable` urgency.
//! - D3: SHA-1 prefix grouping (single fetch, single parse, immediate drop, invalid tail fail-closed).

use bitwarden_lab::domain::{
    bitwarden::{
        InnerItem, InnerLogin, InnerUri, InnerVaultPayload, PlaintextPolicy, build_encrypted_export,
    },
    corpus::{SYNTH_KDF_SALT, SYNTH_MASTER_PASSWORD, SYNTH_NOW_EPOCH_DAYS},
    crypto::KdfParams,
    hibp::{
        CountBucket, HibpRangeRequest, HibpStatus, MIN_PADDED_HIBP_LINES, Sha1Prefix,
        evaluate_hibp_range_group, sha1_hex_upper_zeroizing, split_sha1_prefix_suffix,
    },
    organizer::{PriorityUrgency, map_urgency, run_organizer},
    origin::classify_account,
    types::{
        AccountClass, AgeBucket, LocalItemId, SecretHandle, SiteStatus, StrengthBucket,
        VaultItemMeta, classify_age, parse_iso_date_to_epoch_days,
    },
    wal::{
        JournalRecord, JournalState, LoginProbe, RecoveryAction, SecretRole, ValidId, WAL_VERSION,
        WalError,
    },
};
use bitwarden_lab::shell::{
    hibp_mock::{HibpClientError, HibpRangeClient, MOCK_PADDED_LINES, build_padded_range},
    importer::{ImportConfig, ImportError, MockSiteProbe, StrictVault, import_bitwarden_export},
    rotation::{
        CasError, CrashPoint, RotationSpec, SiteRotationAdapter, SiteSubmitError, StoredItem,
        VaultCasStore, WalRotationPort,
    },
    rotation_mocks::{MockSiteAdapter, MockSubmitBehavior, MockVaultStore},
    wal_recover::{reconcile_wal, recover_wal},
    wal_store::{FsJournalStore, JournalStore},
};
use broxy_gate2d::domain::vault::{Action, LocalBrowserAutofill, Pending};
use broxy_gate2d::shell::rotation::{Stop, rotate};
use broxy_ru_pii::{LocalSink, TypedScopedCap};
use broxy_vault::{MlockPolicy, RefKind, SinkPolicy, Vault, VaultConfig, VaultError};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Barrier,
    atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering},
};
use zeroize::Zeroizing;

type TestRes = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(1);

fn fresh_wal_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "broxy-bw-t1b-{tag}-{}-{n}",
        std::process::id()
    ));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    Ok(dir)
}

fn make_prepared(
    op: &str,
    item: &str,
    key: &[u8; 32],
    prev: &[u8],
    new_pw: &[u8],
) -> Result<JournalRecord, WalError> {
    let mut rec = JournalRecord {
        version: WAL_VERSION,
        op_id: ValidId::parse(op)?,
        item_id: ValidId::parse(item)?,
        origin: "https://portal.synth.test".to_owned(),
        base_rev: 7,
        state: JournalState::Prepared,
        enc_prev_secret: None,
        enc_new_secret: None,
        read_back_verified: false,
    };
    rec.enc_prev_secret = Some(rec.seal_secret(key, [0x11u8; 12], SecretRole::Prev, prev)?);
    rec.enc_new_secret = Some(rec.seal_secret(key, [0x22u8; 12], SecretRole::New, new_pw)?);
    Ok(rec)
}

fn make_gate_vault_and_pending(origin: &str) -> Result<(Vault, Pending), Box<dyn std::error::Error>> {
    let sink = LocalBrowserAutofill::sink_id()?;
    let policy = SinkPolicy::from_allowed([sink]);
    let cfg = VaultConfig {
        mlock_policy: MlockPolicy::Strict,
        ..VaultConfig::default()
    };
    let mut vault = Vault::new(cfg)?.with_sink_policy(policy);
    let h = vault.put(RefKind::Pii, origin.as_bytes(), 1)?;
    let cap = TypedScopedCap::<LocalBrowserAutofill>::mint(&vault, h)?;
    let pending = Pending::bind(cap, origin.to_owned()).map_err(str::to_owned)?;
    Ok((vault, pending))
}

fn probe_lock_held(wal_dir: &Path, item_id: &ValidId) -> Result<bool, WalError> {
    let probe = FsJournalStore::open(wal_dir.to_path_buf())?;
    Ok(probe.try_lock_account(item_id)?.is_none())
}

/// Lock-free shared mock site (`active_phase`: 0 = prev_pw, 1 = new_pw) shared between
/// the Rotation thread and the concurrent Recovery/Reconciliation thread.
struct SharedAtomicSite {
    origin: String,
    prev_pw: Zeroizing<Vec<u8>>,
    new_pw: Zeroizing<Vec<u8>>,
    submit_behavior: MockSubmitBehavior,
    active_phase: AtomicU8,
    submit_count: AtomicUsize,
}

impl SharedAtomicSite {
    fn new(
        origin: &str,
        prev_pw: &[u8],
        new_pw: &[u8],
        submit_behavior: MockSubmitBehavior,
    ) -> Self {
        Self {
            origin: origin.to_owned(),
            prev_pw: Zeroizing::new(prev_pw.to_vec()),
            new_pw: Zeroizing::new(new_pw.to_vec()),
            submit_behavior,
            active_phase: AtomicU8::new(0),
            submit_count: AtomicUsize::new(0),
        }
    }

    fn active_password(&self) -> &[u8] {
        if self.active_phase.load(Ordering::Acquire) == 1 {
            self.new_pw.as_slice()
        } else {
            self.prev_pw.as_slice()
        }
    }
}

/// Lock-free shared CAS vault (`rev == 7` -> `prev_pw`, `rev == 8` -> `new_pw`) shared between
/// the Rotation thread and the concurrent Recovery/Reconciliation thread.
struct SharedAtomicVault {
    item_id: ValidId,
    base_rev: u64,
    prev_pw: Zeroizing<Vec<u8>>,
    new_pw: Zeroizing<Vec<u8>>,
    rev: AtomicU64,
}

impl SharedAtomicVault {
    fn new(item_id: ValidId, base_rev: u64, prev_pw: &[u8], new_pw: &[u8]) -> Self {
        Self {
            item_id,
            base_rev,
            prev_pw: Zeroizing::new(prev_pw.to_vec()),
            new_pw: Zeroizing::new(new_pw.to_vec()),
            rev: AtomicU64::new(base_rev),
        }
    }

    fn inspect(&self) -> (u64, &[u8]) {
        let cur = self.rev.load(Ordering::Acquire);
        let secret = if cur == self.base_rev.saturating_add(1) {
            self.new_pw.as_slice()
        } else {
            self.prev_pw.as_slice()
        };
        (cur, secret)
    }
}

struct SharedSiteHook {
    wal_dir: PathBuf,
    op_id: ValidId,
    item_id: ValidId,
    entered_submit: Arc<Barrier>,
    recovery_ready: Arc<Barrier>,
    submit_saw_intent: Arc<AtomicBool>,
    submit_lock_held: Arc<AtomicBool>,
    verify_lock_held: Arc<AtomicBool>,
}

struct SharedBarrierSiteAdapter {
    site: Arc<SharedAtomicSite>,
    hook: Option<SharedSiteHook>,
    login_lock_probe: Option<(PathBuf, ValidId, Arc<AtomicBool>)>,
}

impl SiteRotationAdapter for SharedBarrierSiteAdapter {
    fn current_origin(&self) -> Result<String, Stop> {
        Ok(self.site.origin.clone())
    }

    fn confirm_owner(
        &mut self,
        _origin: &str,
        _item_id: &ValidId,
        _base_rev: u64,
    ) -> Result<(), Stop> {
        Ok(())
    }

    fn submit_password_change(
        &mut self,
        _origin: &str,
        prev_secret: &[u8],
        new_secret: &[u8],
    ) -> Result<(), SiteSubmitError> {
        // Pause right after `SubmitIntent` is persisted on disk and BEFORE updating the shared
        // site so the concurrent recovery handle runs while the old password is still accepted.
        if let Some(ref hook) = self.hook {
            if let Ok(probe) = FsJournalStore::open(hook.wal_dir.clone()) {
                let is_intent = probe
                    .load(&hook.op_id)
                    .is_ok_and(|rec| rec.state == JournalState::SubmitIntent);
                hook.submit_saw_intent.store(is_intent, Ordering::Release);
                if let Ok(None) = probe.try_lock_account(&hook.item_id) {
                    hook.submit_lock_held.store(true, Ordering::Release);
                }
            }
            hook.entered_submit.wait();
            hook.recovery_ready.wait();
        }
        self.site.submit_count.fetch_add(1, Ordering::AcqRel);
        if self.site.active_password() != prev_secret || new_secret != self.site.new_pw.as_slice() {
            return Err(SiteSubmitError::LoginRejected);
        }
        match self.site.submit_behavior {
            MockSubmitBehavior::ApplyAndSucceed => {
                self.site.active_phase.store(1, Ordering::Release);
                Ok(())
            }
            MockSubmitBehavior::ApplyThenLostResponse => {
                self.site.active_phase.store(1, Ordering::Release);
                Err(SiteSubmitError::LostResponse)
            }
            MockSubmitBehavior::KeepPrevThenLostResponse
            | MockSubmitBehavior::LostResponseNeitherWorks => Err(SiteSubmitError::LostResponse),
        }
    }

    fn verify_fresh_login(&mut self, _origin: &str, candidate: &[u8]) -> LoginProbe {
        if let Some(ref hook) = self.hook
            && probe_lock_held(&hook.wal_dir, &hook.item_id) == Ok(true)
        {
            hook.verify_lock_held.store(true, Ordering::Release);
        }
        if let Some((ref wal_dir, ref item_id, ref flag)) = self.login_lock_probe
            && probe_lock_held(wal_dir, item_id) == Ok(true)
        {
            flag.store(true, Ordering::Release);
        }
        if self.site.active_password() == candidate {
            LoginProbe::Accepted
        } else {
            LoginProbe::AuthRejected
        }
    }
}

struct SharedBarrierVaultStore {
    vault: Arc<SharedAtomicVault>,
    wal_dir: PathBuf,
    item_id: ValidId,
    cas_lock_held: Arc<AtomicBool>,
    readback_lock_held: Arc<AtomicBool>,
    cas_invoked: Arc<AtomicBool>,
}

impl VaultCasStore for SharedBarrierVaultStore {
    fn read_item(&self, item_id: &ValidId) -> Result<StoredItem, CasError> {
        if *item_id != self.vault.item_id {
            return Err(CasError::NotFound);
        }
        if self.cas_invoked.load(Ordering::Acquire)
            && probe_lock_held(&self.wal_dir, &self.item_id) == Ok(true)
        {
            self.readback_lock_held.store(true, Ordering::Release);
        }
        let (rev, sec) = self.vault.inspect();
        Ok(StoredItem {
            rev,
            secret: Zeroizing::new(sec.to_vec()),
        })
    }

    fn compare_and_swap(
        &mut self,
        item_id: &ValidId,
        expected_rev: u64,
        new_secret: &[u8],
    ) -> Result<u64, CasError> {
        if *item_id != self.vault.item_id {
            return Err(CasError::NotFound);
        }
        if probe_lock_held(&self.wal_dir, &self.item_id) == Ok(true) {
            self.cas_lock_held.store(true, Ordering::Release);
        }
        self.cas_invoked.store(true, Ordering::Release);
        if new_secret != self.vault.new_pw.as_slice() {
            return Err(CasError::StorageFailed);
        }
        let next_rev = expected_rev.saturating_add(1);
        self.vault
            .rev
            .compare_exchange(expected_rev, next_rev, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| CasError::RevisionMismatch)?;
        Ok(next_rev)
    }
}

fn run_shared_site_barrier_race(
    tag: &str,
    submit_behavior: MockSubmitBehavior,
) -> Result<(JournalRecord, bool, bool), Box<dyn std::error::Error>> {
    let dir = fresh_wal_dir(tag)?;
    let key = [0x61u8; 32];
    let op_id = ValidId::parse(&format!("op-{tag}"))?;
    let item_id = ValidId::parse("item-race-1")?;
    let origin = "https://portal.synth.test";
    let prev_pw = b"OldPass!Race2026";
    let new_pw = b"NewPass!Race2026";

    let shared_site = Arc::new(SharedAtomicSite::new(
        origin,
        prev_pw,
        new_pw,
        submit_behavior,
    ));
    let shared_vault = Arc::new(SharedAtomicVault::new(item_id.clone(), 7, prev_pw, new_pw));

    let entered_submit = Arc::new(Barrier::new(2));
    let recovery_ready = Arc::new(Barrier::new(2));
    let submit_saw_intent = Arc::new(AtomicBool::new(false));
    let submit_lock_held = Arc::new(AtomicBool::new(false));
    let verify_lock_held = Arc::new(AtomicBool::new(false));
    let cas_lock_held = Arc::new(AtomicBool::new(false));
    let readback_lock_held = Arc::new(AtomicBool::new(false));
    let reconcile_login_lock_held = Arc::new(AtomicBool::new(false));
    let reconcile_cas_lock_held = Arc::new(AtomicBool::new(false));
    let reconcile_readback_lock_held = Arc::new(AtomicBool::new(false));

    let rec_dir = dir.clone();
    let rec_op = op_id.clone();
    let rec_item = item_id.clone();
    let rec_site_arc = Arc::clone(&shared_site);
    let rec_vault_arc = Arc::clone(&shared_vault);
    let rec_entered = Arc::clone(&entered_submit);
    let rec_ready = Arc::clone(&recovery_ready);
    let rec_login_flag = Arc::clone(&reconcile_login_lock_held);
    let rec_cas_flag = Arc::clone(&reconcile_cas_lock_held);
    let rec_rb_flag = Arc::clone(&reconcile_readback_lock_held);

    let recovery_thread = std::thread::spawn(move || -> Result<(JournalRecord, bool), String> {
        let mut h2 = FsJournalStore::open(rec_dir.clone()).map_err(|e| e.to_string())?;
        // Wait until Rotation has persisted `SubmitIntent` and is paused inside mock site submit
        // BEFORE the site applies `new_pw` (old password still accepted on shared site!).
        rec_entered.wait();

        let observed = h2.load(&rec_op).map_err(|e| e.to_string())?;
        if observed.state != JournalState::SubmitIntent {
            return Err(format!("expected SubmitIntent, saw {:?}", observed.state));
        }
        // Prove deterministically (zero sleep!) that a second handle CANNOT acquire the lock.
        if h2
            .try_lock_account(&rec_item)
            .map_err(|e| e.to_string())?
            .is_some()
        {
            return Err("second handle unexpectedly acquired account lock during submit".to_owned());
        }

        // Release Rotation to continue while Recovery immediately enters blocking `recover_wal`.
        rec_ready.wait();

        let mut rec_vault = SharedBarrierVaultStore {
            vault: rec_vault_arc,
            wal_dir: rec_dir.clone(),
            item_id: rec_item.clone(),
            cas_lock_held: rec_cas_flag,
            readback_lock_held: rec_rb_flag,
            cas_invoked: Arc::new(AtomicBool::new(false)),
        };
        let mut rec = recover_wal(&rec_op, &key, &mut h2, &mut rec_vault)
            .map_err(|e| e.to_string())?;
        let mut ran_reconcile = false;
        if rec.state == JournalState::NeedsReconciliation {
            ran_reconcile = true;
            let mut rec_site = SharedBarrierSiteAdapter {
                site: rec_site_arc,
                hook: None,
                login_lock_probe: Some((rec_dir, rec_item, rec_login_flag)),
            };
            rec = reconcile_wal(&rec_op, &key, &mut h2, &mut rec_site, &mut rec_vault)
                .map_err(|e| e.to_string())?;
        }
        Ok((rec, ran_reconcile))
    });

    let (mut gate_vault, pending) = make_gate_vault_and_pending(origin)?;
    let spec = RotationSpec {
        op_id: op_id.clone(),
        item_id: item_id.clone(),
        base_rev: 7,
        candidate_new_secret: Zeroizing::new(new_pw.to_vec()),
        aead_key: Zeroizing::new(key),
        crash_point: CrashPoint::None,
    };
    let port_adapter = SharedBarrierSiteAdapter {
        site: Arc::clone(&shared_site),
        hook: Some(SharedSiteHook {
            wal_dir: dir.clone(),
            op_id: op_id.clone(),
            item_id: item_id.clone(),
            entered_submit,
            recovery_ready,
            submit_saw_intent: Arc::clone(&submit_saw_intent),
            submit_lock_held: Arc::clone(&submit_lock_held),
            verify_lock_held: Arc::clone(&verify_lock_held),
        }),
        login_lock_probe: None,
    };
    let port_vault = SharedBarrierVaultStore {
        vault: Arc::clone(&shared_vault),
        wal_dir: dir.clone(),
        item_id: item_id.clone(),
        cas_lock_held: Arc::clone(&cas_lock_held),
        readback_lock_held: Arc::clone(&readback_lock_held),
        cas_invoked: Arc::new(AtomicBool::new(false)),
    };
    let mut port = WalRotationPort::new(
        spec,
        FsJournalStore::open(dir.clone())?,
        port_adapter,
        port_vault,
    );

    let rot_res = rotate(&mut port, pending, &mut gate_vault, 10);
    let (rec_out, ran_reconcile) = recovery_thread
        .join()
        .map_err(|_| "recovery thread panicked")??;

    assert!(submit_saw_intent.load(Ordering::Acquire));
    assert!(submit_lock_held.load(Ordering::Acquire));
    match submit_behavior {
        MockSubmitBehavior::ApplyAndSucceed => {
            assert_eq!(rot_res, Ok(()));
            assert!(verify_lock_held.load(Ordering::Acquire));
            assert!(cas_lock_held.load(Ordering::Acquire));
            assert!(readback_lock_held.load(Ordering::Acquire));
            assert!(!ran_reconcile);
        }
        MockSubmitBehavior::ApplyThenLostResponse => {
            assert_eq!(rot_res, Err(Stop::RecoveryRequired));
            assert!(ran_reconcile);
            assert!(reconcile_login_lock_held.load(Ordering::Acquire));
            assert!(reconcile_cas_lock_held.load(Ordering::Acquire));
            assert!(reconcile_readback_lock_held.load(Ordering::Acquire));
        }
        _ => {}
    }

    // In BOTH paths: NEVER AbortedBeforeSubmit, final WAL is Committed + read_back_verified,
    // vault holds `(8, new_pw)` intact, site submit ran exactly once, and lock is released!
    assert_ne!(rec_out.state, JournalState::AbortedBeforeSubmit);
    assert_eq!(rec_out.state, JournalState::Committed);
    assert!(rec_out.read_back_verified);
    let final_disk = FsJournalStore::open(dir.clone())?.load(&op_id)?;
    assert_eq!(final_disk.state, JournalState::Committed);
    assert!(final_disk.read_back_verified);
    assert_eq!(shared_vault.inspect(), (8, new_pw.as_slice()));
    assert_eq!(shared_site.submit_count.load(Ordering::Acquire), 1);
    assert_eq!(shared_site.active_password(), new_pw.as_slice());

    // After lifecycle completes, account lock is cleanly released.
    let probe_after = FsJournalStore::open(dir.clone())?;
    assert!(probe_after.try_lock_account(&item_id)?.is_some());

    let any_cas_lock = cas_lock_held.load(Ordering::Acquire)
        || reconcile_cas_lock_held.load(Ordering::Acquire);
    fs::remove_dir_all(&dir)?;
    Ok((rec_out, ran_reconcile, any_cas_lock))
}

#[test]
fn a6_wal_two_handle_barrier_concurrency_prevents_recovery_clobbering_submit_intent() -> TestRes {
    let dir = fresh_wal_dir("race_submit_recover")?;
    let key = [0x61u8; 32];
    let op_id = ValidId::parse("op-race-submit-1")?;
    let item_id = ValidId::parse("item-race-1")?;
    let other_item_id = ValidId::parse("item-other-2")?;
    let prev_pw = b"OldPass!Race2026";
    let new_pw = b"NewPass!Race2026";

    // Part 1: Deterministic 2-handle barrier on stale Prepared snapshot vs SubmitIntent,
    //         PLUS direct SubmitIntent -> AbortedBeforeSubmit rejection & wrong-item guard check.
    {
        let mut h1 = FsJournalStore::open(dir.clone())?;
        let prepared = make_prepared("op-race-submit-1", "item-race-1", &key, prev_pw, new_pw)?;
        h1.create_prepared(&prepared)?;

        let b_after_read = Arc::new(Barrier::new(2));
        let b_after_intent = Arc::new(Barrier::new(2));

        let d2 = dir.clone();
        let op2 = op_id.clone();
        let b_r2 = Arc::clone(&b_after_read);
        let b_i2 = Arc::clone(&b_after_intent);
        let recovery_thread = std::thread::spawn(move || -> Result<WalError, String> {
            let mut h2 = FsJournalStore::open(d2).map_err(|e| e.to_string())?;
            let stale = h2.load(&op2).map_err(|e| e.to_string())?;
            assert_eq!(stale.state, JournalState::Prepared);
            b_r2.wait();
            b_i2.wait();
            let mut aborted = stale.clone();
            aborted.transition_to_aborted().map_err(|e| e.to_string())?;
            match h2.compare_and_replace(&stale, &aborted) {
                Err(err) => Ok(err),
                Ok(()) => Err("stale compare_and_replace unexpectedly succeeded!".to_owned()),
            }
        });

        b_after_read.wait();
        let guard = h1.lock_account(&item_id)?;
        let cur = h1.load_locked(&guard, &op_id)?;
        let mut intent = cur.clone();
        intent.transition_to_submit_intent()?;
        h1.compare_and_replace_locked(&guard, &cur, &intent)?;
        drop(guard);
        b_after_intent.wait();

        let rec_err = recovery_thread
            .join()
            .map_err(|_| "recovery thread panicked")??;
        assert_eq!(rec_err, WalError::StateConflict);

        // Even with a FRESH `SubmitIntent` snapshot, direct jump to `AbortedBeforeSubmit` MUST fail!
        let guard = h1.lock_account(&item_id)?;
        let mut illegal_abort = intent.clone();
        illegal_abort.state = JournalState::AbortedBeforeSubmit;
        illegal_abort.enc_new_secret = None;
        assert_eq!(
            h1.compare_and_replace_locked(&guard, &intent, &illegal_abort),
            Err(WalError::IllegalTransition)
        );
        // Wrong-item `AccountLockGuard` MUST be rejected with `StateConflict`.
        let wrong_guard = h1.lock_account(&other_item_id)?;
        let mut valid_next = intent.clone();
        valid_next.transition_to_needs_reconciliation()?;
        assert_eq!(
            h1.compare_and_replace_locked(&wrong_guard, &intent, &valid_next),
            Err(WalError::StateConflict)
        );
        drop(wrong_guard);
        drop(guard);

        let on_disk = h1.load(&op_id)?;
        assert_eq!(on_disk.state, JournalState::SubmitIntent);
        assert_eq!(on_disk.open_secret(&key, SecretRole::New)?.as_slice(), new_pw);
        assert_eq!(on_disk.open_secret(&key, SecretRole::Prev)?.as_slice(), prev_pw);
    }

    // Part 2: Deterministic shared-site barrier test (ZERO sleep) — Happy-path Rotation paused
    //         right after `SubmitIntent` vs concurrent Recovery + Reconciliation on a 2nd handle.
    let (rec_happy, ran_rec_happy, cas_lock_happy) =
        run_shared_site_barrier_race("shared_happy", MockSubmitBehavior::ApplyAndSucceed)?;
    assert_eq!(rec_happy.state, JournalState::Committed);
    assert!(!ran_rec_happy);
    assert!(cas_lock_happy);

    // Part 3: Deterministic shared-site barrier test (ZERO sleep) — LostResponse mid-submit race
    //         (exact reproduction of the former mid-flight `AbortedBeforeSubmit` clobber bug).
    let (rec_lost, ran_rec_lost, cas_lock_lost) =
        run_shared_site_barrier_race("shared_lost_resp", MockSubmitBehavior::ApplyThenLostResponse)?;
    assert_eq!(rec_lost.state, JournalState::Committed);
    assert!(ran_rec_lost);
    assert!(cas_lock_lost);

    // Part 4: Verify `recover_wal` holds the per-account lock across `compare_and_swap` + read-back
    //         when recovering from `Verified` (after `AfterVerifiedBeforeCommit` crash).
    let dir4 = fresh_wal_dir("recover_cas_lock")?;
    let op4 = ValidId::parse("op-rec-cas-4")?;
    let origin = "https://portal.synth.test";
    let shared_vault4 = Arc::new(SharedAtomicVault::new(
        item_id.clone(),
        7,
        prev_pw,
        new_pw,
    ));
    let (mut gate_v4, pending4) = make_gate_vault_and_pending(origin)?;
    let spec4 = RotationSpec {
        op_id: op4.clone(),
        item_id: item_id.clone(),
        base_rev: 7,
        candidate_new_secret: Zeroizing::new(new_pw.to_vec()),
        aead_key: Zeroizing::new(key),
        crash_point: CrashPoint::AfterVerifiedBeforeCommit,
    };
    let mut port4 = WalRotationPort::new(
        spec4,
        FsJournalStore::open(dir4.clone())?,
        MockSiteAdapter::new(origin, prev_pw),
        SharedBarrierVaultStore {
            vault: Arc::clone(&shared_vault4),
            wal_dir: dir4.clone(),
            item_id: item_id.clone(),
            cas_lock_held: Arc::new(AtomicBool::new(false)),
            readback_lock_held: Arc::new(AtomicBool::new(false)),
            cas_invoked: Arc::new(AtomicBool::new(false)),
        },
    );
    assert_eq!(
        rotate(&mut port4, pending4, &mut gate_v4, 10),
        Err(Stop::RecoveryRequired)
    );
    let (mut j4, _, _) = port4.into_parts();
    assert_eq!(j4.load(&op4)?.state, JournalState::Verified);

    let rec_cas_lock4 = Arc::new(AtomicBool::new(false));
    let rec_rb_lock4 = Arc::new(AtomicBool::new(false));
    let mut cas_probe4 = SharedBarrierVaultStore {
        vault: Arc::clone(&shared_vault4),
        wal_dir: dir4.clone(),
        item_id: item_id.clone(),
        cas_lock_held: Arc::clone(&rec_cas_lock4),
        readback_lock_held: Arc::clone(&rec_rb_lock4),
        cas_invoked: Arc::new(AtomicBool::new(false)),
    };
    let recovered4 = recover_wal(&op4, &key, &mut j4, &mut cas_probe4)?;
    assert_eq!(recovered4.state, JournalState::Committed);
    assert!(recovered4.read_back_verified);
    assert!(
        rec_cas_lock4.load(Ordering::Acquire),
        "second handle must NOT be able to acquire account lock during recover_wal compare_and_swap"
    );
    assert!(
        rec_rb_lock4.load(Ordering::Acquire),
        "second handle must NOT be able to acquire account lock during recover_wal read-back"
    );
    assert!(j4.try_lock_account(&item_id)?.is_some());

    fs::remove_dir_all(&dir)?;
    fs::remove_dir_all(&dir4)?;
    Ok(())
}

#[test]
fn a6_wal_load_verifies_op_id_and_rejects_unverified_committed_and_readback_mismatch() -> TestRes {
    let dir = fresh_wal_dir("invariants")?;
    let mut store = FsJournalStore::open(dir.clone())?;
    let key = [0x88u8; 32];
    let op_a = ValidId::parse("op-alpha")?;
    let op_b = ValidId::parse("op-beta")?;
    let item = ValidId::parse("item-inv-1")?;

    // 1. File content with mismatched `op_id` MUST fail closed with `WalError::OpIdMismatch`.
    let rec_a = make_prepared("op-alpha", "item-inv-1", &key, b"PrevA!1", b"NewA!2")?;
    store.create_prepared(&rec_a)?;
    let bytes_a = fs::read(store.record_path(&op_a))?;
    let path_b = store.record_path(&op_b);
    fs::write(&path_b, &bytes_a)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path_b, fs::Permissions::from_mode(0o600))?;
    }
    assert_eq!(store.load(&op_b), Err(WalError::OpIdMismatch));

    // 2. `Committed` with `read_back_verified == false` MUST fail validation AND NEVER return
    //    `RecoveryAction::AlreadyTerminal`.
    let mut unverified_committed = rec_a.clone();
    unverified_committed.state = JournalState::Committed;
    unverified_committed.read_back_verified = false;
    assert_eq!(
        unverified_committed.validate_invariants(),
        Err(WalError::InvariantViolation)
    );
    assert_eq!(
        unverified_committed.recovery_action(),
        RecoveryAction::NeedsVerification
    );

    // Writing such a record directly to disk MUST be rejected by load & recover_wal, keeping disk untouched.
    let op_unv = ValidId::parse("op-unverified")?;
    let mut disk_unv = make_prepared("op-unverified", "item-inv-1", &key, b"PrevU!1", b"NewU!2")?;
    disk_unv.state = JournalState::Committed;
    disk_unv.read_back_verified = false;
    let unv_path = store.record_path(&op_unv);
    fs::write(&unv_path, serde_json::to_vec_pretty(&disk_unv)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&unv_path, fs::Permissions::from_mode(0o600))?;
    }
    let mut cas = MockVaultStore::with_item(item.clone(), 8, b"NewU!2");
    assert_eq!(store.load(&op_unv), Err(WalError::InvariantViolation));
    assert_eq!(
        recover_wal(&op_unv, &key, &mut store, &mut cas),
        Err(WalError::InvariantViolation)
    );

    // 3. Valid Barrier A (`Committed && read_back_verified == true`, both secrets retained),
    //    followed by read-back mismatch on `cas_store`: MUST return `ReadBackVerificationFailed`
    //    (NEVER silent Ok!) AND keep BOTH encrypted secrets intact until read-back matches!
    let op_rb = ValidId::parse("op-rb-mismatch")?;
    let rb_prep = make_prepared("op-rb-mismatch", "item-inv-1", &key, b"PrevRB!1", b"NewRB!2")?;
    store.create_prepared(&rb_prep)?;
    let guard = store.lock_account(&rb_prep.item_id)?;
    let mut rb_intent = rb_prep.clone();
    rb_intent.transition_to_submit_intent()?;
    store.compare_and_replace_locked(&guard, &rb_prep, &rb_intent)?;
    let mut rb_ver = rb_intent.clone();
    rb_ver.transition_to_verified()?;
    store.compare_and_replace_locked(&guard, &rb_intent, &rb_ver)?;
    let mut rb_com = rb_ver.clone();
    rb_com.transition_to_committed_verified()?;
    store.compare_and_replace_locked(&guard, &rb_ver, &rb_com)?;
    drop(guard);

    let mut wrong_cas = MockVaultStore::with_item(item.clone(), 8, b"DIFFERENT_SECRET!");
    assert_eq!(
        recover_wal(&op_rb, &key, &mut store, &mut wrong_cas),
        Err(WalError::ReadBackVerificationFailed)
    );
    let still_intact = store.load(&op_rb)?;
    assert!(still_intact.enc_prev_secret.is_some());
    assert!(still_intact.enc_new_secret.is_some());

    // Once CAS store actually matches `(base_rev + 1, new_pw)`, recovery finishes Barrier B cleanly.
    let mut good_cas = MockVaultStore::with_item(item, 8, b"NewRB!2");
    let finished = recover_wal(&op_rb, &key, &mut store, &mut good_cas)?;
    assert_eq!(finished.state, JournalState::Committed);
    assert!(finished.read_back_verified);
    assert!(finished.enc_prev_secret.is_none());
    assert!(finished.enc_new_secret.is_none());

    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn a8_atomic_item_vault_put_rolls_back_on_capacity_one_and_preserves_prior_items() -> TestRes {
    let policy = SinkPolicy::from_allowed([LocalBrowserAutofill::sink_id()?]);
    let probe = MockSiteProbe::from_map(BTreeMap::new());
    let cfg_imp = ImportConfig {
        now_ms: 100,
        now_epoch_days: SYNTH_NOW_EPOCH_DAYS,
        plaintext_policy: PlaintextPolicy::Reject,
    };

    // 1. Capacity-1 vault + login with password AND TOTP -> MUST fail with CapacityExceeded AND
    //    leave 0 entries in the vault (no partial password leak!).
    let payload_cap1 = InnerVaultPayload {
        encrypted: false,
        folders: Vec::new(),
        items: vec![InnerItem {
            id: "cap1-item".to_owned(),
            item_type: 1,
            folder_id: None,
            name: "Cap1WithTotp".to_owned(),
            notes: None,
            revision_date: Some("2026-12-01T00:00:00Z".to_owned()),
            password_history: None,
            login: Some(InnerLogin {
                uris: Vec::new(),
                username: Some("u".to_owned()),
                password: Some("Cap1Strong!Pass99".to_owned()),
                totp: Some("JBSWY3DPEHPK3PXP".to_owned()),
                password_revision_date: Some("2026-12-01T00:00:00Z".to_owned()),
            }),
        }],
    };
    let exp1 = build_encrypted_export(
        &payload_cap1,
        SYNTH_MASTER_PASSWORD,
        SYNTH_KDF_SALT,
        KdfParams::pbkdf2(100_000)?,
        "44444444-5555-4666-8777-888888888888",
        [0x12u8; 16],
        [0x34u8; 16],
    )?;

    let cap1_cfg = VaultConfig {
        max_entries: 1,
        mlock_policy: MlockPolicy::Strict,
        ..VaultConfig::default()
    };
    let mut vault1 = StrictVault::from_config(cap1_cfg, policy.clone())?;
    assert_eq!(vault1.vault().entry_count(), 0);
    let err1 = import_bitwarden_export::<bitwarden_lab::shell::hibp_mock::MockHibpClient, _>(
        &exp1,
        SYNTH_MASTER_PASSWORD,
        &mut vault1,
        None,
        &probe,
        cfg_imp,
    );
    assert!(matches!(
        err1,
        Err(ImportError::Vault(VaultError::CapacityExceeded { limit: 1 }))
    ));
    assert_eq!(
        vault1.vault().entry_count(),
        0,
        "failed item MUST leave zero partial entries in capacity-1 vault"
    );

    // 2. Capacity-2 vault: item 1 (1 slot) succeeds, item 2 (password + TOTP = 2 slots) fails ->
    //    ONLY item 1 remains (entry_count == 1, NOT 2!).
    let payload_cap2 = InnerVaultPayload {
        encrypted: false,
        folders: Vec::new(),
        items: vec![
            InnerItem {
                id: "first-ok".to_owned(),
                item_type: 1,
                folder_id: None,
                name: "FirstOnlyPw".to_owned(),
                notes: None,
                revision_date: Some("2026-12-01T00:00:00Z".to_owned()),
                password_history: None,
                login: Some(InnerLogin {
                    uris: Vec::new(),
                    username: Some("u1".to_owned()),
                    password: Some("FirstPass!Only1".to_owned()),
                    totp: None,
                    password_revision_date: Some("2026-12-01T00:00:00Z".to_owned()),
                }),
            },
            InnerItem {
                id: "second-fails".to_owned(),
                item_type: 1,
                folder_id: None,
                name: "SecondPwAndTotp".to_owned(),
                notes: None,
                revision_date: Some("2026-12-01T00:00:00Z".to_owned()),
                password_history: None,
                login: Some(InnerLogin {
                    uris: Vec::new(),
                    username: Some("u2".to_owned()),
                    password: Some("SecondPass!RollBack2".to_owned()),
                    totp: Some("OTPSEEDSECOND9999".to_owned()),
                    password_revision_date: Some("2026-12-01T00:00:00Z".to_owned()),
                }),
            },
        ],
    };
    let exp2 = build_encrypted_export(
        &payload_cap2,
        SYNTH_MASTER_PASSWORD,
        SYNTH_KDF_SALT,
        KdfParams::pbkdf2(100_000)?,
        "55555555-6666-4777-8888-999999999999",
        [0x56u8; 16],
        [0x78u8; 16],
    )?;
    let cap2_cfg = VaultConfig {
        max_entries: 2,
        mlock_policy: MlockPolicy::Strict,
        ..VaultConfig::default()
    };
    let mut vault2 = StrictVault::from_config(cap2_cfg, policy)?;
    let err2 = import_bitwarden_export::<bitwarden_lab::shell::hibp_mock::MockHibpClient, _>(
        &exp2,
        SYNTH_MASTER_PASSWORD,
        &mut vault2,
        None,
        &probe,
        cfg_imp,
    );
    assert!(matches!(
        err2,
        Err(ImportError::Vault(VaultError::CapacityExceeded { limit: 2 }))
    ));
    assert_eq!(
        vault2.vault().entry_count(),
        1,
        "item 1 must stay intact while item 2 adds zero partial entries"
    );
    let _ = vault1.burn();
    let _ = vault2.burn();
    Ok(())
}

#[test]
fn a8_unicode_cyrillic_folders_and_calendar_leap_year_validation() {
    // Neutral domain + no TOTP: Cyrillic folder names MUST classify via Unicode `.to_lowercase()`.
    assert_eq!(
        classify_account(Some("neutral.example.test"), Some("Банки"), false),
        AccountClass::Bank
    );
    assert_eq!(
        classify_account(Some("neutral.example.test"), Some("БАНКИ"), false),
        AccountClass::Bank
    );
    assert_eq!(
        classify_account(Some("neutral.example.test"), Some("Госуслуги"), false),
        AccountClass::Government
    );
    assert_eq!(
        classify_account(Some("neutral.example.test"), Some("ГОСУСЛУГИ"), false),
        AccountClass::Government
    );
    assert_eq!(
        classify_account(
            Some("neutral.example.test"),
            Some("Двухфакторная защита"),
            false
        ),
        AccountClass::SecondFactor
    );
    assert_eq!(
        classify_account(Some("neutral.example.test"), Some("Сервисы"), false),
        AccountClass::Standard
    );

    // Invalid calendar dates MUST be rejected -> None / AgeBucket::Unknown.
    for bad in [
        "2026-02-31T00:00:00Z",
        "2026-02-29T00:00:00Z",
        "2100-02-29T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "2026-06-31T00:00:00Z",
        "2026-00-10T00:00:00Z",
        "2026-01-00T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "+202-01-01T00:00:00Z",
    ] {
        assert_eq!(
            parse_iso_date_to_epoch_days(bad),
            None,
            "invalid calendar date {bad} must be rejected"
        );
        assert_eq!(
            classify_age(Some(bad), None, SYNTH_NOW_EPOCH_DAYS),
            AgeBucket::Unknown
        );
    }

    // Valid leap days and month boundaries MUST be accepted.
    assert_eq!(parse_iso_date_to_epoch_days("1970-01-01"), Some(0));
    assert_eq!(
        parse_iso_date_to_epoch_days("2026-12-24T00:00:00Z"),
        Some(SYNTH_NOW_EPOCH_DAYS)
    );
    let leap_2024 = parse_iso_date_to_epoch_days("2024-02-29T12:00:00Z");
    let mar1_2024 = parse_iso_date_to_epoch_days("2024-03-01T12:00:00Z");
    assert!(leap_2024.is_some());
    assert_eq!(leap_2024.map(|d| d + 1), mar1_2024);
    assert!(parse_iso_date_to_epoch_days("2000-02-29T00:00:00Z").is_some());
    assert!(parse_iso_date_to_epoch_days("2026-02-28T00:00:00Z").is_some());
    assert!(parse_iso_date_to_epoch_days("2026-04-30T00:00:00Z").is_some());
}

struct CountingHibpClient {
    replies: BTreeMap<Sha1Prefix, Result<Vec<u8>, HibpClientError>>,
    fetches: Vec<Sha1Prefix>,
}

impl HibpRangeClient for CountingHibpClient {
    fn fetch_range(&mut self, req: &HibpRangeRequest) -> Result<Vec<u8>, HibpClientError> {
        self.fetches.push(req.prefix());
        match self.replies.get(&req.prefix()) {
            Some(Ok(body)) => Ok(body.clone()),
            Some(Err(err)) => Err(*err),
            None => Ok(build_padded_range(&[], MOCK_PADDED_LINES)),
        }
    }
}

#[test]
fn a8_organizer_unavailable_outranks_clean_and_d3_hibp_prefix_grouping_checks_invalid_tail()
-> TestRes {
    // 1. Organizer urgency & action: HibpStatus::Unavailable MUST strictly outrank Clean and NEVER
    //    masquerade as Action::Keep.
    let u_clean = map_urgency(HibpStatus::Clean, StrengthBucket::Strong, AgeBucket::Fresh);
    let u_unavail = map_urgency(
        HibpStatus::Unavailable,
        StrengthBucket::Strong,
        AgeBucket::Fresh,
    );
    let u_breached = map_urgency(
        HibpStatus::Breached {
            count_bucket: CountBucket::Low,
        },
        StrengthBucket::Strong,
        AgeBucket::Fresh,
    );
    assert!(u_unavail > u_clean);
    assert!(u_breached > u_unavail);
    assert_eq!(u_clean, PriorityUrgency::Routine);
    assert_eq!(u_unavail, PriorityUrgency::VerifyHibp);

    let h_clean = SecretHandle::parse(&["{{", "ref:sec_11112222", "}}"].concat())?;
    let h_unavail = SecretHandle::parse(&["{{", "ref:sec_33334444", "}}"].concat())?;
    let meta = vec![
        VaultItemMeta {
            item_id: LocalItemId::from_seq(1)?,
            handle: h_clean,
            etld_plus_one: Some("clean-one.test".to_owned()),
            exact_origin_handle: None,
            reuse_group: 0,
            strength_bucket: StrengthBucket::Strong,
            age_bucket: AgeBucket::Fresh,
            has_totp: false,
            account_class: AccountClass::Standard,
            site_status: SiteStatus::Live,
            hibp_status: HibpStatus::Clean,
        },
        VaultItemMeta {
            item_id: LocalItemId::from_seq(2)?,
            handle: h_unavail,
            etld_plus_one: Some("unavail-two.test".to_owned()),
            exact_origin_handle: None,
            reuse_group: 1,
            strength_bucket: StrengthBucket::Strong,
            age_bucket: AgeBucket::Fresh,
            has_totp: false,
            account_class: AccountClass::Standard,
            site_status: SiteStatus::Live,
            hibp_status: HibpStatus::Unavailable,
        },
    ];
    let org = run_organizer(&meta)?;
    assert_eq!(org.summary.keep, 1);
    assert_eq!(org.summary.human_review, 1);
    assert_eq!(org.summary.hibp_unavailable, 1);
    let first = org.items.first().ok_or("missing item 0")?;
    let second = org.items.get(1).ok_or("missing item 1")?;
    assert_eq!(first.suggestion.action, Action::Keep);
    assert_eq!(first.urgency, PriorityUrgency::Routine);
    assert_eq!(second.suggestion.action, Action::HumanReview);
    assert_eq!(second.hibp_status, HibpStatus::Unavailable);
    assert_eq!(second.urgency, PriorityUrgency::VerifyHibp);

    // 2. D3 prefix grouping: single fetch & single parse per prefix + invalid tail line poisons
    //    the entire group (including an earlier matched suffix) as Unavailable.
    let pw1 = "GroupPrefixPassA!2026";
    let (prefix_a, suf1) = split_sha1_prefix_suffix(&sha1_hex_upper_zeroizing(pw1.as_bytes()))?;
    let pw2 = "GroupPrefixPassB!2026";
    let (prefix_b, suf2) = split_sha1_prefix_suffix(&sha1_hex_upper_zeroizing(pw2.as_bytes()))?;
    assert_ne!(prefix_a, prefix_b);

    // Valid response with 820 lines vs truncated 800-line prefix against expected_len, and malformed tail!
    let full_820 = build_padded_range(&[(*suf1, 55)], MIN_PADDED_HIBP_LINES + 20);
    let mut poisoned_tail = full_820.clone();
    poisoned_tail.extend_from_slice(b"MALFORMED_TAIL_NO_COLON\r\n");
    let group_tail = evaluate_hibp_range_group(&poisoned_tail, None, &[&*suf1, &*suf2]);
    assert_eq!(group_tail, vec![HibpStatus::Unavailable, HibpStatus::Unavailable]);

    // Expected length mismatch on a truncated-but-800-line slice fails closed as Unavailable!
    let trunc_800 = build_padded_range(&[], MIN_PADDED_HIBP_LINES);
    let group_len_mismatch =
        evaluate_hibp_range_group(&trunc_800, Some(full_820.len()), &[&*suf1]);
    assert_eq!(group_len_mismatch, vec![HibpStatus::Unavailable]);

    // End-to-end importer prefix grouping: 3 items (2 sharing prefix_a, 1 on prefix_b) -> 2 fetches!
    let payload = InnerVaultPayload {
        encrypted: false,
        folders: Vec::new(),
        items: vec![
            make_login_item("g1", pw1),
            make_login_item("g2", pw1),
            make_login_item("g3", pw2),
        ],
    };
    let exp = build_encrypted_export(
        &payload,
        SYNTH_MASTER_PASSWORD,
        SYNTH_KDF_SALT,
        KdfParams::pbkdf2(100_000)?,
        "66666666-7777-4888-8999-aaaaaaaaaaaa",
        [0x9au8; 16],
        [0xbcu8; 16],
    )?;
    let mut replies = BTreeMap::new();
    replies.insert(prefix_a, Ok(full_820));
    replies.insert(prefix_b, Ok(poisoned_tail));
    let mut client = CountingHibpClient {
        replies,
        fetches: Vec::new(),
    };
    let policy = SinkPolicy::from_allowed([LocalBrowserAutofill::sink_id()?]);
    let mut vault = StrictVault::new(policy)?;
    let probe = MockSiteProbe::from_map(BTreeMap::new());
    let rep = import_bitwarden_export(
        &exp,
        SYNTH_MASTER_PASSWORD,
        &mut vault,
        Some(&mut client),
        &probe,
        ImportConfig {
            now_ms: 50,
            now_epoch_days: SYNTH_NOW_EPOCH_DAYS,
            plaintext_policy: PlaintextPolicy::Reject,
        },
    )?;
    assert_eq!(rep.unique_hibp_prefixes, 2);
    assert_eq!(client.fetches.len(), 2);
    assert_eq!(
        rep.items.first().ok_or("g1")?.hibp_status,
        HibpStatus::Breached {
            count_bucket: CountBucket::Low
        }
    );
    assert_eq!(
        rep.items.get(1).ok_or("g2")?.hibp_status,
        HibpStatus::Breached {
            count_bucket: CountBucket::Low
        }
    );
    assert_eq!(
        rep.items.get(2).ok_or("g3")?.hibp_status,
        HibpStatus::Unavailable
    );
    let _ = vault.burn();
    Ok(())
}

fn make_login_item(id: &str, pw: &str) -> InnerItem {
    InnerItem {
        id: id.to_owned(),
        item_type: 1,
        folder_id: None,
        name: id.to_owned(),
        notes: None,
        revision_date: Some("2026-12-01T00:00:00Z".to_owned()),
        password_history: None,
        login: Some(InnerLogin {
            uris: vec![InnerUri {
                uri: Some(format!("https://{id}.prefix-group.test/login")),
            }],
            username: Some("u".to_owned()),
            password: Some(pw.to_owned()),
            totp: None,
            password_revision_date: Some("2026-12-01T00:00:00Z".to_owned()),
        }),
    }
}
