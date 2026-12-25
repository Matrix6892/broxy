//! Deterministic offline mocks for `SiteRotationAdapter` and `VaultCasStore` covering all 14 WAL fault scenarios.

use crate::domain::wal::{LoginProbe, ValidId};
use crate::shell::rotation::{
    CasError, SiteRotationAdapter, SiteSubmitError, StoredItem, VaultCasStore,
};
use broxy_gate2d::shell::rotation::Stop;
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Configurable mock site adapter for deterministic fault injection (zero live network).
pub struct MockSiteAdapter {
    pub initial_origin: String,
    pub origin_after_confirm: Option<String>,
    pub cancel_owner: bool,
    pub submit_behavior: MockSubmitBehavior,
    pub active_site_password: Zeroizing<Vec<u8>>,
    pub force_login_reject_all: bool,
    pub transport_error_for_candidate: Option<Zeroizing<Vec<u8>>>,
    confirmed: bool,
    pub submit_count: usize,
    pub fresh_login_checks: usize,
}

/// Controls how `MockSiteAdapter::submit_password_change` behaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockSubmitBehavior {
    ApplyAndSucceed,
    /// Server applies the new password, then network drops before response reaches client.
    ApplyThenLostResponse,
    /// Network drops before server applies the new password (server keeps `prev`).
    KeepPrevThenLostResponse,
    /// Server is left unreachable/locked so neither `new` nor `prev` login succeeds.
    LostResponseNeitherWorks,
}

impl MockSiteAdapter {
    #[must_use]
    pub fn new(origin: &str, current_password: &[u8]) -> Self {
        Self {
            initial_origin: origin.to_owned(),
            origin_after_confirm: None,
            cancel_owner: false,
            submit_behavior: MockSubmitBehavior::ApplyAndSucceed,
            active_site_password: Zeroizing::new(current_password.to_vec()),
            force_login_reject_all: false,
            transport_error_for_candidate: None,
            confirmed: false,
            submit_count: 0,
            fresh_login_checks: 0,
        }
    }
}

impl SiteRotationAdapter for MockSiteAdapter {
    fn current_origin(&self) -> Result<String, Stop> {
        if self.confirmed
            && let Some(ref redirected) = self.origin_after_confirm
        {
            return Ok(redirected.clone());
        }
        Ok(self.initial_origin.clone())
    }

    fn confirm_owner(
        &mut self,
        _origin: &str,
        _item_id: &ValidId,
        _base_rev: u64,
    ) -> Result<(), Stop> {
        if self.cancel_owner {
            return Err(Stop::OwnerRequired);
        }
        self.confirmed = true;
        Ok(())
    }

    fn submit_password_change(
        &mut self,
        _origin: &str,
        prev_secret: &[u8],
        new_secret: &[u8],
    ) -> Result<(), SiteSubmitError> {
        self.submit_count += 1;
        let matches_current = self.active_site_password.len() == prev_secret.len()
            && bool::from(self.active_site_password.as_slice().ct_eq(prev_secret));
        if !matches_current {
            return Err(SiteSubmitError::LoginRejected);
        }
        match self.submit_behavior {
            MockSubmitBehavior::ApplyAndSucceed => {
                self.active_site_password = Zeroizing::new(new_secret.to_vec());
                Ok(())
            }
            MockSubmitBehavior::ApplyThenLostResponse => {
                self.active_site_password = Zeroizing::new(new_secret.to_vec());
                Err(SiteSubmitError::LostResponse)
            }
            MockSubmitBehavior::KeepPrevThenLostResponse => Err(SiteSubmitError::LostResponse),
            MockSubmitBehavior::LostResponseNeitherWorks => {
                self.force_login_reject_all = true;
                Err(SiteSubmitError::LostResponse)
            }
        }
    }

    fn verify_fresh_login(&mut self, _origin: &str, candidate: &[u8]) -> LoginProbe {
        self.fresh_login_checks += 1;
        if let Some(ref target) = self.transport_error_for_candidate
            && target.len() == candidate.len()
            && bool::from(target.as_slice().ct_eq(candidate))
        {
            return LoginProbe::TransportError;
        }
        if self.force_login_reject_all {
            return LoginProbe::AuthRejected;
        }
        let ok = self.active_site_password.len() == candidate.len()
            && bool::from(self.active_site_password.as_slice().ct_eq(candidate));
        if ok {
            LoginProbe::Accepted
        } else {
            LoginProbe::AuthRejected
        }
    }
}

/// Fault behavior for `MockVaultStore::compare_and_swap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockCasFault {
    None,
    /// Applies the CAS write to storage, then returns `Err(CasError::LostCommit)` once.
    ApplyThenLostCommitOnce,
    /// Before CAS runs, simulates an external writer advancing revision to a different secret.
    SimulateExternalConcurrentWriteOnce,
}

/// In-memory CAS vault store with read-back tracking and fault injection.
pub struct MockVaultStore {
    items: BTreeMap<ValidId, (u64, Zeroizing<Vec<u8>>)>,
    pub cas_fault: MockCasFault,
    fault_fired: bool,
    pub cas_attempts: usize,
    pub read_count: usize,
}

impl MockVaultStore {
    #[must_use]
    pub fn with_item(item_id: ValidId, rev: u64, secret: &[u8]) -> Self {
        let mut items = BTreeMap::new();
        items.insert(item_id, (rev, Zeroizing::new(secret.to_vec())));
        Self {
            items,
            cas_fault: MockCasFault::None,
            fault_fired: false,
            cas_attempts: 0,
            read_count: 0,
        }
    }

    /// Reads current `(rev, secret)` for test assertions.
    #[must_use]
    pub fn inspect(&self, item_id: &ValidId) -> Option<(u64, &[u8])> {
        self.items
            .get(item_id)
            .map(|(rev, sec)| (*rev, sec.as_slice()))
    }

    /// Simulates an external concurrent writer advancing an item's revision and secret.
    pub fn force_external_write(&mut self, item_id: &ValidId, new_rev: u64, secret: &[u8]) {
        self.items
            .insert(item_id.clone(), (new_rev, Zeroizing::new(secret.to_vec())));
    }
}

impl VaultCasStore for MockVaultStore {
    fn read_item(&self, item_id: &ValidId) -> Result<StoredItem, CasError> {
        let (rev, sec) = self.items.get(item_id).ok_or(CasError::NotFound)?;
        Ok(StoredItem {
            rev: *rev,
            secret: Zeroizing::new(sec.as_slice().to_vec()),
        })
    }

    fn compare_and_swap(
        &mut self,
        item_id: &ValidId,
        expected_rev: u64,
        new_secret: &[u8],
    ) -> Result<u64, CasError> {
        self.cas_attempts += 1;
        let entry = self.items.get_mut(item_id).ok_or(CasError::NotFound)?;

        if !self.fault_fired && self.cas_fault == MockCasFault::SimulateExternalConcurrentWriteOnce
        {
            self.fault_fired = true;
            entry.0 = entry.0.saturating_add(5);
            entry.1 = Zeroizing::new(b"ExternalConcurrentSecret!999".to_vec());
            return Err(CasError::RevisionMismatch);
        }
        if entry.0 != expected_rev {
            return Err(CasError::RevisionMismatch);
        }

        let next_rev = entry.0.saturating_add(1);
        entry.0 = next_rev;
        entry.1 = Zeroizing::new(new_secret.to_vec());

        if !self.fault_fired && self.cas_fault == MockCasFault::ApplyThenLostCommitOnce {
            self.fault_fired = true;
            return Err(CasError::LostCommit);
        }
        Ok(next_rev)
    }
}
