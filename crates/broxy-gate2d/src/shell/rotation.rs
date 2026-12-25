//! A port for a future local Bitwarden adapter. There is no live browser adapter here.
//! One port instance is bound to one item, its revision, and one operation ID.
//! Passwords and form data stay in the implementation of the port.
use crate::domain::vault::Pending;
use broxy_vault::Vault;

#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    OwnerRequired,
    Origin,
    Storage,
    RecoveryRequired,
}

pub trait LocalRotation {
    type Ticket;

    /// Read the actual top-level browser origin. Require an exact match for the frame too.
    fn current_origin(&self) -> Result<String, Stop>;
    /// Confirm the specific item, origin and revision with the local owner.
    fn confirm(&mut self, origin: &str) -> Result<(), Stop>;
    /// Generate in the trusted vault. Atomically persist the encrypted pending value and
    /// previous revision before returning. Existing, stale or uncertain operations must fail.
    fn prepare_once(&mut self, origin: &str) -> Result<Self::Ticket, Stop>;
    /// Recheck origin, frame and form destination at the action. Do not follow redirects.
    /// Return success only after verifying a fresh login using the pending value.
    fn submit_and_verify(&mut self, ticket: &Self::Ticket, origin: &str) -> Result<(), Stop>;
    /// Atomic compare-and-swap. A failed commit leaves recovery data intact.
    fn commit(&mut self, ticket: Self::Ticket) -> Result<(), Stop>;
}

/// Never retry an ambiguous remote action. Recovery inspects the trusted store.
pub fn rotate<P: LocalRotation>(
    port: &mut P,
    pending: Pending,
    vault: &mut Vault,
    now_ms: u64,
) -> Result<(), Stop> {
    let origin = port.current_origin()?;
    pending
        .authorize(&origin, vault, now_ms)
        .map_err(|_| Stop::Origin)?;
    port.confirm(&origin)?;
    let ticket = port.prepare_once(&origin)?;
    if port.current_origin().as_ref() != Ok(&origin) {
        return Err(Stop::RecoveryRequired);
    }
    port.submit_and_verify(&ticket, &origin)
        .map_err(|_| Stop::RecoveryRequired)?;
    port.commit(ticket).map_err(|_| Stop::RecoveryRequired)
}
