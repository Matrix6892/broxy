use crate::{
    Failure, Result,
    domain::{LABEL, Page, patch, scan::Reading},
};
use broxy_proxy::{
    BLOCKED_GATE2_MARKER, ContourToggle, FreeTextGuardMode, RuGuardActor, RuGuardConfig,
};
use broxy_ru_pii::{LocalSink, LocalUserUi, RuEntityKind, SemanticToken, TypedScopedCap};
use broxy_vault::{
    MlockPolicy, MonotonicClock, RefKind, SinkPolicy, Vault, VaultConfig, Zeroizing,
};
use std::path::Path;

fn config() -> VaultConfig {
    VaultConfig {
        mlock_policy: MlockPolicy::Strict,
        ..VaultConfig::default()
    }
}
fn verify(socket: &Path, text: &str) -> Result<()> {
    let cfg = RuGuardConfig {
        enabled: ContourToggle::On,
        free_text: FreeTextGuardMode::Gate2UnixSocket(socket.to_owned()),
        wire_micro_tokens: ContourToggle::On,
        ..RuGuardConfig::default()
    };
    // Fresh ledger for a single invoice. Outbound text selects Gate 1 + Gate 2.
    let actor = RuGuardActor::spawn(cfg, config()).map_err(|_| Failure::Guard)?;
    let client = actor.client();
    let wire = client
        .redact_outbound_text(text.as_bytes().to_vec())
        .map_err(|_| Failure::Guard)?;
    if wire == BLOCKED_GATE2_MARKER.as_bytes() {
        return Err(Failure::Gate2);
    }
    if wire != LABEL.as_bytes() {
        return Err(Failure::Unverified);
    }
    let decoded = client
        .decode_inbound_text(wire)
        .map_err(|_| Failure::Guard)?;
    let canonical = std::str::from_utf8(&decoded).map_err(|_| Failure::Unverified)?;
    let token = SemanticToken::parse(canonical).map_err(|_| Failure::Unverified)?;
    if token.kind() != RuEntityKind::InnOrg {
        return Err(Failure::Unverified);
    }
    Ok(())
}

struct Sealed {
    vault: Vault,
    cap: TypedScopedCap<LocalUserUi>,
    clock: MonotonicClock,
    masked: Page,
}

impl Sealed {
    fn seal(page: &Page, reading: &Reading) -> Result<Self> {
        let clock = MonotonicClock::new();
        let sink = LocalUserUi::sink_id().map_err(|_| Failure::Vault)?;
        let mut vault = Vault::new(config())
            .map_err(|_| Failure::Vault)?
            .with_sink_policy(SinkPolicy::from_allowed([sink]));
        let bytes = patch::encode(page, reading)?;
        let handle = vault
            .put(RefKind::Org, &bytes, clock.now_ms())
            .map_err(|_| Failure::Vault)?;
        let cap =
            TypedScopedCap::<LocalUserUi>::mint(&vault, handle).map_err(|_| Failure::Vault)?;
        let mut masked = *page;
        patch::cover(&mut masked, &reading.bounds)?;
        Ok(Self {
            vault,
            cap,
            clock,
            masked,
        })
    }
    fn consume(self, reply: &str) -> Result<(Page, Zeroizing<String>)> {
        let Self {
            mut vault,
            cap,
            clock,
            mut masked,
        } = self;
        let bytes = cap
            .resolve(&mut vault, clock.now_ms())
            .map_err(|_| Failure::Vault)?;
        let answer = patch::restore(&mut masked, bytes, reply)?;
        if vault.burn() != 1 || vault.entry_count() != 0 {
            return Err(Failure::Vault);
        }
        Ok((masked, answer))
    }
}

pub fn roundtrip(socket: &Path, page: &Page, reading: &Reading) -> Result<Page> {
    verify(socket, &reading.text)?;
    let sealed = Sealed::seal(page, reading)?;
    let protected = sealed.masked;
    let (restored, answer) = sealed.consume("OK @O1")?;
    if &restored != page || answer.strip_prefix("OK ") != Some(reading.text.as_str()) {
        return Err(Failure::Restore);
    }
    Ok(protected)
}

#[cfg(test)]
#[path = "../../tests/guard/mod.rs"]
mod tests;
