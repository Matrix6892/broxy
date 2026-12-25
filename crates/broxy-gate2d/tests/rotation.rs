use broxy_gate2d::{
    domain::vault::{LocalBrowserAutofill, Pending},
    shell::rotation::{LocalRotation, Stop, rotate},
};
use broxy_ru_pii::{LocalSink, TypedScopedCap};
use broxy_vault::{RefKind, SinkPolicy, Vault, VaultConfig};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scenario {
    Success,
    Cancel,
    Redirect,
    Duplicate,
    LostResponse,
    LostCommit,
}
struct Fake {
    scenario: Scenario,
    events: Vec<&'static str>,
}
const ORIGIN: &str = "https://example.test";
impl LocalRotation for Fake {
    type Ticket = ();
    fn current_origin(&self) -> Result<String, Stop> {
        if self.scenario == Scenario::Redirect && self.events.contains(&"saved") {
            return Ok("https://other.test".into());
        }
        Ok(ORIGIN.into())
    }
    fn confirm(&mut self, _: &str) -> Result<(), Stop> {
        self.events.push("confirm");
        if self.scenario == Scenario::Cancel {
            return Err(Stop::OwnerRequired);
        }
        Ok(())
    }
    fn prepare_once(&mut self, _: &str) -> Result<(), Stop> {
        if self.scenario == Scenario::Duplicate {
            return Err(Stop::RecoveryRequired);
        }
        self.events.push("saved");
        Ok(())
    }
    fn submit_and_verify(&mut self, _: &(), _: &str) -> Result<(), Stop> {
        self.events.push("submit");
        if self.scenario == Scenario::LostResponse {
            return Err(Stop::Storage);
        }
        self.events.push("verified");
        Ok(())
    }
    fn commit(&mut self, _: ()) -> Result<(), Stop> {
        if self.scenario == Scenario::LostCommit {
            return Err(Stop::Storage);
        }
        self.events.push("committed");
        Ok(())
    }
}

#[test]
fn no_submit_before_save_or_replay_on_uncertainty() -> Result<(), Box<dyn std::error::Error>> {
    use Scenario::*;
    let policy = SinkPolicy::from_allowed([LocalBrowserAutofill::sink_id()?]);
    let mut vault = Vault::new(VaultConfig::default())?.with_sink_policy(policy);
    let handle = vault.put(RefKind::Pii, ORIGIN.as_bytes(), 0)?;
    let events = ["confirm", "saved", "submit", "verified", "committed"];
    for (scenario, result, n) in [
        (Success, Ok(()), 5),
        (Cancel, Err(Stop::OwnerRequired), 1),
        (Duplicate, Err(Stop::RecoveryRequired), 1),
        (Redirect, Err(Stop::RecoveryRequired), 2),
        (LostResponse, Err(Stop::RecoveryRequired), 3),
        (LostCommit, Err(Stop::RecoveryRequired), 4),
    ] {
        let mut fake = Fake {
            scenario,
            events: Vec::new(),
        };
        let cap = TypedScopedCap::<LocalBrowserAutofill>::mint(&vault, handle.to_owned())?;
        let pending = Pending::bind(cap, ORIGIN.into())?;
        assert_eq!(rotate(&mut fake, pending, &mut vault, 1), result);
        assert_eq!(fake.events, events.get(..n).ok_or("event prefix")?);
    }
    Ok(())
}
