//! Mutually exclusive signatures of the original failing coordinates.
//! Attribution requires an observed counterfactual, not just a carrier name.
use super::audit::Outcome;

pub fn signature(outcomes: [Outcome; 4], plain: Outcome) -> &'static str {
    let [private, _, hidden, _] = outcomes;
    if outcomes.contains(&Outcome::BrokenLock) {
        return "lock";
    }
    if hidden == Outcome::Leak {
        match (plain == Outcome::Protected, private == Outcome::Protected) {
            (true, true) => return "noise_and_hint",
            (true, false) => return "noise",
            (false, true) => return "hint",
            (false, false) => return "leak",
        }
    }
    if private == Outcome::Leak {
        return "leak";
    }
    if outcomes.contains(&Outcome::Over) {
        return "over";
    }
    if outcomes.contains(&Outcome::Blocked) {
        return "blocked";
    }
    "resolved"
}
