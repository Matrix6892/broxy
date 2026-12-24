use broxy_gate2d::domain::{
    audit::Outcome::{Blocked, Kept, Leak, Over, Protected},
    slice::signature,
};
#[test]
fn attribution_needs_a_matching_control() {
    assert_eq!(
        signature([Protected, Kept, Leak, Kept], Protected),
        "noise_and_hint"
    );
    assert_eq!(signature([Protected, Kept, Leak, Kept], Leak), "hint");
    assert_eq!(signature([Leak, Kept, Leak, Blocked], Protected), "noise");
    assert_eq!(signature([Leak, Over, Leak, Kept], Leak), "leak");
}
#[test]
fn denial_is_not_redaction_or_leakage() {
    assert_eq!(
        signature([Blocked, Kept, Blocked, Kept], Blocked),
        "blocked"
    );
    assert_eq!(
        signature([Protected, Over, Protected, Kept], Protected),
        "over"
    );
    assert_eq!(
        signature([Protected, Kept, Protected, Kept], Protected),
        "resolved"
    );
}
