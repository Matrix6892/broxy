//! Unit tests for `cmd_canary` fail-closed corpus validation (including required `S2_e4_docs` labels).
use super::*;
use broxy_gate2d::domain::wire::Kind;

fn mk_row(id: &str, tier: &str, local_audit_only: bool, pol: &str, has_gold: bool) -> CanaryRow {
    CanaryRow {
        id: id.into(),
        tier: tier.into(),
        local_audit_only,
        stratum: "S1".into(),
        pair_id: None,
        polarity: pol.into(),
        text: "sample text".into(),
        gold_spans: if has_gold {
            vec![Hit {
                substring: "sample".into(),
                kind: Kind::Person,
            }]
        } else {
            Vec::new()
        },
        gold_entity_types: Vec::new(),
        must_preserve_tokens: Vec::new(),
        doctor_probe: false,
    }
}

#[test]
fn rejects_mixed_tier_and_structural_violations_fail_closed() {
    let mixed = vec![
        mk_row("r1", "dev", false, "clean", false),
        mk_row("r2", "audit", true, "clean", false),
    ];
    assert!(validate_canary_rows(&mixed, None).is_err());

    let valid_dev = vec![mk_row("r1", "dev", false, "sensitive", true)];
    assert_eq!(
        validate_canary_rows(&valid_dev, Some("dev")).ok().as_deref(),
        Some("dev")
    );
    assert!(validate_canary_rows(&valid_dev, Some("audit")).is_err());

    let missing_gold = vec![mk_row("r1", "dev", false, "sensitive", false)];
    assert!(validate_canary_rows(&missing_gold, Some("dev")).is_err());

    let audit_no_flag = vec![mk_row("r1", "audit", false, "clean", false)];
    assert!(validate_canary_rows(&audit_no_flag, Some("audit")).is_err());

    let mut bad_types = mk_row("r1", "audit", true, "sensitive", true);
    bad_types.gold_entity_types = vec!["URL".into(), "STREET".into()];
    assert!(validate_canary_rows(&[bad_types], Some("audit")).is_err());
}

#[test]
fn rejects_missing_or_partial_sensitive_s2_e4_docs_labels_fail_closed() {
    let mk_s2 = |id: &str, labels: Vec<String>| {
        let mut row = mk_row(id, "audit", true, "sensitive", true);
        row.stratum = "S2_e4_docs".into();
        row.gold_entity_types = labels;
        row
    };

    // Sensitive S2_e4_docs row missing gold_entity_types must fail closed.
    assert!(validate_canary_rows(&[mk_s2("aud-s2-e4-001", Vec::new())], Some("audit")).is_err());

    // Valid sensitive S2_e4_docs row with matching gold_entity_types passes.
    assert_eq!(
        validate_canary_rows(&[mk_s2("aud-s2-e4-002", vec!["STREET".into()])], Some("audit"))
            .ok()
            .as_deref(),
        Some("audit")
    );

    // Dropping labels from 1 of 2 sensitive S2 rows (29/30 scenario) fails closed.
    assert!(
        validate_canary_rows(
            &[
                mk_s2("aud-s2-e4-002", vec!["STREET".into()]),
                mk_s2("aud-s2-e4-001", Vec::new()),
            ],
            Some("audit")
        )
        .is_err()
    );

    // Empty-string label tag fails closed.
    assert!(validate_canary_rows(&[mk_s2("aud-s2-e4-003", vec!["   ".into()])], Some("audit")).is_err());

    // Clean S2_e4_docs row has empty gold_spans and empty gold_entity_types -> passes.
    let mut s2_clean = mk_row("aud-s2-e4-004", "audit", true, "clean", false);
    s2_clean.stratum = "S2_e4_docs".into();
    assert_eq!(
        validate_canary_rows(&[s2_clean], Some("audit"))
            .ok()
            .as_deref(),
        Some("audit")
    );
}
