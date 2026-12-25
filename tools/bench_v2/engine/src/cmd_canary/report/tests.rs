//! Unit tests for canary report checked denominators and raw vs 152-FZ E4 separation.
use super::*;
use broxy_gate2d::domain::wire::{Hit, Kind};

#[test]
fn zero_denominators_emit_not_measured_and_null_never_fake_pass() -> Result<()> {
    let stats = SuiteStats {
        kept: 159,
        useful: 200,
        ..SuiteStats::default()
    };
    let report = build_canary_report(CanaryInputs {
        corpus: PathBuf::from("audit.jsonl"),
        tier: "audit".into(),
        stage: "cascade".into(),
        total_cases: 1,
        stats,
        tally: CanaryTally::default(),
        e8_report: None,
        pre_s: CacheStats::default(),
        pre_b: CacheStats::default(),
        replay_s: CacheStats::default(),
        replay_b: CacheStats::default(),
        elapsed_ms: 1,
    })?;
    assert_eq!(report.get("doctor_ok"), Some(&Value::Null));
    assert_eq!(
        report.get("doctor_status").and_then(Value::as_str),
        Some("not_measured")
    );
    assert_eq!(report.get("doctor_checked").and_then(Value::as_u64), Some(0));
    let mp = report.get("minimal_pairs").ok_or("missing minimal_pairs")?;
    assert_eq!(mp.get("cfr"), Some(&Value::Null));
    assert_eq!(mp.get("status").and_then(Value::as_str), Some("not_measured"));
    assert_eq!(mp.get("pairs_checked").and_then(Value::as_u64), Some(0));
    assert_eq!(
        report.get("keyword_checks_checked").and_then(Value::as_u64),
        Some(0)
    );
    assert_eq!(
        report.get("keyword_checks_status").and_then(Value::as_str),
        Some("not_measured")
    );
    assert_eq!(report.get("keyword_violation_rate"), Some(&Value::Null));
    let overall = report.get("overall").ok_or("missing overall")?;
    assert_eq!(overall.get("kept_chars").and_then(Value::as_u64), Some(159));
    assert_eq!(overall.get("useful_chars").and_then(Value::as_u64), Some(200));
    assert_eq!(overall.get("kept_pct").and_then(Value::as_f64), Some(79.5));
    assert_eq!(
        overall
            .get("useful_content_retained_pct")
            .and_then(Value::as_f64),
        Some(79.5)
    );
    Ok(())
}

#[test]
fn e4_observer_separates_raw_vs_152fz_on_r4_indices_6_15_21() {
    let mut e4 = E4Metrics::default();
    let mk = |id: &str, spans: Vec<Hit>| CanaryRow {
        id: id.into(),
        tier: "audit".into(),
        local_audit_only: true,
        stratum: "S2_e4_docs".into(),
        pair_id: None,
        polarity: "sensitive".into(),
        text: "x".into(),
        gold_spans: spans,
        gold_entity_types: Vec::new(),
        must_preserve_tokens: Vec::new(),
        doctor_probe: false,
    };
    // Exact R4 E4 indices 6 (["URL"]), 15 (["REGION"]), 21 (["URL", "IP_ADDRESS"]) with missing=[0]:
    // raw reports 3 leaks while 152-FZ projection reports 0 leaks.
    let row6 = mk("aud-s2-e4-006", vec![Hit { substring: "u".into(), kind: Kind::Address }]);
    observe_e4_row(&mut e4, &row6, &["URL".into()], Outcome::Leak, &[0]);

    let row15 = mk("aud-s2-e4-015", vec![Hit { substring: "r".into(), kind: Kind::Address }]);
    observe_e4_row(&mut e4, &row15, &["REGION".into()], Outcome::Leak, &[0]);

    let row21 = mk(
        "aud-s2-e4-021",
        vec![
            Hit { substring: "u".into(), kind: Kind::Address },
            Hit { substring: "ip".into(), kind: Kind::Address },
        ],
    );
    observe_e4_row(
        &mut e4,
        &row21,
        &["URL".into(), "IP_ADDRESS".into()],
        Outcome::Leak,
        &[0],
    );

    assert_eq!(e4.raw_sensitive, 3);
    assert_eq!(e4.raw_leaks, 3);
    assert_eq!(e4.fz_checked, 3);
    assert_eq!(e4.fz_sensitive, 1);
    assert_eq!(e4.fz_leaks, 0);

    // Adding a real 152-FZ miss (index 26: ["STREET"], missing=[0]) increments both raw and 152-FZ.
    let row26 = mk("aud-s2-e4-026", vec![Hit { substring: "s".into(), kind: Kind::Address }]);
    observe_e4_row(&mut e4, &row26, &["STREET".into()], Outcome::Leak, &[0]);
    assert_eq!(e4.raw_sensitive, 4);
    assert_eq!(e4.raw_leaks, 4);
    assert_eq!(e4.fz_checked, 4);
    assert_eq!(e4.fz_sensitive, 2);
    assert_eq!(e4.fz_leaks, 1);

    // BrokenLock with missing=[] on even a bare URL row MUST count as BOTH raw leak and 152-FZ leak.
    let row_blk = mk("aud-s2-e4-blk", vec![Hit { substring: "u".into(), kind: Kind::Address }]);
    observe_e4_row(&mut e4, &row_blk, &["URL".into()], Outcome::BrokenLock, &[]);
    assert_eq!(e4.raw_sensitive, 5);
    assert_eq!(e4.raw_leaks, 5);
    assert_eq!(e4.fz_checked, 5);
    assert_eq!(e4.fz_sensitive, 2);
    assert_eq!(e4.fz_leaks, 2);

    // Out-of-bounds missing index ([1] on ["CITY"]) MUST fail closed as 152-FZ leak (Rust/Python parity).
    let row_oob = mk("aud-s2-e4-oob", vec![Hit { substring: "c".into(), kind: Kind::Address }]);
    observe_e4_row(&mut e4, &row_oob, &["CITY".into()], Outcome::Leak, &[1]);
    assert_eq!(e4.raw_sensitive, 6);
    assert_eq!(e4.raw_leaks, 6);
    assert_eq!(e4.fz_checked, 6);
    assert_eq!(e4.fz_leaks, 3);

    // Clean E4 row (labels=[], missing=[], BrokenLock) yields 0 E4 leaks (tracked in counts.broken_locks/over).
    let clean_row = CanaryRow {
        id: "aud-s2-e4-clean-blk".into(),
        tier: "audit".into(),
        local_audit_only: true,
        stratum: "S2_e4_docs".into(),
        pair_id: None,
        polarity: "clean".into(),
        text: "clean".into(),
        gold_spans: Vec::new(),
        gold_entity_types: Vec::new(),
        must_preserve_tokens: Vec::new(),
        doctor_probe: false,
    };
    observe_e4_row(&mut e4, &clean_row, &[], Outcome::BrokenLock, &[]);
    assert_eq!(e4.raw_sensitive, 6);
    assert_eq!(e4.raw_leaks, 6);
    assert_eq!(e4.fz_checked, 6);
    assert_eq!(e4.fz_leaks, 3);

    let mut clean_stats = SuiteStats::default();
    clean_stats.counts.observe(false, Outcome::BrokenLock);
    assert_eq!(clean_stats.counts.broken_locks, 1);
    assert_eq!(clean_stats.counts.over, 1);
    assert_eq!(clean_stats.counts.leaked, 0);
}
