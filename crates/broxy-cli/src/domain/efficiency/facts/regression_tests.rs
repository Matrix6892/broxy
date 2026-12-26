//! Regression tests for Astra audit findings on `b471da5` and their defect families:
//! 1) Cross-axis homogeneous byte/complete/purpose/drill/reason bounds (and valid neighbors).
//! 2) Report-window merging preserving reasons across primary + overflow at `u64::MAX`.
//! 3) Saturated `(u64::MAX, u64::MAX, bytes)` closure returning `partial` with exact byte gap.

mod saturation;

use serde_json::{Value, json};

use super::*;
use crate::domain::{
    args,
    efficiency::{Day, EnvValue, Event, Flush, History, Labels, ReasonHistory, SignalEnv},
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const FACTS_PROJ: &[&str] = &[
    "log",
    "facts",
    "--field",
    "status",
    "{{ref:log_1|len=10|a..b}}",
    "k01",
];
const GREP_VIEW: &[&str] = &["log", "grep", "-C", "2", "{{ref:log_1|len=10|a..b}}", "err"];
const SLICE_OP: &[&str] = &["log", "slice", "{{ref:log_1|len=10|a..b}}", "1..5"];

fn rec_act(day: &mut Day, views: &mut LogViewDay, argv: &[&str], action: &str, bytes: u64) -> TestResult {
    let cmd = args::parse(argv.iter().map(|&s| s.into()))?;
    let labels = Labels::from_env(&SignalEnv {
        purpose: EnvValue::Absent,
        reason: EnvValue::Absent,
        action: EnvValue::PresentText(action.into()),
        switch: EnvValue::Absent,
    });
    rec_labels(day, views, &cmd, labels, bytes)
}

fn rec_labels(day: &mut Day, views: &mut LogViewDay, cmd: &Command, labels: Labels, bytes: u64) -> TestResult {
    let mut call = Call::start(cmd, labels).ok_or("expected observed command")?;
    call.dispatched();
    let out = Streams { stdout: bytes, stderr: 0 };
    views.observe(&call, Delivery::Complete, out);
    day.record(Event::Finished(call, Delivery::Complete, out, Flush::Ordinary));
    Ok(())
}

fn report_json(shards: &[(&History, &LogViewHistory)]) -> TestResult<Value> {
    Ok(serde_json::to_value(Day::report_with_companions(
        shards,
        &ReasonHistory::new(),
        10,
        7,
    ))?)
}

fn assert_inconsistent(rep: &Value) {
    let lv = &rep["metrics"]["log_views"];
    assert_eq!(lv["status"], "inconsistent", "{lv}");
    assert!(lv["total_views"]["calls"].is_null(), "{lv}");
    assert!(lv["unattributed"]["output_bytes"].is_null(), "{lv}");
    assert!(lv["log_facts"]["planned_check_calls"].is_null(), "{lv}");
    assert!(lv["grep_view"]["forced_rework_calls"].is_null(), "{lv}");
}

fn assert_bounds(node: &Value, lo: f64, hi: f64) {
    assert!(node["lower"].as_f64().is_some_and(|v| (v - lo).abs() < 1e-12), "node={node} lo={lo}");
    assert!(node["upper"].as_f64().is_some_and(|v| (v - hi).abs() < 1e-12), "node={node} hi={hi}");
}

fn mk_day(gv: (u64, u64, u64), lp: Value, ld: Value, dr: Value, rr: Value) -> TestResult<Day> {
    Ok(serde_json::from_value(json!({
        "operations": {"grep_view": {
            "calls": gv.0, "complete": gv.1, "input_bytes": 0, "output_bytes": gv.2, "expanded_bytes": 0
        }},
        "retry_reasons": rr, "drill_reasons": dr,
        "child": {}, "stage": {}, "delivery": {}, "measurement": {},
        "purpose": lp, "reason": {}, "mode_switch": {},
        "log_purpose": lp, "log_drill": ld, "steps": {},
        "raw_input": {"stdout": 0, "stderr": 0}, "raw_output": {"stdout": 0, "stderr": 0},
        "failed_before_spawn": 0, "failed_after_spawn": 0,
        "child_zero_and_output_failed": 0, "capture_abort_requested": 0, "late_flush_failed": 0
    }))?)
}

fn swapped_verify_and_drill(views: &LogViewDay) -> LogViewDay {
    let mut out = LogViewDay { views: views.views.clone(), ..LogViewDay::default() };
    out.verify_calls.insert(LogViewKind::GrepView, 1);
    out.drill_reasons
        .entry(LogViewKind::LogFactsProjected)
        .or_default()
        .insert(Reason::MissingDetail, 1);
    out
}

#[test]
fn finding1_swapped_tags_rejected_by_homogeneous_byte_and_complete_bounds() -> TestResult {
    // Exact Astra case: facts(check) 10 B + grep_view(read:missing_detail) 20 B.
    let (mut day, mut views) = (Day::default(), LogViewDay::default());
    rec_act(&mut day, &mut views, FACTS_PROJ, "check", 10)?;
    rec_act(&mut day, &mut views, GREP_VIEW, "read:missing_detail", 20)?;
    let ok = report_json(&[(&History::from([(10, day)]), &LogViewHistory::from([(10, views.clone())]))])?;
    assert_eq!(ok["metrics"]["log_views"]["status"], "complete");
    assert_eq!(ok["metrics"]["log_views"]["log_facts_projected"]["planned_check_calls"], 1);
    assert_eq!(ok["metrics"]["log_views"]["grep_view"]["forced_rework_calls"], 1);

    let swapped = swapped_verify_and_drill(&views);
    let (mut day2, mut scratch) = (Day::default(), LogViewDay::default());
    rec_act(&mut day2, &mut scratch, FACTS_PROJ, "check", 10)?;
    rec_act(&mut day2, &mut scratch, GREP_VIEW, "read:missing_detail", 20)?;
    assert_inconsistent(&report_json(&[(&History::from([(10, day2)]), &LogViewHistory::from([(10, swapped.clone())]))])?);

    // Unrelated `log slice` (Initial, 5 B) must NOT mask the swap when drill calls are exhausted.
    let (mut day_s, mut scratch_s) = (Day::default(), LogViewDay::default());
    rec_act(&mut day_s, &mut scratch_s, FACTS_PROJ, "check", 10)?;
    rec_act(&mut day_s, &mut scratch_s, GREP_VIEW, "read:missing_detail", 20)?;
    rec_act(&mut day_s, &mut scratch_s, SLICE_OP, "start", 5)?;
    assert_inconsistent(&report_json(&[(&History::from([(10, day_s)]), &LogViewHistory::from([(10, swapped)]))])?);

    // Zero-byte verify swap: facts(check) 0 B + grep_view(read:missing_detail) 20 B.
    let (mut day_z, mut views_z) = (Day::default(), LogViewDay::default());
    rec_act(&mut day_z, &mut views_z, FACTS_PROJ, "check", 0)?;
    rec_act(&mut day_z, &mut views_z, GREP_VIEW, "read:missing_detail", 20)?;
    let swap_z = swapped_verify_and_drill(&views_z);
    assert_inconsistent(&report_json(&[(&History::from([(10, day_z)]), &LogViewHistory::from([(10, swap_z)]))])?);

    // Same-bucket reason swap: missing_detail (10 B) vs capture_gap (20 B) caught via `reason`.
    let (mut day_r, mut views_r) = (Day::default(), LogViewDay::default());
    rec_act(&mut day_r, &mut views_r, FACTS_PROJ, "read:missing_detail", 10)?;
    rec_act(&mut day_r, &mut views_r, GREP_VIEW, "read:capture_gap", 20)?;
    let mut swap_r = LogViewDay { views: views_r.views, ..LogViewDay::default() };
    swap_r.drill_reasons.entry(LogViewKind::LogFactsProjected).or_default().insert(Reason::CaptureGap, 1);
    swap_r.drill_reasons.entry(LogViewKind::GrepView).or_default().insert(Reason::MissingDetail, 1);
    assert_inconsistent(&report_json(&[(&History::from([(10, day_r)]), &LogViewHistory::from([(10, swap_r)]))])?);

    // Complete-call pigeonhole contradiction (byte bounds pass; complete count fails).
    let eff_k = mk_day(
        (4, 3, 10),
        json!({"verify": {"calls": 2, "output_bytes": 0}, "drill": {"calls": 1, "output_bytes": 5}, "retry": {"calls": 1, "output_bytes": 5}}),
        json!({"other": {"calls": 3, "output_bytes": 5}, "forced": {"calls": 1, "output_bytes": 5}}),
        json!({"grep_view": {"missing_detail": 1}}),
        json!({"grep_view": {"other": 1}}),
    )?;
    let comp_k: LogViewDay = serde_json::from_value(json!({
        "views": {
            "log_facts_projected": {"calls": 2, "complete": 2, "output_bytes": 0},
            "grep_view": {"calls": 2, "complete": 1, "output_bytes": 10}
        },
        "verify_calls": {"log_facts_projected": 2},
        "drill_reasons": {"grep_view": {"missing_detail": 1}},
        "retry_reasons": {"grep_view": {"other": 1}}
    }))?;
    assert_inconsistent(&report_json(&[(&History::from([(10, eff_k)]), &LogViewHistory::from([(10, comp_k)]))])?);
    Ok(())
}

#[test]
fn finding1_valid_non_homogeneous_and_boundary_neighbors_never_false_fail() -> TestResult {
    // 1. Indistinguishable equal-byte swap (15 B vs 15 B) stays Complete (no invented conflict).
    let (mut day_eq, mut views_eq) = (Day::default(), LogViewDay::default());
    rec_act(&mut day_eq, &mut views_eq, FACTS_PROJ, "check", 15)?;
    rec_act(&mut day_eq, &mut views_eq, GREP_VIEW, "read:missing_detail", 15)?;
    let swap_eq = swapped_verify_and_drill(&views_eq);
    assert_eq!(
        report_json(&[(&History::from([(10, day_eq)]), &LogViewHistory::from([(10, swap_eq)]))])?["metrics"]["log_views"]["status"],
        "complete"
    );

    // 2. Mixed kind (30 B: 1 verify + 1 drill) + homogeneous verify kind (100 B):
    //    exact 1-byte boundary: verify=100, drill=30 -> Complete; verify=99, drill=31 -> Inconsistent.
    let comp_mix: LogViewDay = serde_json::from_value(json!({
        "views": {
            "log_facts_projected": {"calls": 2, "complete": 2, "output_bytes": 30},
            "grep_view": {"calls": 1, "complete": 1, "output_bytes": 100}
        },
        "verify_calls": {"log_facts_projected": 1, "grep_view": 1},
        "drill_reasons": {"log_facts_projected": {"missing_detail": 1}}
    }))?;
    let eff_ok = mk_day(
        (3, 3, 130),
        json!({"verify": {"calls": 2, "output_bytes": 100}, "drill": {"calls": 1, "output_bytes": 30}}),
        json!({"other": {"calls": 2, "output_bytes": 100}, "forced": {"calls": 1, "output_bytes": 30}}),
        json!({"grep_view": {"missing_detail": 1}}),
        json!({}),
    )?;
    assert_eq!(
        report_json(&[(&History::from([(10, eff_ok)]), &LogViewHistory::from([(10, comp_mix.clone())]))])?["metrics"]["log_views"]["status"],
        "complete"
    );
    let eff_bad = mk_day(
        (3, 3, 130),
        json!({"verify": {"calls": 2, "output_bytes": 99}, "drill": {"calls": 1, "output_bytes": 31}}),
        json!({"other": {"calls": 2, "output_bytes": 99}, "forced": {"calls": 1, "output_bytes": 31}}),
        json!({"grep_view": {"missing_detail": 1}}),
        json!({}),
    )?;
    assert_inconsistent(&report_json(&[(&History::from([(10, eff_bad)]), &LogViewHistory::from([(10, comp_mix)]))])?);

    // 3. `read:filter_failure` maps to `Drill::Other` (not `Forced`), and Verify+Other is valid.
    let (mut day_ff, mut views_ff) = (Day::default(), LogViewDay::default());
    rec_act(&mut day_ff, &mut views_ff, FACTS_PROJ, "read:filter_failure", 15)?;
    let cmd_gv = args::parse(GREP_VIEW.iter().map(|&s| s.into()))?;
    rec_labels(&mut day_ff, &mut views_ff, &cmd_gv, Labels::parse("verify", "other", "unchanged"), 25)?;
    assert_eq!(
        report_json(&[(&History::from([(10, day_ff)]), &LogViewHistory::from([(10, views_ff)]))])?["metrics"]["log_views"]["status"],
        "complete"
    );

    // 4. Mixed kind with 1 failed + 1 complete (20 B) stays Complete for either byte owner.
    let comp_fc: LogViewDay = serde_json::from_value(json!({
        "views": {"log_facts_projected": {"calls": 2, "complete": 1, "output_bytes": 20}},
        "verify_calls": {"log_facts_projected": 1},
        "drill_reasons": {"log_facts_projected": {"missing_detail": 1}}
    }))?;
    for (vb, db) in [(0, 20), (20, 0)] {
        let eff_fc = mk_day(
            (2, 1, 20),
            json!({"verify": {"calls": 1, "output_bytes": vb}, "drill": {"calls": 1, "output_bytes": db}}),
            json!({"other": {"calls": 1, "output_bytes": vb}, "forced": {"calls": 1, "output_bytes": db}}),
            json!({"grep_view": {"missing_detail": 1}}),
            json!({}),
        )?;
        assert_eq!(
            report_json(&[(&History::from([(10, eff_fc)]), &LogViewHistory::from([(10, comp_fc.clone())]))])?["metrics"]["log_views"]["status"],
            "complete"
        );
    }
    Ok(())
}

#[test]
fn finding2_report_merge_preserves_reasons_across_shards_and_days_at_u64_max() -> TestResult {
    let (max, n) = (u64::MAX, u64::MAX - 1);
    let e_pri = mk_day(
        (n, n, n),
        json!({"verify": {"calls": n, "output_bytes": n}}),
        json!({"other": {"calls": n, "output_bytes": n}}),
        json!({}),
        json!({}),
    )?;
    let f_pri: LogViewDay = serde_json::from_value(json!({
        "views": {"grep_view": {"calls": n, "complete": n, "output_bytes": n}},
        "verify_calls": {"grep_view": n}
    }))?;
    let e_ov = mk_day(
        (2, 2, 40),
        json!({"drill": {"calls": 2, "output_bytes": 40}}),
        json!({"forced": {"calls": 2, "output_bytes": 40}}),
        json!({"grep_view": {"missing_detail": 2}}),
        json!({}),
    )?;
    let f_ov: LogViewDay = serde_json::from_value(json!({
        "views": {"grep_view": {"calls": 2, "complete": 2, "output_bytes": 40}},
        "drill_reasons": {"grep_view": {"missing_detail": 2}}
    }))?;
    let rep = report_json(&[
        (&History::from([(10, e_pri)]), &LogViewHistory::from([(10, f_pri)])),
        (&History::from([(10, e_ov)]), &LogViewHistory::from([(10, f_ov)])),
    ])?;
    assert_eq!(rep["metrics"]["log_views"]["status"], "complete");
    assert_eq!(rep["metrics"]["log_views"]["unattributed"], json!({"calls": 0, "complete": 0, "output_bytes": 0}));
    assert_eq!(rep["metrics"]["log_views"]["grep_view"]["forced_rework_calls"], 2);
    assert_eq!(rep["metrics"]["log_views"]["grep_view"]["planned_check_calls"], n);
    assert!(rep["metrics"]["log_views"]["grep_view"]["calls"].is_null());
    assert_eq!(rep["counts"]["drill_reasons"]["grep_view"]["missing_detail"], 2);
    assert_eq!(rep["log_views"]["drill_reasons"]["grep_view"]["missing_detail"], 2);
    assert_eq!(rep["log_views"]["verify_calls"]["grep_view"], n);

    // On-disk `merge` at `calls == u64::MAX` must NOT absorb dropped bytes into saturated verify.
    let mut sat: LogViewDay = serde_json::from_value(json!({
        "views": {"grep_view": {"calls": max, "complete": max, "output_bytes": 10}},
        "verify_calls": {"grep_view": max}
    }))?;
    let delta: LogViewDay = serde_json::from_value(json!({
        "views": {"grep_view": {"calls": 1, "complete": 1, "output_bytes": 20}},
        "drill_reasons": {"grep_view": {"missing_detail": 1}}
    }))?;
    sat.merge(&delta);
    assert_eq!(sat.views.get(&LogViewKind::GrepView).map(|v| v.output_bytes), Some(10));
    assert_eq!(serde_json::from_slice::<LogViewDay>(&serde_json::to_vec(&sat)?)?, sat);
    Ok(())
}

#[test]
fn finding3_saturated_counts_with_exact_byte_gap_reports_partial_not_inconsistent() -> TestResult {
    let max = u64::MAX;
    let comp: LogViewDay = serde_json::from_value(json!({
        "views": {"log_facts_projected": {"calls": max, "complete": max, "output_bytes": 10}},
        "verify_calls": {"log_facts_projected": max}
    }))?;

    // Exact Astra case: legacy (MAX, MAX, 30) vs companion (MAX, MAX, 10) -> Partial with 20 B gap.
    let eff = mk_day(
        (max, max, 30),
        json!({"verify": {"calls": max, "output_bytes": 10}, "drill": {"calls": 1, "output_bytes": 20}}),
        json!({"other": {"calls": max, "output_bytes": 10}, "forced": {"calls": 1, "output_bytes": 20}}),
        json!({}),
        json!({}),
    )?;
    let lv = &report_json(&[(&History::from([(10, eff)]), &LogViewHistory::from([(10, comp.clone())]))])?["metrics"]["log_views"];
    assert_eq!(lv["status"], "partial");
    assert_eq!(lv["total_views"], json!({"calls": null, "complete": null, "output_bytes": 30}));
    assert_eq!(lv["unattributed"], json!({"calls": null, "complete": null, "output_bytes": 20}));
    assert!(lv["log_facts_projected"]["share_of_views"]["lower"].is_null());
    assert_bounds(&lv["log_facts_projected"]["byte_share_of_views"], 1.0 / 3.0, 1.0);

    // Sibling: (MAX, MAX, MAX) vs (MAX, MAX, 10) -> Partial (all axes saturated).
    let eff_all_sat = mk_day(
        (max, max, max),
        json!({"verify": {"calls": max, "output_bytes": 10}, "drill": {"calls": 1, "output_bytes": max}}),
        json!({}),
        json!({}),
        json!({}),
    )?;
    let lv_sat = &report_json(&[(&History::from([(10, eff_all_sat)]), &LogViewHistory::from([(10, comp.clone())]))])?["metrics"]["log_views"];
    assert_eq!(lv_sat["status"], "partial");
    assert_eq!(lv_sat["unattributed"], json!({"calls": null, "complete": null, "output_bytes": null}));

    // Sibling: (MAX, MAX, 10) vs (MAX, MAX, 10) + unattributed 0-byte drill -> Partial (null, null, 0).
    let eff_zb = mk_day(
        (max, max, 10),
        json!({"verify": {"calls": max, "output_bytes": 10}, "drill": {"calls": 1, "output_bytes": 0}}),
        json!({}),
        json!({}),
        json!({}),
    )?;
    let lv_zb = &report_json(&[(&History::from([(10, eff_zb)]), &LogViewHistory::from([(10, comp.clone())]))])?["metrics"]["log_views"];
    assert_eq!(lv_zb["status"], "partial");
    assert_eq!(lv_zb["unattributed"], json!({"calls": null, "complete": null, "output_bytes": 0}));

    // Nearest inconsistent neighbors:
    let comp_10: LogViewDay = serde_json::from_value(json!({"views": {"log_facts_projected": {"calls": max, "complete": 10, "output_bytes": 10}}}))?;
    assert_inconsistent(&report_json(&[(&History::from([(10, mk_day((max, 10, 30), json!({}), json!({}), json!({}), json!({}))?)]), &LogViewHistory::from([(10, comp_10)]))])?);
    let comp_30: LogViewDay = serde_json::from_value(json!({"views": {"log_facts_projected": {"calls": max, "complete": max, "output_bytes": 30}}}))?;
    assert_inconsistent(&report_json(&[(&History::from([(10, mk_day((max, max, 10), json!({}), json!({}), json!({}), json!({}))?)]), &LogViewHistory::from([(10, comp_30)]))])?);
    let eff_bad_v = mk_day(
        (max, max, 30),
        json!({"verify": {"calls": max, "output_bytes": 5}, "drill": {"calls": 1, "output_bytes": 25}}),
        json!({}),
        json!({}),
        json!({}),
    )?;
    assert_inconsistent(&report_json(&[(&History::from([(10, eff_bad_v)]), &LogViewHistory::from([(10, comp)]))])?);
    Ok(())
}
