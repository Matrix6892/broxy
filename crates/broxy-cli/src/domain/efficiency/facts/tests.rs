//! Unit tests for validated `LogViewDay` deserialization, per-day/per-shard component-wise
//! closure, per-axis `u64` saturation isolation, two-queue `u128` sums, and `Purpose::Verify`.

use std::collections::BTreeMap;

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
const FACTS_RAW: &[&str] = &["log", "facts", "{{ref:log_1|len=10|a..b}}", "k01"];
const GREP_VIEW: &[&str] = &["log", "grep", "-C", "2", "{{ref:log_1|len=10|a..b}}", "err"];

fn assert_bounds(node: &Value, lo: f64, hi: f64) {
    assert!(
        node["lower"].as_f64().is_some_and(|v| (v - lo).abs() < 1e-12),
        "node={node} lo={lo}"
    );
    assert!(
        node["upper"].as_f64().is_some_and(|v| (v - hi).abs() < 1e-12),
        "node={node} hi={hi}"
    );
}

fn report_lv(shards: &[(&History, &LogViewHistory)]) -> TestResult<Value> {
    let rep = Day::report_with_companions(shards, &ReasonHistory::new(), 10, 7);
    Ok(serde_json::to_value(rep)?["metrics"]["log_views"].clone())
}

fn gv_op(calls: u64, complete: u64, output_bytes: u64) -> Value {
    json!({"calls": calls, "complete": complete, "input_bytes": 0, "output_bytes": output_bytes, "expanded_bytes": 0})
}

fn mk_eff(ops: Value, verify_calls: u64, retry: Value) -> TestResult<Day> {
    let verify_bytes = ops["grep_view"]["output_bytes"].as_u64().unwrap_or(0);
    let v = if verify_calls > 0 {
        json!({"verify": {"calls": verify_calls, "output_bytes": verify_bytes}})
    } else {
        json!({})
    };
    Ok(serde_json::from_value(json!({
        "operations": ops, "retry_reasons": retry, "drill_reasons": {},
        "child": {}, "stage": {}, "delivery": {}, "measurement": {},
        "purpose": v, "reason": {}, "mode_switch": {},
        "log_purpose": v, "log_drill": {}, "steps": {},
        "raw_input": {"stdout": 0, "stderr": 0}, "raw_output": {"stdout": 0, "stderr": 0},
        "failed_before_spawn": 0, "failed_after_spawn": 0,
        "child_zero_and_output_failed": 0, "capture_abort_requested": 0, "late_flush_failed": 0
    }))?)
}

fn assert_all_derived_null(lv: &Value) {
    assert_eq!(lv["status"], "inconsistent");
    for key in ["total_views", "unattributed"] {
        for axis in ["calls", "complete", "output_bytes"] {
            assert!(lv[key][axis].is_null(), "{key}.{axis}: {lv}");
        }
    }
    for slice in ["grep_view", "log_facts", "log_facts_projected", "log_facts_key_only"] {
        assert!(lv[slice]["calls"].is_null(), "{slice}.calls");
        assert!(lv[slice]["planned_check_calls"].is_null(), "{slice}.planned");
        assert!(lv[slice]["share_of_views"]["lower"].is_null());
        assert!(lv[slice]["byte_share_of_views"]["upper"].is_null());
    }
}

#[test]
fn deserialization_rejects_invalid_totals_reasons_orphans_and_accepts_neighbors() -> TestResult {
    let max = u64::MAX;
    for bad in [
        String::from(r#"{"views":{"log_facts_projected":{"calls":0,"complete":0,"output_bytes":28}}}"#),
        String::from(r#"{"views":{"log_facts_projected":{"calls":1,"complete":0,"output_bytes":1}}}"#),
        String::from(r#"{"views":{"grep_view":{"calls":2,"complete":3,"output_bytes":30}}}"#),
        String::from(r#"{"views":{},"verify_calls":{"grep_view":1}}"#),
        String::from(r#"{"views":{},"retry_reasons":{"grep_view":{"planned":1}}}"#),
        String::from(r#"{"views":{},"drill_reasons":{"log_facts_key_only":{"other":1}}}"#),
        String::from(r#"{"views":{"grep_view":{"calls":2,"complete":2,"output_bytes":20}},"verify_calls":{"grep_view":1},"retry_reasons":{"grep_view":{"planned":1}},"drill_reasons":{"grep_view":{"planned":1}}}"#),
        format!(r#"{{"views":{{"grep_view":{{"calls":{max},"complete":{max},"output_bytes":{max}}}}},"retry_reasons":{{"grep_view":{{"planned":{max},"other":1}}}}}}"#),
        format!(r#"{{"views":{{"grep_view":{{"calls":{max},"complete":{max},"output_bytes":{max}}}}},"verify_calls":{{"grep_view":{max}}},"drill_reasons":{{"grep_view":{{"planned":1}}}}}}"#),
        String::from(r#"{"views":{"grep_view":{"calls":1,"complete":1,"output_bytes":10}},"verify_calls":{"grep_view":1,"grep_view":0}}"#),
        String::from(r#"{"views":{},"unknown_field":1}"#),
    ] {
        assert!(serde_json::from_str::<LogViewDay>(&bad).is_err(), "accepted: {bad}");
    }
    assert!(serde_json::from_str::<LogViewTotals>(r#"{"calls":0,"complete":0,"output_bytes":28}"#).is_err());
    assert!(serde_json::from_str::<LogViewTotals>(r#"{"calls":2,"complete":3,"output_bytes":30}"#).is_err());

    for good in [
        String::from(r#"{"views":{"log_facts_projected":{"calls":0,"complete":0,"output_bytes":0}}}"#),
        String::from(r#"{"views":{"log_facts_projected":{"calls":1,"complete":0,"output_bytes":0}}}"#),
        String::from(r#"{"views":{"log_facts_projected":{"calls":1,"complete":1,"output_bytes":28}}}"#),
        String::from(r#"{"views":{"grep_view":{"calls":2,"complete":2,"output_bytes":30}}}"#),
        String::from(r#"{"views":{"grep_view":{"calls":3,"complete":3,"output_bytes":20}},"verify_calls":{"grep_view":1},"retry_reasons":{"grep_view":{"planned":1}},"drill_reasons":{"grep_view":{"planned":1}}}"#),
        format!(r#"{{"views":{{"grep_view":{{"calls":{max},"complete":{max},"output_bytes":{max}}}}},"verify_calls":{{"grep_view":{}}},"retry_reasons":{{"grep_view":{{"planned":1}}}},"drill_reasons":{{"grep_view":{{"other":1}}}}}}"#, max - 2),
    ] {
        assert!(serde_json::from_str::<LogViewDay>(&good)?.is_valid());
    }

    let mut sat: LogViewDay = serde_json::from_str(&format!(
        r#"{{"views":{{"grep_view":{{"calls":{max},"complete":{max},"output_bytes":{max}}}}},"verify_calls":{{"grep_view":{max}}}}}"#
    ))?;
    let delta: LogViewDay = serde_json::from_str(
        r#"{"views":{"grep_view":{"calls":1,"complete":1,"output_bytes":10}},"retry_reasons":{"grep_view":{"planned":1}}}"#,
    )?;
    sat.merge(&delta);
    assert_eq!(serde_json::from_slice::<LogViewDay>(&serde_json::to_vec(&sat)?)?, sat);
    Ok(())
}

#[test]
fn closure_validates_both_triples_and_remainder_per_day_and_shard() -> TestResult {
    let c1110: LogViewDay = serde_json::from_value(json!({"views": {"log_facts_projected": {"calls": 1, "complete": 1, "output_bytes": 10}}}))?;
    let c2110: LogViewDay = serde_json::from_value(json!({"views": {"log_facts_projected": {"calls": 2, "complete": 1, "output_bytes": 10}}}))?;

    // (2,3,30) legacy + (1,1,10) companion -> invalid legacy triple -> Inconsistent & null.
    let bad = mk_eff(json!({"grep_view": gv_op(2, 3, 30)}), 0, json!({}))?;
    assert_all_derived_null(&report_lv(&[(&History::from([(10, bad)]), &LogViewHistory::from([(10, c1110.clone())]))])?);

    // Nearest valid neighbor: (2,2,30) legacy + (1,1,10) companion -> Partial with (1,1,20).
    let ok = mk_eff(json!({"grep_view": gv_op(2, 2, 30)}), 0, json!({}))?;
    let lv_ok = report_lv(&[(&History::from([(10, ok)]), &LogViewHistory::from([(10, c1110.clone())]))])?;
    assert_eq!(lv_ok["status"], "partial");
    assert_eq!(lv_ok["total_views"], json!({"calls": 2, "complete": 2, "output_bytes": 30}));
    assert_eq!(lv_ok["unattributed"], json!({"calls": 1, "complete": 1, "output_bytes": 20}));
    assert_bounds(&lv_ok["log_facts"]["share_of_views"], 0.5, 1.0);
    assert_bounds(&lv_ok["log_facts"]["byte_share_of_views"], 1.0 / 3.0, 1.0);

    // Invalid remainder (0,1,20) from (2,2,30)-(2,1,10), and (1,0,20) from (2,1,30)-(1,1,10).
    let r1 = mk_eff(json!({"grep_view": gv_op(2, 2, 30)}), 0, json!({}))?;
    assert_all_derived_null(&report_lv(&[(&History::from([(10, r1)]), &LogViewHistory::from([(10, c2110)]))])?);
    let r2 = mk_eff(json!({"grep_view": gv_op(2, 1, 30)}), 0, json!({}))?;
    assert_all_derived_null(&report_lv(&[(&History::from([(10, r2)]), &LogViewHistory::from([(10, c1110.clone())]))])?);

    // Cross-shard non-cancellation: shard 1 (2,3,30) + shard 2 (2,1,10) still Inconsistent.
    let s1 = mk_eff(json!({"grep_view": gv_op(2, 3, 30)}), 0, json!({}))?;
    let s2 = mk_eff(json!({"grep_view": gv_op(2, 1, 10)}), 0, json!({}))?;
    assert_all_derived_null(&report_lv(&[
        (&History::from([(10, s1)]), &LogViewHistory::from([(10, c1110.clone())])),
        (&History::from([(10, s2)]), &LogViewHistory::from([(10, c1110)])),
    ])?);
    Ok(())
}

#[test]
fn single_axis_u64_saturation_preserves_exact_neighbor_axes_and_two_queue_u128() -> TestResult {
    let max = u64::MAX;
    // Exact Astra case: (3,3,MAX) legacy + (1,1,MAX) + (1,1,1), plus 1 log slice.
    let eff = mk_eff(json!({"grep_view": gv_op(3, 3, max), "slice": gv_op(1, 1, 100)}), 0, json!({}))?;
    let facts: LogViewDay = serde_json::from_value(json!({"views": {
        "log_facts_projected": {"calls": 1, "complete": 1, "output_bytes": max},
        "grep_view": {"calls": 1, "complete": 1, "output_bytes": 1}
    }}))?;
    let lv = report_lv(&[(&History::from([(10, eff)]), &LogViewHistory::from([(10, facts.clone())]))])?;
    assert_eq!(lv["status"], "partial");
    assert_eq!(lv["total_views"], json!({"calls": 3, "complete": 3, "output_bytes": null}));
    assert_eq!(lv["unattributed"], json!({"calls": 1, "complete": 1, "output_bytes": null}));
    assert_bounds(&lv["log_facts_projected"]["share_of_views"], 1.0 / 3.0, 2.0 / 3.0);
    assert_bounds(&lv["log_facts_projected"]["share_of_logs"], 0.25, 0.5);
    assert_bounds(&lv["grep_view"]["share_of_views"], 1.0 / 3.0, 2.0 / 3.0);
    assert!(lv["log_facts_projected"]["byte_share_of_views"]["lower"].is_null());
    assert!(lv["log_facts_projected"]["byte_share_of_logs"]["upper"].is_null());
    assert!(lv["grep_view"]["byte_share_of_views"]["lower"].is_null());

    // Zero-gap byte saturation (2,2,MAX) with (1,1,MAX)+(1,1,1): consistent Partial, not Inconsistent.
    let eff2 = mk_eff(json!({"grep_view": gv_op(2, 2, max)}), 0, json!({}))?;
    let lv2 = report_lv(&[(&History::from([(10, eff2)]), &LogViewHistory::from([(10, facts)]))])?;
    assert_eq!(lv2["status"], "partial");
    assert_eq!(lv2["unattributed"], json!({"calls": 0, "complete": 0, "output_bytes": null}));
    assert_bounds(&lv2["log_facts_projected"]["share_of_views"], 0.5, 0.5);
    assert!(lv2["log_facts_projected"]["byte_share_of_views"]["lower"].is_null());

    // Symmetric calls saturation (MAX,3,30) with (1,1,10)+(1,1,10): byte ratios stay known.
    let eff_c = mk_eff(json!({"grep_view": gv_op(max, 3, 30)}), 0, json!({}))?;
    let facts_c: LogViewDay = serde_json::from_value(json!({"views": {
        "log_facts_projected": {"calls": 1, "complete": 1, "output_bytes": 10},
        "grep_view": {"calls": 1, "complete": 1, "output_bytes": 10}
    }}))?;
    let lv_c = report_lv(&[(&History::from([(10, eff_c)]), &LogViewHistory::from([(10, facts_c)]))])?;
    assert_eq!(lv_c["total_views"], json!({"calls": null, "complete": 3, "output_bytes": 30}));
    assert_eq!(lv_c["unattributed"], json!({"calls": null, "complete": 1, "output_bytes": 10}));
    assert!(lv_c["log_facts_projected"]["share_of_views"]["lower"].is_null());
    assert_bounds(&lv_c["log_facts_projected"]["byte_share_of_views"], 1.0 / 3.0, 2.0 / 3.0);

    // Separate two-queue u128 addition: unsaturated per queue (MAX-1), exact 0.5 shares.
    let n = max - 1;
    let e1 = mk_eff(json!({"grep_view": gv_op(n, n, n)}), n, json!({}))?;
    let e2 = mk_eff(json!({"grep_view": gv_op(n, n, n)}), n, json!({}))?;
    let f1: LogViewDay = serde_json::from_value(json!({"views": {"log_facts_projected": {"calls": n, "complete": n, "output_bytes": n}}, "verify_calls": {"log_facts_projected": n}}))?;
    let f2: LogViewDay = serde_json::from_value(json!({"views": {"grep_view": {"calls": n, "complete": n, "output_bytes": n}}, "verify_calls": {"grep_view": n}}))?;
    let lv_q = report_lv(&[
        (&History::from([(10, e1)]), &LogViewHistory::from([(10, f1)])),
        (&History::from([(10, e2)]), &LogViewHistory::from([(10, f2)])),
    ])?;
    assert_eq!(lv_q["status"], "complete");
    assert_eq!(lv_q["total_views"], json!({"calls": null, "complete": null, "output_bytes": null}));
    assert_eq!(lv_q["unattributed"], json!({"calls": 0, "complete": 0, "output_bytes": 0}));
    assert_eq!(lv_q["log_facts"]["planned_check_calls"], n);
    assert_eq!(lv_q["grep_view"]["planned_check_calls"], n);
    assert_bounds(&lv_q["log_facts"]["share_of_views"], 0.5, 0.5);
    assert_bounds(&lv_q["grep_view"]["byte_share_of_views"], 0.5, 0.5);
    Ok(())
}

#[test]
fn verify_and_planned_actions_close_across_all_kinds_and_reject_mismatches() -> TestResult {
    let mut day = Day::default();
    let mut views = LogViewDay::default();
    for argv in [FACTS_PROJ, FACTS_RAW, GREP_VIEW] {
        for action in ["check", "read:planned", "repeat:planned"] {
            let cmd = args::parse(argv.iter().map(|&s| s.into()))?;
            let labels = Labels::from_env(&SignalEnv {
                purpose: EnvValue::Absent,
                reason: EnvValue::Absent,
                action: EnvValue::PresentText(action.into()),
                switch: EnvValue::Absent,
            });
            let mut call = Call::start(&cmd, labels).ok_or("expected observed command")?;
            call.dispatched();
            let out = Streams { stdout: 40, stderr: 0 };
            views.observe(&call, Delivery::Complete, out);
            day.record(Event::Finished(call, Delivery::Complete, out, Flush::Ordinary));
        }
    }
    let rep = serde_json::to_value(Day::report_with_companions(
        &[(&History::from([(10, day)]), &LogViewHistory::from([(10, views)]))],
        &ReasonHistory::new(),
        10,
        7,
    ))?;
    let lv = &rep["metrics"]["log_views"];
    assert_eq!(lv["status"], "complete");
    assert_eq!(lv["log_facts_projected"]["planned_check_calls"], 3);
    assert_eq!(lv["log_facts_key_only"]["planned_check_calls"], 3);
    assert_eq!(lv["log_facts"]["planned_check_calls"], 6);
    assert_eq!(lv["grep_view"]["planned_check_calls"], 3);
    assert_eq!(rep["metrics"]["attribution"]["logs"]["planned_check_calls"], 9);

    let f_one_v: LogViewDay = serde_json::from_value(json!({"views": {"log_facts_projected": {"calls": 1, "complete": 1, "output_bytes": 10}}, "verify_calls": {"log_facts_projected": 1}}))?;
    let f_zero_v: LogViewDay = serde_json::from_value(json!({"views": {"log_facts_projected": {"calls": 1, "complete": 1, "output_bytes": 10}}}))?;
    // Companion verify > legacy verify -> Inconsistent.
    assert_all_derived_null(&report_lv(&[(&History::from([(10, mk_eff(json!({"grep_view": gv_op(1, 1, 10)}), 0, json!({}))?)]), &LogViewHistory::from([(10, f_one_v)]))])?);
    // Missing companion verify with 0 other log calls & 0 gap -> Inconsistent.
    assert_all_derived_null(&report_lv(&[(&History::from([(10, mk_eff(json!({"grep_view": gv_op(1, 1, 10)}), 1, json!({}))?)]), &LogViewHistory::from([(10, f_zero_v.clone())]))])?);
    // Partial day where the 1 unattributed call is already consumed by retry -> Inconsistent.
    let e_part_bad = mk_eff(json!({"grep_view": gv_op(2, 2, 20)}), 1, json!({"grep_view": {"other": 1}}))?;
    assert_all_derived_null(&report_lv(&[(&History::from([(10, e_part_bad)]), &LogViewHistory::from([(10, f_zero_v.clone())]))])?);
    // Valid neighbor: 1 `slice` call can absorb legacy verify=1.
    let e_slice = mk_eff(json!({"grep_view": gv_op(1, 1, 10), "slice": gv_op(1, 1, 10)}), 1, json!({}))?;
    assert_eq!(report_lv(&[(&History::from([(10, e_slice)]), &LogViewHistory::from([(10, f_zero_v)]))])?["status"], "complete");

    // Conservation-valid 30-day saturation fits 96 KiB archive / 4 KiB active & round-trips.
    let share = u64::MAX / 21;
    let rem = u64::MAX - share * 20;
    let mut full = LogViewDay::default();
    let reasons: BTreeMap<Reason, u64> = [
        Reason::Planned, Reason::MissingDetail, Reason::CaptureGap, Reason::ReferenceUnavailable,
        Reason::FilterFailure, Reason::ChildFailure, Reason::WrongRequest, Reason::ChangedInput,
        Reason::Other, Reason::Unknown,
    ].into_iter().map(|r| (r, share)).collect();
    for kind in LogViewKind::ALL {
        full.views.insert(kind, LogViewTotals { calls: u64::MAX, complete: u64::MAX, output_bytes: u64::MAX });
        full.verify_calls.insert(kind, rem);
        full.retry_reasons.insert(kind, reasons.clone());
        full.drill_reasons.insert(kind, reasons.clone());
    }
    assert!(serde_json::to_vec(&BTreeMap::from([(100u64, &full)]))?.len() <= 4 * 1024);
    let packed = serde_json::to_vec(&(0..30).map(|age| (100 - age, &full)).collect::<BTreeMap<_, _>>())?;
    assert!(packed.len() <= 96 * 1024);
    let _: LogViewHistory = serde_json::from_slice(&packed)?;
    Ok(())
}
