//! Multi-day window aggregation regression tests (7/30-day windows, repeated keys, u64::MAX bounds).

use serde_json::{Value, json};

use super::super::{Day, History, ReasonDay, ReasonHistory};
use super::{TestResult, approx};

fn day(value: Value) -> TestResult<Day> {
    Ok(serde_json::from_value(value)?)
}

fn run_day(
    calls: u64,
    purpose: &str,
    retry_reason: Option<&str>,
    step: Option<(&str, u64)>,
) -> TestResult<Day> {
    let retry_reasons = match retry_reason {
        Some(reason) => json!({"run": {reason: calls}}),
        None => json!({}),
    };
    let steps = match step {
        Some((kind, count)) => json!({kind: count}),
        None => json!({}),
    };
    day(json!({
        "operations": {
            "run": {
                "calls": calls,
                "complete": calls,
                "input_bytes": calls,
                "output_bytes": calls,
                "expanded_bytes": 0
            }
        },
        "retry_reasons": retry_reasons,
        "drill_reasons": {},
        "child": {"exit_zero": calls},
        "stage": {"ok": calls},
        "delivery": {"complete": calls},
        "measurement": {"complete": calls},
        "purpose": {purpose: {"calls": calls, "output_bytes": calls}},
        "reason": {"unknown": {"calls": calls, "output_bytes": calls}},
        "mode_switch": {"unchanged": {"calls": calls, "output_bytes": calls}},
        "log_purpose": {},
        "log_drill": {},
        "steps": steps,
        "raw_input": {"stdout": 0, "stderr": 0},
        "raw_output": {"stdout": 0, "stderr": 0},
        "failed_before_spawn": 0,
        "failed_after_spawn": 0,
        "child_zero_and_output_failed": 0,
        "capture_abort_requested": 0,
        "late_flush_failed": 0
    }))
}

fn window_json(
    history: &History,
    reasons: &ReasonHistory,
    today: u64,
    days: u64,
) -> TestResult<Value> {
    Ok(serde_json::to_value(Day::report_with_reasons(
        history, reasons, today, days,
    ))?)
}

#[test]
fn two_days_with_same_run_operation_compute_exact_retry_rate_and_bounds() -> TestResult {
    let max = u64::MAX;
    let history = History::from([
        (10, run_day(max, "initial", None, None)?),
        (11, run_day(max, "retry", Some("filter_failure"), None)?),
    ]);
    let rep = window_json(&history, &ReasonHistory::new(), 11, 7)?;
    assert_eq!(rep["counts"]["operations"]["run"]["calls"], max);
    assert_eq!(rep["metrics"]["pairs"]["calls"], max);
    let m = &rep["metrics"];
    assert!(approx(m["retry_rate"].as_f64(), 0.5));
    assert!(approx(m["retry_bounds"]["lower"].as_f64(), 0.5));
    assert!(approx(m["retry_bounds"]["upper"].as_f64(), 0.5));
    assert!(approx(m["forced_retry_bounds"]["lower"].as_f64(), 0.5));
    assert!(approx(m["forced_retry_bounds"]["upper"].as_f64(), 0.5));
    assert!(approx(m["forced_rework_bounds"]["lower"].as_f64(), 0.5));
    assert!(approx(m["forced_rework_bounds"]["upper"].as_f64(), 0.5));
    assert_eq!(m["attribution"]["status"], "complete");
    assert!(m["attribution"]["all"]["total_calls"].is_null());
    assert_eq!(m["attribution"]["all"]["initial_calls"], max);
    assert_eq!(m["attribution"]["all"]["retry"]["calls"], max);
    assert_eq!(m["attribution"]["all"]["retry"]["forced"], max);
    Ok(())
}

#[test]
fn repeated_categories_across_7_and_30_day_windows_exclude_outside_days() -> TestResult {
    let max = u64::MAX;
    let history = History::from([
        (
            70,
            run_day(
                max,
                "retry",
                Some("filter_failure"),
                Some(("unresolved", max)),
            )?,
        ),
        (
            71,
            run_day(max, "unknown", None, Some(("first_pass", max)))?,
        ),
        (93, run_day(max, "initial", None, Some(("abandoned", max)))?),
        (
            94,
            run_day(
                max,
                "retry",
                Some("wrong_request"),
                Some(("recovered", max)),
            )?,
        ),
        (
            99,
            run_day(
                max,
                "retry",
                Some("filter_failure"),
                Some(("first_pass", max)),
            )?,
        ),
        (
            100,
            run_day(max, "initial", None, Some(("first_pass", max)))?,
        ),
        (
            101,
            run_day(
                max,
                "retry",
                Some("filter_failure"),
                Some(("unresolved", max)),
            )?,
        ),
    ]);

    // 7-day window [94..=100]: 1 initial + 2 retry (1 forced, 1 task_fix); 2 first_pass + 1 recovered.
    let w7 = window_json(&history, &ReasonHistory::new(), 100, 7)?;
    assert_eq!(w7["counts"]["operations"]["run"]["calls"], max);
    assert_eq!(w7["counts"]["purpose"]["retry"]["calls"], max);
    assert_eq!(w7["counts"]["steps"]["first_pass"], max);
    let m7 = &w7["metrics"];
    assert_eq!(m7["attribution"]["status"], "complete");
    assert!(m7["attribution"]["all"]["total_calls"].is_null());
    assert_eq!(m7["attribution"]["all"]["initial_calls"], max);
    assert!(m7["attribution"]["all"]["retry"]["calls"].is_null());
    assert_eq!(m7["attribution"]["all"]["retry"]["forced"], max);
    assert_eq!(m7["attribution"]["all"]["retry"]["task_fix"], max);
    assert_eq!(m7["attribution"]["all"]["retry"]["unattributed"], 0);
    assert!(approx(m7["retry_rate"].as_f64(), 2.0 / 3.0));
    assert!(approx(m7["retry_bounds"]["lower"].as_f64(), 2.0 / 3.0));
    assert!(approx(m7["retry_bounds"]["upper"].as_f64(), 2.0 / 3.0));
    assert!(approx(
        m7["forced_retry_bounds"]["lower"].as_f64(),
        1.0 / 3.0
    ));
    assert!(approx(m7["task_fix_bounds"]["lower"].as_f64(), 1.0 / 3.0));
    assert!(m7["steps"]["first_pass"].is_null());
    assert_eq!(m7["steps"]["recovered"], max);
    assert_eq!(m7["steps"]["unresolved"], 0);
    assert!(m7["steps"]["solved"].is_null());
    assert!(m7["steps"]["evaluable"].is_null());
    assert!(m7["steps"]["total"].is_null());
    assert!(approx(m7["first_pass_rate"].as_f64(), 2.0 / 3.0));
    assert!(approx(m7["steps"]["coverage"].as_f64(), 1.0));
    assert!(approx(
        m7["steps"]["first_pass_bounds"]["lower"].as_f64(),
        2.0 / 3.0
    ));
    assert!(approx(
        m7["steps"]["first_pass_bounds"]["upper"].as_f64(),
        2.0 / 3.0
    ));

    // 30-day window [71..=100]: excludes 70 & 101 -> 2 initial + 2 retry + 1 unknown; 3 first_pass + 1 recovered + 1 abandoned.
    let w30 = window_json(&history, &ReasonHistory::new(), 100, 30)?;
    let m30 = &w30["metrics"];
    assert_eq!(m30["attribution"]["status"], "complete");
    assert!(m30["attribution"]["all"]["initial_calls"].is_null());
    assert!(m30["attribution"]["all"]["retry"]["calls"].is_null());
    assert_eq!(m30["attribution"]["all"]["unknown_purpose_calls"], max);
    assert!(approx(m30["call_coverage"].as_f64(), 0.8));
    assert!(approx(m30["byte_coverage"].as_f64(), 0.8));
    assert!(approx(m30["retry_rate"].as_f64(), 0.5));
    assert!(approx(m30["retry_bounds"]["lower"].as_f64(), 0.4));
    assert!(approx(m30["retry_bounds"]["upper"].as_f64(), 0.6));
    assert!(approx(m30["forced_rework_bounds"]["lower"].as_f64(), 0.2));
    assert!(approx(m30["forced_rework_bounds"]["upper"].as_f64(), 0.4));
    assert!(m30["steps"]["first_pass"].is_null());
    assert_eq!(m30["steps"]["recovered"], max);
    assert_eq!(m30["steps"]["abandoned"], max);
    assert_eq!(m30["steps"]["unresolved"], 0);
    assert!(approx(m30["first_pass_rate"].as_f64(), 0.75));
    assert!(approx(m30["steps"]["coverage"].as_f64(), 0.8));
    assert!(approx(m30["steps"]["abandoned_share"].as_f64(), 0.2));
    assert!(approx(
        m30["steps"]["first_pass_bounds"]["lower"].as_f64(),
        0.6
    ));
    assert!(approx(
        m30["steps"]["first_pass_bounds"]["upper"].as_f64(),
        0.8
    ));
    Ok(())
}

#[test]
fn multi_day_u64_max_boundary_stays_exact_at_max_and_null_at_max_plus_one() -> TestResult {
    let half_hi = 1u64 << 63;
    let half_lo = half_hi - 1;
    let history = History::from([
        (9, run_day(1, "retry", None, Some(("first_pass", 1)))?),
        (
            10,
            run_day(half_hi, "retry", None, Some(("first_pass", half_hi)))?,
        ),
        (
            11,
            run_day(half_lo, "retry", None, Some(("first_pass", half_lo)))?,
        ),
    ]);

    let at_max = window_json(&history, &ReasonHistory::new(), 11, 2)?;
    let ma = &at_max["metrics"];
    assert_eq!(ma["attribution"]["status"], "unavailable");
    assert_eq!(ma["attribution"]["all"]["total_calls"], u64::MAX);
    assert_eq!(ma["attribution"]["all"]["retry"]["calls"], u64::MAX);
    assert_eq!(ma["attribution"]["all"]["retry"]["unattributed"], u64::MAX);
    assert_eq!(
        ma["attribution"]["all"]["unattributed_rework_calls"],
        u64::MAX
    );
    assert_eq!(ma["steps"]["first_pass"], u64::MAX);
    assert_eq!(ma["steps"]["solved"], u64::MAX);
    assert_eq!(ma["steps"]["evaluable"], u64::MAX);
    assert_eq!(ma["steps"]["total"], u64::MAX);

    let over_max = window_json(&history, &ReasonHistory::new(), 11, 3)?;
    let mo = &over_max["metrics"];
    assert_eq!(mo["attribution"]["status"], "unavailable");
    assert!(mo["attribution"]["all"]["total_calls"].is_null());
    assert!(mo["attribution"]["all"]["retry"]["calls"].is_null());
    assert!(mo["attribution"]["all"]["retry"]["unattributed"].is_null());
    assert!(mo["attribution"]["all"]["unattributed_rework_calls"].is_null());
    assert!(mo["steps"]["first_pass"].is_null());
    assert!(mo["steps"]["solved"].is_null());
    assert!(mo["steps"]["evaluable"].is_null());
    assert!(mo["steps"]["total"].is_null());
    assert!(approx(mo["retry_rate"].as_f64(), 1.0));
    assert!(approx(mo["first_pass_rate"].as_f64(), 1.0));
    assert!(approx(mo["forced_retry_bounds"]["lower"].as_f64(), 0.0));
    assert!(approx(mo["forced_retry_bounds"]["upper"].as_f64(), 1.0));
    Ok(())
}

#[test]
fn multi_day_reasons_status_child_and_log_bytes_stay_exact_before_saturation() -> TestResult {
    let max = u64::MAX;
    let d1 = day(json!({
        "operations": {
            "run": {"calls": max, "complete": max, "input_bytes": max, "output_bytes": max, "expanded_bytes": max},
            "slice": {"calls": max, "complete": max, "input_bytes": 0, "output_bytes": max, "expanded_bytes": 0}
        },
        "child": {"exit_zero": max},
        "stage": {"redaction": max},
        "delivery": {"complete": max},
        "measurement": {"partial": max},
        "purpose": {"unknown": {"calls": max, "output_bytes": max}},
        "reason": {"unknown": {"calls": max, "output_bytes": max}},
        "mode_switch": {"unchanged": {"calls": max, "output_bytes": max}},
        "log_purpose": {"drill": {"calls": max, "output_bytes": max}},
        "log_drill": {
            "forced": {"calls": 1, "output_bytes": max},
            "unknown": {"calls": max, "output_bytes": max}
        },
        "steps": {},
        "raw_input": {"stdout": 0, "stderr": 0},
        "raw_output": {"stdout": 0, "stderr": 0},
        "failed_before_spawn": 0,
        "failed_after_spawn": max,
        "child_zero_and_output_failed": max,
        "capture_abort_requested": 0,
        "late_flush_failed": 0
    }))?;
    let d2 = day(json!({
        "operations": {
            "run": {"calls": max, "complete": max, "input_bytes": max, "output_bytes": max, "expanded_bytes": 0},
            "slice": {"calls": max, "complete": max, "input_bytes": 0, "output_bytes": max, "expanded_bytes": 0}
        },
        "child": {"exit_nonzero": max},
        "stage": {"redaction": 5},
        "delivery": {"complete": max},
        "measurement": {"partial": 5},
        "purpose": {"initial": {"calls": max, "output_bytes": max}},
        "reason": {"unknown": {"calls": max, "output_bytes": max}},
        "mode_switch": {"unchanged": {"calls": max, "output_bytes": max}},
        "log_purpose": {"verify": {"calls": max, "output_bytes": max}},
        "log_drill": {"unknown": {"calls": max, "output_bytes": max}},
        "steps": {},
        "raw_input": {"stdout": 0, "stderr": 0},
        "raw_output": {"stdout": 0, "stderr": 0},
        "failed_before_spawn": 0,
        "failed_after_spawn": 0,
        "child_zero_and_output_failed": 5,
        "capture_abort_requested": 0,
        "late_flush_failed": 0
    }))?;
    let history = History::from([(10, d1), (11, d2)]);
    let mut reasons = ReasonHistory::from([(
        10,
        ReasonDay {
            failed_calls: max,
            child_zero_calls: max,
            ..ReasonDay::default()
        },
    )]);
    let partial = window_json(&history, &reasons, 11, 7)?;
    let pm = &partial["metrics"];
    assert_eq!(pm["reasons_status"], "partial");
    assert_eq!(pm["child_zero_unattributed"], 5);
    assert!(approx(pm["expansion_share"].as_f64(), 0.5));
    assert!(approx(pm["log_read_share"].as_f64(), 1.0));
    assert!(approx(pm["forced_lower"].as_f64(), 0.5));
    assert!(approx(pm["forced_upper"].as_f64(), 1.5));
    assert!(approx(pm["nonzero_rate"].as_f64(), 0.5));
    assert!(approx(pm["failure_after_spawn_rate"].as_f64(), 0.5));

    reasons.insert(
        11,
        ReasonDay {
            failed_calls: 5,
            child_zero_calls: 5,
            ..ReasonDay::default()
        },
    );
    let complete = window_json(&history, &reasons, 11, 7)?;
    assert_eq!(complete["metrics"]["reasons_status"], "complete");
    assert_eq!(complete["metrics"]["child_zero_unattributed"], 0);
    Ok(())
}
