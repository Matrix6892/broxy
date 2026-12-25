//! Pure domain unit tests for `metrics.actions` factual classes, exact `logs` vs `non_logs`
//! missing-purpose gaps, Fréchet-Hoeffding bounds, honesty on incomplete data, and u128 overflow.

use serde_json::{Value, json};

use super::super::{Day, History, Operation, ReasonHistory, coverage::ActionClass};
use super::{LOG, RUN, TestResult, approx, record_call, report_json};

pub(super) const ALL_OPS: [Operation; 16] = [
    Operation::Run,
    Operation::RunTriage,
    Operation::Raw,
    Operation::RawStdin,
    Operation::Grep,
    Operation::GrepRaw,
    Operation::Slice,
    Operation::SliceRaw,
    Operation::SliceBudget,
    Operation::GrepView,
    Operation::GrepViewRaw,
    Operation::LogTriage,
    Operation::Scan,
    Operation::Handoff,
    Operation::Project,
    Operation::Reconcile,
];

fn base_day(
    operations: Value,
    purpose: Value,
    log_purpose: Value,
    retry_reasons: Value,
    drill_reasons: Value,
) -> TestResult<Day> {
    Ok(serde_json::from_value(json!({
        "operations": operations,
        "retry_reasons": retry_reasons,
        "drill_reasons": drill_reasons,
        "child": {},
        "stage": {},
        "delivery": {},
        "measurement": {},
        "purpose": purpose,
        "reason": {},
        "mode_switch": {},
        "log_purpose": log_purpose,
        "log_drill": {},
        "steps": {},
        "raw_input": {"stdout": 0, "stderr": 0},
        "raw_output": {"stdout": 0, "stderr": 0},
        "failed_before_spawn": 0,
        "failed_after_spawn": 0,
        "child_zero_and_output_failed": 0,
        "capture_abort_requested": 0,
        "late_flush_failed": 0
    }))?)
}

fn tot(calls: u64, complete: u64) -> Value {
    json!({"calls": calls, "complete": complete, "input_bytes": 0, "output_bytes": 0, "expanded_bytes": 0})
}

fn vol(calls: u64) -> Value {
    json!({"calls": calls, "output_bytes": 0})
}

fn metrics_for(days: impl IntoIterator<Item = (u64, Day)>, today: u64) -> TestResult<Value> {
    let history: History = days.into_iter().collect();
    let rep = Day::report_with_reasons(&history, &ReasonHistory::new(), today, 7);
    Ok(serde_json::to_value(rep)?["metrics"]["actions"].clone())
}

#[test]
fn action_class_partitions_all_sixteen_operations_without_overlap() {
    let (mut run, mut logs, mut scan, mut local) = (0usize, 0usize, 0usize, 0usize);
    for op in ALL_OPS {
        match ActionClass::of(op) {
            ActionClass::CommandRun => run += 1,
            ActionClass::LogRead => logs += 1,
            ActionClass::Scan => scan += 1,
            ActionClass::LocalCompute => local += 1,
        }
    }
    assert_eq!((run, logs, scan, local), (4, 8, 1, 3));
    assert_eq!(ActionClass::of(Operation::Raw), ActionClass::CommandRun);
    assert_eq!(
        ActionClass::of(Operation::RawStdin),
        ActionClass::CommandRun
    );
    assert_eq!(ActionClass::of(Operation::Scan), ActionClass::Scan);
    assert_eq!(ActionClass::of(Operation::LogTriage), ActionClass::LogRead);
    assert_eq!(
        ActionClass::of(Operation::Reconcile),
        ActionClass::LocalCompute
    );
}

#[test]
fn empty_window_all_labeled_and_unlabeled_raw_or_failed_calls_stay_exact() -> TestResult {
    let empty =
        report_json(History::from([(10, Day::default())]), 10)?["metrics"]["actions"].clone();
    assert_eq!(empty["total_calls"], 0);
    assert_eq!(empty["missing_purpose"]["status"], "complete");
    for cls in ["command_run", "log_read", "scan", "local_compute"] {
        assert_eq!(empty[cls]["calls"], 0);
        assert!(empty[cls]["share"].is_null());
        assert_eq!(
            empty[cls]["missing_purpose_calls"],
            json!({"lower": 0, "upper": 0})
        );
        assert!(empty[cls]["missing_purpose_share"]["lower"].is_null());
        assert!(empty[cls]["share_of_missing_purpose"]["upper"].is_null());
    }

    // 100% labeled window: missing_calls = 0, missing_share = 0.0, share_of_missing = null.
    let mut labeled = Day::default();
    record_call(&mut labeled, RUN, "initial", "planned", true)?;
    record_call(&mut labeled, LOG, "verify", "planned", true)?;
    let lab = report_json(History::from([(10, labeled)]), 10)?["metrics"]["actions"].clone();
    assert_eq!(lab["missing_purpose"]["status"], "complete");
    assert_eq!(lab["missing_purpose"]["all"]["missing_calls"], 0);
    assert!(approx(
        lab["missing_purpose"]["all"]["missing_share"].as_f64(),
        0.0
    ));
    assert!(lab["missing_purpose"]["all"]["share_of_missing"].is_null());
    assert!(lab["missing_purpose"]["logs"]["share_of_missing"].is_null());
    assert!(lab["command_run"]["share_of_missing_purpose"]["lower"].is_null());

    // Unlabeled --raw / failed / scan / local calls never infer intent from op, raw, or exit.
    let mut day = Day::default();
    for (argv, ok) in [
        (&["run", "--raw", "--", "true"][..], true),
        (RUN, false),
        (LOG, true),
        (&["scan"][..], true),
        (&["scan", "--handoff"][..], true),
    ] {
        record_call(&mut day, argv, "", "unknown", ok)?;
    }
    let act = report_json(History::from([(10, day)]), 10)?["metrics"]["actions"].clone();
    assert_eq!(act["total_calls"], 5);
    assert_eq!(act["command_run"]["calls"], 2);
    assert_eq!(act["command_run"]["complete"], 1);
    assert_eq!(act["log_read"]["calls"], 1);
    assert_eq!(act["scan"]["calls"], 1);
    assert_eq!(act["local_compute"]["calls"], 1);
    assert_eq!(act["missing_purpose"]["all"]["labeled_calls"], 0);
    assert_eq!(act["missing_purpose"]["all"]["missing_calls"], 5);
    assert!(approx(
        act["missing_purpose"]["all"]["missing_share"].as_f64(),
        1.0
    ));
    Ok(())
}

#[test]
fn synthetic_snapshot_and_followup_tightening_compute_exact_and_sharp_bounds() -> TestResult {
    let synthetic = base_day(
        json!({"run": tot(2855, 2845), "raw": tot(100, 100), "scan": tot(30, 30), "reconcile": tot(15, 15), "slice": tot(200, 200)}),
        json!({"initial": vol(17), "verify": vol(783), "unknown": vol(2400)}),
        json!({"unknown": vol(200)}),
        json!({}),
        json!({}),
    )?;
    let act = metrics_for([(10, synthetic)], 10)?;
    assert_eq!(act["total_calls"], 3200);
    assert_eq!(act["missing_purpose"]["status"], "complete");
    assert_eq!(act["missing_purpose"]["logs"]["missing_calls"], 200);
    assert_eq!(act["missing_purpose"]["non_logs"]["missing_calls"], 2200);
    assert!(approx(
        act["missing_purpose"]["logs"]["share_of_missing"].as_f64(),
        200.0 / 2400.0
    ));
    assert!(approx(
        act["missing_purpose"]["non_logs"]["share_of_missing"].as_f64(),
        2200.0 / 2400.0
    ));
    assert_eq!(
        act["command_run"]["missing_purpose_calls"],
        json!({"lower": 2155, "upper": 2200})
    );
    assert_eq!(
        act["log_read"]["missing_purpose_calls"],
        json!({"lower": 200, "upper": 200})
    );
    assert_eq!(
        act["scan"]["missing_purpose_calls"],
        json!({"lower": 0, "upper": 30})
    );
    assert_eq!(
        act["local_compute"]["missing_purpose_calls"],
        json!({"lower": 0, "upper": 15})
    );

    let mut tight = base_day(
        json!({"run": tot(100, 100), "scan": tot(50, 50)}),
        json!({"retry": vol(60), "initial": vol(10), "unknown": vol(80)}),
        json!({}),
        json!({"run": {"filter_failure": 60}}),
        json!({}),
    )?;
    tight.reason = serde_json::from_value(json!({"filter_failure": vol(60), "unknown": vol(90)}))?;
    let t_act = metrics_for([(10, tight)], 10)?;
    assert_eq!(
        t_act["command_run"]["missing_purpose_calls"],
        json!({"lower": 30, "upper": 40})
    );
    assert_eq!(
        t_act["scan"]["missing_purpose_calls"],
        json!({"lower": 40, "upper": 50})
    );

    // Corrupted cross-day follow-up table disables tightening and falls back to marginal bounds.
    let bad_d1 = base_day(
        json!({"run": tot(10, 10)}),
        json!({"unknown": vol(10)}),
        json!({}),
        json!({"run": {"filter_failure": 5}}),
        json!({}),
    )?;
    let leg_d2 = base_day(
        json!({"scan": tot(5, 5)}),
        json!({"retry": vol(5)}),
        json!({}),
        json!({}),
        json!({}),
    )?;
    let fb = metrics_for([(9, bad_d1), (10, leg_d2)], 10)?;
    assert_eq!(fb["missing_purpose"]["status"], "complete");
    assert_eq!(
        fb["command_run"]["missing_purpose_calls"],
        json!({"lower": 5, "upper": 10})
    );
    assert_eq!(
        fb["scan"]["missing_purpose_calls"],
        json!({"lower": 0, "upper": 5})
    );
    Ok(())
}

#[test]
fn incomplete_unavailable_inconsistent_and_u128_overflow_stay_honest() -> TestResult {
    let unavail = base_day(
        json!({"run": tot(10, 10), "slice": tot(4, 4)}),
        json!({}),
        json!({}),
        json!({}),
        json!({}),
    )?;
    let u = metrics_for([(10, unavail)], 10)?;
    assert_eq!(u["missing_purpose"]["status"], "unavailable");
    assert!(u["missing_purpose"]["all"]["missing_calls"].is_null());
    assert!(u["missing_purpose"]["logs"]["missing_calls"].is_null());
    assert!(u["command_run"]["missing_purpose_calls"]["lower"].is_null());

    // Partial: `purpose` complete while `log_purpose` absent -> `all` exact, `logs`/`non_logs` null.
    let part_log = base_day(
        json!({"run": tot(5, 5), "slice": tot(5, 5)}),
        json!({"initial": vol(4), "unknown": vol(6)}),
        json!({}),
        json!({}),
        json!({}),
    )?;
    let pl = metrics_for([(10, part_log)], 10)?;
    assert_eq!(pl["missing_purpose"]["status"], "partial");
    assert_eq!(pl["missing_purpose"]["all"]["missing_calls"], 6);
    assert!(pl["missing_purpose"]["logs"]["missing_calls"].is_null());
    assert!(pl["missing_purpose"]["non_logs"]["missing_calls"].is_null());

    // Single-day saturation in `purpose` while `log_purpose` stays exact -> `partial`.
    let sat = base_day(
        json!({"run": tot(u64::MAX, u64::MAX), "slice": tot(10, 10)}),
        json!({"unknown": vol(u64::MAX)}),
        json!({"unknown": vol(10)}),
        json!({}),
        json!({}),
    )?;
    let s = metrics_for([(10, sat)], 10)?;
    assert_eq!(s["missing_purpose"]["status"], "partial");
    assert!(s["total_calls"].is_null());
    assert!(s["missing_purpose"]["all"]["missing_calls"].is_null());
    assert_eq!(s["missing_purpose"]["logs"]["missing_calls"], 10);
    assert!(s["missing_purpose"]["logs"]["share_of_missing"].is_null());
    assert!(s["command_run"]["missing_purpose_calls"]["lower"].is_null());

    // Cross-day +5 / -5 cancelling corruption must be flagged `inconsistent`, never `complete`.
    let c1 = base_day(
        json!({"run": tot(10, 10)}),
        json!({"initial": vol(15)}),
        json!({}),
        json!({}),
        json!({}),
    )?;
    let c2 = base_day(
        json!({"run": tot(10, 10)}),
        json!({"initial": vol(5)}),
        json!({}),
        json!({}),
        json!({}),
    )?;
    let inc = metrics_for([(9, c1), (10, c2)], 10)?;
    assert_eq!(inc["missing_purpose"]["status"], "inconsistent");
    assert!(inc["missing_purpose"]["all"]["labeled_calls"].is_null());
    assert!(inc["command_run"]["missing_purpose_calls"]["upper"].is_null());

    // Partial CountBounds overflow: lower=5 fits u64 while upper=u64::MAX+5 serializes as null.
    let m = u64::MAX;
    let d1 = base_day(
        json!({"run": tot(m, m)}),
        json!({"unknown": vol(m)}),
        json!({}),
        json!({}),
        json!({}),
    )?;
    let d2 = base_day(
        json!({"run": tot(m, m), "scan": tot(m, m)}),
        json!({"unknown": vol(5), "initial": vol(m), "verify": vol(m - 5)}),
        json!({}),
        json!({}),
        json!({}),
    )?;
    let ov = metrics_for([(9, d1), (10, d2)], 10)?;
    assert_eq!(ov["missing_purpose"]["status"], "complete");
    assert_eq!(
        ov["command_run"]["missing_purpose_calls"],
        json!({"lower": 5, "upper": null})
    );
    assert!(approx(ov["command_run"]["share"].as_f64(), 2.0 / 3.0));
    assert!(approx(
        ov["command_run"]["share_of_missing_purpose"]["upper"].as_f64(),
        1.0
    ));
    Ok(())
}
