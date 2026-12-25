//! Pure domain unit and property tests for rework attribution, wide arithmetic, and bounds.

use super::{
    Call, Day, Delivery, Event, Flush, History, Labels, Reason, ReasonHistory, Stage, Step, Streams,
    attribution::{AttributionStatus, AttributionSummary, ReasonClass},
    steps::StepSummary,
    wide::{ExactVolumes, RatioBounds, fit_u64, ratio_u128, u128_to_f64},
};
use crate::domain::args;
use broxy_proxy::IpcTermination;
use proptest::prelude::*;
use std::collections::BTreeMap;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const RUN: &[&str] = &["run", "--", "true"];
const LOG: &[&str] = &["log", "slice", "{{ref:log_1|len=10|a..b}}", "1..2"];

fn record_call(day: &mut Day, argv: &[&str], purpose: &str, reason: &str, ok: bool) -> TestResult {
    let cmd = args::parse(argv.iter().map(|&s| s.into()))?;
    let mut call = Call::start(&cmd, Labels::parse(purpose, reason, "unchanged"))
        .ok_or("expected observed command")?;
    call.input.stdout = 10;
    if argv.first() == Some(&"run") {
        call.terminated(IpcTermination::Success);
    }
    call.dispatched();
    if !ok {
        call.stage = Stage::Redaction;
    }
    let output = Streams { stdout: 5, stderr: 0 };
    day.record(Event::Finished(call, Delivery::Complete, output, Flush::Ordinary));
    Ok(())
}

fn report_json(history: History, today: u64) -> TestResult<serde_json::Value> {
    let report = Day::report_with_reasons(&history, &ReasonHistory::new(), today, 7);
    Ok(serde_json::to_value(report)?)
}

fn approx(a: Option<f64>, b: f64) -> bool {
    a.is_some_and(|v| (v - b).abs() < 1e-12)
}

fn strip_reason_tables(day: &Day) -> TestResult<Day> {
    let mut raw = serde_json::to_value(day)?;
    let obj = raw.as_object_mut().ok_or("expected JSON object")?;
    obj.remove("retry_reasons");
    obj.remove("drill_reasons");
    Ok(serde_json::from_value(raw)?)
}

#[test]
fn wide_u128_conversion_and_ratios_handle_ties_to_even_and_zero() {
    assert_eq!(fit_u64(u128::from(u64::MAX)), Some(u64::MAX));
    assert_eq!(fit_u64(u128::from(u64::MAX) + 1), None);
    assert_eq!(ratio_u128(0, 0), None);
    assert_eq!(ratio_u128(1, 0), None);
    assert_eq!(u128_to_f64(0).to_bits(), 0.0_f64.to_bits());
    assert_eq!(u128_to_f64(1).to_bits(), 1.0_f64.to_bits());
    let exact53 = (1u128 << 53) - 1;
    assert_eq!(u128_to_f64(exact53).to_bits(), 9_007_199_254_740_991.0_f64.to_bits());
    assert_eq!(u128_to_f64(1u128 << 53).to_bits(), 9_007_199_254_740_992.0_f64.to_bits());
    assert_eq!(u128_to_f64((1u128 << 53) + 1).to_bits(), 9_007_199_254_740_992.0_f64.to_bits());
    assert_eq!(u128_to_f64((1u128 << 53) + 3).to_bits(), 9_007_199_254_740_996.0_f64.to_bits());
    let max = u128::from(u64::MAX);
    assert!(approx(ratio_u128(max, max + max), 0.5));
    assert!(approx(ratio_u128(max, max * 5), 0.2));
    assert!(approx(ratio_u128(max + max, max), 2.0));
    assert!(u128_to_f64(u128::MAX).is_finite());
}

#[test]
fn reason_class_partitions_all_ten_reasons_including_filter_failure() {
    for r in [
        Reason::MissingDetail,
        Reason::CaptureGap,
        Reason::ReferenceUnavailable,
        Reason::FilterFailure,
    ] {
        assert_eq!(ReasonClass::of(r), ReasonClass::Forced);
    }
    assert_eq!(ReasonClass::of(Reason::Planned), ReasonClass::Planned);
    for r in [Reason::ChildFailure, Reason::WrongRequest, Reason::ChangedInput] {
        assert_eq!(ReasonClass::of(r), ReasonClass::TaskFix);
    }
    for r in [Reason::Other, Reason::Unknown] {
        assert_eq!(ReasonClass::of(r), ReasonClass::Unknown);
    }
}

#[test]
fn zero_denominators_yield_null_bounds_and_complete_empty_attribution() -> TestResult {
    let json = report_json(History::from([(10, Day::default())]), 10)?;
    let metrics = &json["metrics"];
    assert_eq!(metrics["attribution"]["status"], "complete");
    assert_eq!(metrics["attribution"]["all"]["total_calls"], 0);
    assert_eq!(metrics["attribution"]["logs"]["total_calls"], 0);
    for key in [
        "retry_bounds",
        "forced_retry_bounds",
        "forced_drill_bounds",
        "forced_rework_bounds",
        "planned_check_bounds",
        "task_fix_bounds",
        "log_forced_rework_bounds",
    ] {
        assert!(metrics[key]["lower"].is_null() && metrics[key]["upper"].is_null(), "{key}");
    }
    assert_eq!(metrics["steps"]["total"], 0);
    assert!(metrics["steps"]["coverage"].is_null());
    assert!(metrics["steps"]["first_pass_bounds"]["lower"].is_null());
    assert!(metrics["steps"]["first_pass_bounds"]["upper"].is_null());
    Ok(())
}

#[test]
fn separates_forced_planned_task_fix_and_unknown_without_double_counting() -> TestResult {
    let mut day = Day::default();
    for (argv, purpose, reason, ok) in [
        (RUN, "initial", "planned", true),
        (RUN, "verify", "planned", true),
        (RUN, "retry", "filter_failure", false),
        (RUN, "retry", "wrong_request", true),
        (RUN, "retry", "child_failure", true),
        (RUN, "retry", "planned", true),
        (RUN, "retry", "other", true),
        (RUN, "unknown", "planned", true),
        (LOG, "verify", "planned", true),
        (LOG, "drill", "missing_detail", true),
        (LOG, "drill", "capture_gap", true),
        (LOG, "drill", "reference_unavailable", true),
        (LOG, "drill", "filter_failure", true),
        (LOG, "drill", "changed_input", true),
        (LOG, "drill", "planned", true),
        (LOG, "drill", "unknown", true),
        (LOG, "retry", "reference_unavailable", false),
        (LOG, "unknown", "missing_detail", true),
    ] {
        record_call(&mut day, argv, purpose, reason, ok)?;
    }
    let json = report_json(History::from([(10, day)]), 10)?;
    let attr = &json["metrics"]["attribution"];
    assert_eq!(attr["status"], "complete");
    let (all, logs) = (&attr["all"], &attr["logs"]);
    assert_eq!(all["total_calls"], 18);
    assert_eq!(all["forced_rework_calls"], 6);
    assert_eq!(all["planned_check_calls"], 4);
    assert_eq!(all["task_fix_calls"], 3);
    assert_eq!(all["unknown_rework_calls"], 2);
    assert_eq!(all["unattributed_rework_calls"], 0);
    assert_eq!(logs["total_calls"], 10);
    assert_eq!(logs["forced_rework_calls"], 5);
    assert_eq!(logs["planned_check_calls"], 2);
    assert_eq!(logs["task_fix_calls"], 1);
    let m = &json["metrics"];
    assert!(approx(m["retry_bounds"]["lower"].as_f64(), 6.0 / 18.0));
    assert!(approx(m["retry_bounds"]["upper"].as_f64(), 8.0 / 18.0));
    assert!(approx(m["forced_retry_bounds"]["lower"].as_f64(), 2.0 / 18.0));
    assert!(approx(m["forced_retry_bounds"]["upper"].as_f64(), 5.0 / 18.0));
    assert!(approx(m["forced_rework_bounds"]["lower"].as_f64(), 6.0 / 18.0));
    assert!(approx(m["forced_rework_bounds"]["upper"].as_f64(), 10.0 / 18.0));
    assert!(approx(m["log_forced_rework_bounds"]["lower"].as_f64(), 5.0 / 10.0));
    assert!(approx(m["log_forced_rework_bounds"]["upper"].as_f64(), 7.0 / 10.0));
    Ok(())
}

#[test]
fn legacy_partial_history_stays_unattributed_without_guessing() -> TestResult {
    let mut old_day = Day::default();
    record_call(&mut old_day, RUN, "retry", "filter_failure", true)?;
    record_call(&mut old_day, RUN, "drill", "missing_detail", true)?;
    let v_legacy = report_json(History::from([(1, strip_reason_tables(&old_day)?)]), 2)?;
    assert_eq!(v_legacy["metrics"]["attribution"]["status"], "unavailable");
    assert_eq!(v_legacy["metrics"]["attribution"]["all"]["retry"]["unattributed"], 1);
    assert!(approx(v_legacy["metrics"]["forced_rework_bounds"]["lower"].as_f64(), 0.0));
    assert!(approx(v_legacy["metrics"]["forced_rework_bounds"]["upper"].as_f64(), 1.0));

    let mut fresh = Day::default();
    record_call(&mut fresh, RUN, "retry", "wrong_request", true)?;
    record_call(&mut fresh, RUN, "initial", "planned", true)?;
    let v_mixed = report_json(
        History::from([(1, strip_reason_tables(&old_day)?), (2, fresh)]),
        2,
    )?;
    assert_eq!(v_mixed["metrics"]["attribution"]["status"], "partial");
    assert_eq!(v_mixed["metrics"]["attribution"]["all"]["task_fix_calls"], 1);
    assert_eq!(v_mixed["metrics"]["attribution"]["all"]["unattributed_rework_calls"], 2);
    assert!(approx(v_mixed["metrics"]["forced_rework_bounds"]["lower"].as_f64(), 0.0));
    assert!(approx(v_mixed["metrics"]["forced_rework_bounds"]["upper"].as_f64(), 0.5));
    Ok(())
}

#[test]
fn step_metrics_cover_abandoned_unknown_max_neighbor_and_u64_overflow() {
    let only_uncertain = StepSummary::from_steps(&BTreeMap::from([
        (Step::Abandoned, 3),
        (Step::Unknown, 2),
    ]));
    assert_eq!((only_uncertain.metrics.total, only_uncertain.metrics.evaluable), (Some(5), Some(0)));
    assert_eq!(only_uncertain.first_pass_rate, None);
    assert_eq!(
        only_uncertain.metrics.first_pass_bounds,
        RatioBounds { lower: Some(0.0), upper: Some(1.0) }
    );

    // Adjacent valid u64::MAX sum: representable as Some(u64::MAX) with exact 0.5 rate.
    let half_hi = 1u64 << 63;
    let half_lo = half_hi - 1;
    let max_fit = StepSummary::from_steps(&BTreeMap::from([
        (Step::FirstPass, half_hi),
        (Step::Recovered, half_lo),
    ]));
    assert_eq!(max_fit.metrics.solved, Some(u64::MAX));
    assert_eq!(max_fit.metrics.evaluable, Some(u64::MAX));
    assert_eq!(max_fit.metrics.total, Some(u64::MAX));
    assert!(approx(max_fit.first_pass_rate, 0.5));
    assert!(approx(max_fit.metrics.first_pass_bounds.lower, 0.5));
    assert!(approx(max_fit.metrics.first_pass_bounds.upper, 0.5));

    // Threshold +1 (u64::MAX + 1) and Astra counterexample (first_pass = recovered = u64::MAX):
    // derived sums become None instead of saturating, while rates stay exact 0.5.
    for (fp, rec) in [(half_hi, half_hi), (u64::MAX, u64::MAX)] {
        let over = StepSummary::from_steps(&BTreeMap::from([
            (Step::FirstPass, fp),
            (Step::Recovered, rec),
        ]));
        assert_eq!((over.metrics.solved, over.metrics.evaluable, over.metrics.total), (None, None, None));
        assert!(approx(over.first_pass_rate, 0.5));
        assert!(approx(over.metrics.coverage, 1.0));
        assert!(approx(over.metrics.first_pass_bounds.lower, 0.5));
        assert!(approx(over.metrics.first_pass_bounds.upper, 0.5));
    }
}

const PURPOSES: [&str; 5] = ["initial", "verify", "drill", "retry", "unknown"];
const REASONS: [&str; 10] = [
    "planned",
    "missing_detail",
    "capture_gap",
    "reference_unavailable",
    "filter_failure",
    "child_failure",
    "wrong_request",
    "changed_input",
    "other",
    "unknown",
];
const STEPS: [Step; 5] = [
    Step::FirstPass,
    Step::Recovered,
    Step::Unresolved,
    Step::Abandoned,
    Step::Unknown,
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn attribution_and_bounds_preserve_mece_and_monotonicity(
        events in proptest::collection::vec((any::<bool>(), 0usize..5, 0usize..10, any::<bool>()), 0..40),
        steps in proptest::collection::vec(0usize..5, 0..25),
    ) {
        let mut day = Day::default();
        for (is_log, p, r, ok) in events {
            let argv = if is_log { LOG } else { RUN };
            record_call(&mut day, argv, PURPOSES[p], REASONS[r], ok)
                .map_err(|err| TestCaseError::fail(err.to_string()))?;
        }
        for s in steps {
            day.record(Event::Step(STEPS[s]));
        }
        let exact = ExactVolumes::from_day(&day);
        let summary = AttributionSummary::from_day(&day, exact.all_calls, exact.logs_calls);
        prop_assert_eq!(summary.attribution.status, AttributionStatus::Complete);
        for scope in [summary.attribution.all, summary.attribution.logs] {
            let (Some(tot), Some(pc), Some(fr), Some(tf), Some(ur), Some(un)) = (
                scope.total_calls,
                scope.planned_check_calls,
                scope.forced_rework_calls,
                scope.task_fix_calls,
                scope.unknown_rework_calls,
                scope.unattributed_rework_calls,
            ) else {
                return Err(TestCaseError::fail("small sample must fit u64"));
            };
            prop_assert_eq!(scope.initial_calls + pc + fr + tf + ur + un + scope.unknown_purpose_calls, tot);
        }
        for (b, denom) in [
            (summary.retry_bounds, exact.all_calls),
            (summary.forced_retry_bounds, exact.all_calls),
            (summary.forced_drill_bounds, exact.all_calls),
            (summary.forced_rework_bounds, exact.all_calls),
            (summary.planned_check_bounds, exact.all_calls),
            (summary.task_fix_bounds, exact.all_calls),
            (summary.log_forced_rework_bounds, exact.logs_calls),
        ] {
            if denom == 0 {
                prop_assert!(b.lower.is_none() && b.upper.is_none());
            } else {
                let (Some(lo), Some(hi)) = (b.lower, b.upper) else {
                    return Err(TestCaseError::fail("expected defined bounds"));
                };
                prop_assert!((0.0..=1.0).contains(&lo) && (0.0..=1.0).contains(&hi) && lo <= hi + 1e-12);
            }
        }
        let sm = StepSummary::from_steps(&day.steps).metrics;
        let mut with_abandoned = day;
        with_abandoned.record(Event::Step(Step::Abandoned));
        let sm_after = StepSummary::from_steps(&with_abandoned.steps).metrics;
        if let (Some(before_lo), Some(after_lo)) = (sm.first_pass_bounds.lower, sm_after.first_pass_bounds.lower) {
            prop_assert!(after_lo <= before_lo + 1e-12);
        }
    }
}
