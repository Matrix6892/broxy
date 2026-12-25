//! Generated sequences cover all purpose, reason and step categories across single and multi-day windows.
use super::super::{
    History,
    attribution::{AttributionStatus, AttributionSummary},
    wide::ExactWindow,
};
use super::{Day, Event, LOG, RUN, Step, StepSummary, record_call};
use proptest::prelude::*;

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

    #[test]
    fn categories_partition_calls_and_abandoned_steps_never_raise_the_lower_bound(
        events in proptest::collection::vec((0u64..7, any::<bool>(), 0usize..5, 0usize..10, any::<bool>()), 0..40),
        steps in proptest::collection::vec((0u64..7, 0usize..5), 0..25),
    ) {
        let mut flat = Day::default();
        let mut history = History::new();
        for (offset, is_log, p, r, ok) in events {
            let argv = if is_log { LOG } else { RUN };
            record_call(&mut flat, argv, PURPOSES[p], REASONS[r], ok)
                .map_err(|err| TestCaseError::fail(err.to_string()))?;
            let day = history.entry(100 - offset).or_default();
            record_call(day, argv, PURPOSES[p], REASONS[r], ok)
                .map_err(|err| TestCaseError::fail(err.to_string()))?;
        }
        for (offset, s) in steps {
            flat.record(Event::Step(STEPS[s]));
            history.entry(100 - offset).or_default().record(Event::Step(STEPS[s]));
        }
        let mut flat_exact = ExactWindow::default();
        flat_exact.add_day(&flat);
        let mut window_exact = ExactWindow::default();
        for (_, day) in history.range(94..=100) {
            window_exact.add_day(day);
        }
        prop_assert_eq!(window_exact, flat_exact);

        let summary = AttributionSummary::from_exact(&window_exact);
        prop_assert_eq!(summary.attribution.status, AttributionStatus::Complete);
        for scope in [summary.attribution.all, summary.attribution.logs] {
            let (Some(tot), Some(init), Some(pc), Some(fr), Some(tf), Some(ur), Some(un), Some(up)) = (
                scope.total_calls,
                scope.initial_calls,
                scope.planned_check_calls,
                scope.forced_rework_calls,
                scope.task_fix_calls,
                scope.unknown_rework_calls,
                scope.unattributed_rework_calls,
                scope.unknown_purpose_calls,
            ) else {
                return Err(TestCaseError::fail("small sample must fit u64"));
            };
            prop_assert_eq!(init + pc + fr + tf + ur + un + up, tot);
        }
        for (b, denom) in [
            (summary.retry_bounds, window_exact.volumes.all_calls),
            (summary.forced_retry_bounds, window_exact.volumes.all_calls),
            (summary.forced_drill_bounds, window_exact.volumes.all_calls),
            (summary.forced_rework_bounds, window_exact.volumes.all_calls),
            (summary.planned_check_bounds, window_exact.volumes.all_calls),
            (summary.task_fix_bounds, window_exact.volumes.all_calls),
            (summary.log_forced_rework_bounds, window_exact.volumes.logs_calls),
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
        let sm = StepSummary::from_exact(window_exact.steps).metrics;
        let mut with_abandoned = flat;
        with_abandoned.record(Event::Step(Step::Abandoned));
        let sm_after = StepSummary::from_steps(&with_abandoned.steps).metrics;
        if let (Some(before_lo), Some(after_lo)) = (sm.first_pass_bounds.lower, sm_after.first_pass_bounds.lower) {
            prop_assert!(after_lo <= before_lo + 1e-12);
        }
    }
}
