//! Generated sequences cover all purpose, reason and step categories.
use super::super::{
    attribution::{AttributionStatus, AttributionSummary},
    wide::ExactVolumes,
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
