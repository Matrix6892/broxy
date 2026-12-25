//! Generated sequences cover all purpose, reason and step categories across single and multi-day windows.
use super::super::{
    History, Operation,
    attribution::{AttributionStatus, AttributionSummary},
    metrics::actions::{ActionClass, ActionMetrics, CountBounds, PurposeCoverageStatus},
    wide::ExactWindow,
};
use super::{
    Day, Event, LOG, RUN, Step, StepSummary, actions::ALL_OPS, record_call, strip_reason_tables,
};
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

    #[test]
    fn action_bounds_enclose_true_hidden_gaps_and_partition_calls(
        events in proptest::collection::vec((0u64..7, 0usize..16, 0usize..5, 0usize..10), 0..45),
        legacy_mask in 0u8..128,
    ) {
        let mut history = History::new();
        let mut true_miss = [0u64; 4];
        for (offset, op_idx, p_idx, r_idx) in events {
            let op = ALL_OPS[op_idx];
            let day = history.entry(100 - offset).or_default();
            let argv: &[&str] = match op {
                Operation::Run => RUN,
                Operation::RunTriage => &["run", "--triage", "--", "true"],
                Operation::Raw => &["run", "--raw", "--", "true"],
                Operation::RawStdin => &["run", "--raw", "--stdin", "--", "true"],
                Operation::Scan => &["scan"],
                Operation::Handoff => &["scan", "--handoff"],
                Operation::Project => &["scan", "--project", "--compare", "a"],
                Operation::Reconcile => &["reconcile", "--key", "k", "a", "b"],
                Operation::Grep
                | Operation::GrepRaw
                | Operation::Slice
                | Operation::SliceRaw
                | Operation::SliceBudget
                | Operation::GrepView
                | Operation::GrepViewRaw
                | Operation::LogTriage => LOG,
            };
            record_call(day, argv, PURPOSES[p_idx], REASONS[r_idx], true)
                .map_err(|err| TestCaseError::fail(err.to_string()))?;
            if PURPOSES[p_idx] == "unknown" {
                match ActionClass::of(op) {
                    ActionClass::CommandRun => true_miss[0] += 1,
                    ActionClass::LogRead => true_miss[1] += 1,
                    ActionClass::Scan => true_miss[2] += 1,
                    ActionClass::LocalCompute => true_miss[3] += 1,
                }
            }
        }
        let mut exact = ExactWindow::default();
        for (idx, (_, day)) in history.iter().enumerate() {
            if ((legacy_mask >> (idx % 7)) & 1) == 1 {
                let stripped = strip_reason_tables(day)
                    .map_err(|err| TestCaseError::fail(err.to_string()))?;
                exact.add_day(&stripped);
            } else {
                exact.add_day(day);
            }
        }
        let act = ActionMetrics::from_exact(&exact);
        prop_assert_eq!(act.missing_purpose.status, PurposeCoverageStatus::Complete);
        let (Some(tot), Some(r), Some(l), Some(s), Some(loc)) = (
            act.total_calls,
            act.command_run.calls,
            act.log_read.calls,
            act.scan.calls,
            act.local_compute.calls,
        ) else {
            return Err(TestCaseError::fail("small sample must fit u64"));
        };
        prop_assert_eq!(r + l + s + loc, tot);
        prop_assert_eq!(act.missing_purpose.logs.missing_calls, Some(true_miss[1]));
        let non_log_miss = true_miss[0] + true_miss[2] + true_miss[3];
        prop_assert_eq!(act.missing_purpose.non_logs.missing_calls, Some(non_log_miss));
        let (mut sum_lo, mut sum_hi) = (0u64, 0u64);
        for (idx, (cls, truth)) in [
            (act.command_run, true_miss[0]),
            (act.log_read, true_miss[1]),
            (act.scan, true_miss[2]),
            (act.local_compute, true_miss[3]),
        ]
        .into_iter()
        .enumerate()
        {
            let CountBounds { lower: Some(lo), upper: Some(hi) } = cls.missing_purpose_calls else {
                return Err(TestCaseError::fail("small sample must fit u64"));
            };
            prop_assert!(lo <= truth && truth <= hi);
            if idx != 1 {
                sum_lo += lo;
                sum_hi += hi;
            }
            for rb in [cls.missing_purpose_share, cls.share_of_missing_purpose] {
                if let (Some(a), Some(b)) = (rb.lower, rb.upper) {
                    prop_assert!((0.0..=1.0).contains(&a) && (0.0..=1.0).contains(&b) && a <= b + 1e-12);
                } else {
                    prop_assert!(rb.lower.is_none() && rb.upper.is_none());
                }
            }
        }
        prop_assert!(sum_lo <= non_log_miss && non_log_miss <= sum_hi);
    }
}
