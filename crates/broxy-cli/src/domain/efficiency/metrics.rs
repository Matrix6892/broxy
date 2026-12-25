//! Derived window metrics for `efficiency1` reports, combining legacy counts with companion
//! failure-reason histograms, wide `u128` rates, and explicit coverage state.

use serde::Serialize;

use super::{
    Child, Day, Drill, FailureReason, Purpose, ReasonDay, ReasonsStatus,
    attribution::{AttributionSummary, CallAttribution},
    steps::{StepMetrics, StepSummary},
    totals::Totals,
    wide::{ExactVolumes, RatioBounds, ratio_u128},
};

#[derive(Serialize)]
pub struct Report {
    counts: Day,
    reasons: ReasonDay,
    metrics: Metrics,
}

#[derive(Serialize)]
struct Metrics {
    pairs: Totals,
    local: Totals,
    raw: Totals,
    logs: Totals,
    call_coverage: Option<f64>,
    byte_coverage: Option<f64>,
    log_call_coverage: Option<f64>,
    log_byte_coverage: Option<f64>,
    log_read_share: Option<f64>,
    forced_lower: Option<f64>,
    forced_upper: Option<f64>,
    expansion_share: Option<f64>,
    retry_rate: Option<f64>,
    first_pass_rate: Option<f64>,
    nonzero_rate: Option<f64>,
    failure_after_spawn_rate: Option<f64>,
    reasons_status: ReasonsStatus,
    child_zero_protection_refusals: u64,
    child_zero_delivery_losses: u64,
    child_zero_ipc_failures: u64,
    child_zero_unattributed: u64,
    attribution: CallAttribution,
    retry_bounds: RatioBounds,
    forced_retry_bounds: RatioBounds,
    forced_drill_bounds: RatioBounds,
    forced_rework_bounds: RatioBounds,
    planned_check_bounds: RatioBounds,
    task_fix_bounds: RatioBounds,
    log_forced_rework_bounds: RatioBounds,
    steps: StepMetrics,
}

impl Report {
    pub(super) fn from_counts(counts: Day, reasons: ReasonDay) -> Self {
        Self {
            metrics: build_metrics(&counts, &reasons),
            counts,
            reasons,
        }
    }
}

fn sum_matching(
    map: &std::collections::BTreeMap<FailureReason, u64>,
    pred: impl Fn(FailureReason) -> bool,
) -> u64 {
    map.iter()
        .filter(|&(reason, _)| pred(*reason))
        .fold(0u64, |acc, (_, &count)| acc.saturating_add(count))
}

fn classify_reasons_status(day: &Day, reasons: &ReasonDay) -> ReasonsStatus {
    let day_failed = day.failed_total_u128();
    let reasons_failed = u128::from(reasons.failed_calls);
    if day_failed == 0 && reasons_failed == 0 {
        ReasonsStatus::Complete
    } else if reasons.failed_calls == 0 && reasons.partial_redaction_omissions == 0 {
        ReasonsStatus::Unavailable
    } else if reasons_failed == day_failed
        && reasons.child_zero_calls == day.child_zero_and_output_failed
    {
        ReasonsStatus::Complete
    } else {
        ReasonsStatus::Partial
    }
}

fn build_metrics(day: &Day, reasons: &ReasonDay) -> Metrics {
    let (pairs, raw, logs, local) = day.volumes_by_mode();
    let exact = ExactVolumes::from_day(day);
    let missing = day
        .purpose
        .get(&Purpose::Unknown)
        .copied()
        .unwrap_or_default();
    let unknown = day
        .log_drill
        .get(&Drill::Unknown)
        .copied()
        .unwrap_or_default();
    let forced = day
        .log_drill
        .get(&Drill::Forced)
        .map_or(0, |v| v.output_bytes);
    let child = |key| u128::from(day.child.get(&key).copied().unwrap_or(0));
    let nonzero = child(Child::ExitNonzero);
    let exits = child(Child::ExitZero) + nonzero;
    let started = exits + child(Child::Signal) + child(Child::Unknown);
    let known_calls = exact.all_calls.saturating_sub(u128::from(missing.calls));
    let attr = AttributionSummary::from_day(day, exact.all_calls, exact.logs_calls);
    let steps = StepSummary::from_steps(&day.steps);
    Metrics {
        call_coverage: ratio_u128(known_calls, exact.all_calls),
        byte_coverage: ratio_u128(
            exact
                .all_output
                .saturating_sub(u128::from(missing.output_bytes)),
            exact.all_output,
        ),
        log_call_coverage: ratio_u128(
            exact.logs_calls.saturating_sub(u128::from(unknown.calls)),
            exact.logs_calls,
        ),
        log_byte_coverage: ratio_u128(
            exact
                .logs_output
                .saturating_sub(u128::from(unknown.output_bytes)),
            exact.logs_output,
        ),
        log_read_share: ratio_u128(exact.logs_output, exact.pairs_input),
        forced_lower: ratio_u128(u128::from(forced), exact.pairs_input),
        forced_upper: ratio_u128(
            u128::from(forced) + u128::from(unknown.output_bytes),
            exact.pairs_input,
        ),
        expansion_share: ratio_u128(exact.pairs_expanded, exact.pairs_input),
        retry_rate: ratio_u128(u128::from(attr.attribution.all.retry.calls), known_calls),
        first_pass_rate: steps.first_pass_rate,
        nonzero_rate: ratio_u128(nonzero, exits),
        failure_after_spawn_rate: ratio_u128(u128::from(day.failed_after_spawn), started),
        reasons_status: classify_reasons_status(day, reasons),
        child_zero_protection_refusals: sum_matching(
            &reasons.child_zero_failure_reasons,
            FailureReason::is_protection_refusal,
        ),
        child_zero_delivery_losses: sum_matching(
            &reasons.child_zero_failure_reasons,
            FailureReason::is_delivery_loss,
        ),
        child_zero_ipc_failures: sum_matching(
            &reasons.child_zero_failure_reasons,
            FailureReason::is_ipc_failure,
        ),
        child_zero_unattributed: day
            .child_zero_and_output_failed
            .saturating_sub(reasons.child_zero_calls),
        attribution: attr.attribution,
        retry_bounds: attr.retry_bounds,
        forced_retry_bounds: attr.forced_retry_bounds,
        forced_drill_bounds: attr.forced_drill_bounds,
        forced_rework_bounds: attr.forced_rework_bounds,
        planned_check_bounds: attr.planned_check_bounds,
        task_fix_bounds: attr.task_fix_bounds,
        log_forced_rework_bounds: attr.log_forced_rework_bounds,
        steps: steps.metrics,
        pairs,
        local,
        raw,
        logs,
    }
}
