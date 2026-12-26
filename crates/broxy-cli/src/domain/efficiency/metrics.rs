//! Derived window metrics for `efficiency1` reports, combining legacy counts with companion
//! failure-reason histograms, wide `u128` rates, and explicit coverage state.

use std::collections::BTreeMap;

use serde::Serialize;

use super::coverage::ActionMetrics;
use super::{
    Day, FailureReason, LogViewDay, ReasonDay, ReasonsStatus,
    attribution::{AttributionSummary, CallAttribution},
    facts::LogViewMetrics,
    reasons::ExactReasons,
    steps::{StepMetrics, StepSummary},
    totals::Totals,
    wide::{ExactWindow, RatioBounds, fit_u64, ratio_u128},
};

#[derive(Serialize)]
pub struct Report {
    counts: Day,
    reasons: ReasonDay,
    log_views: LogViewDay,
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
    actions: ActionMetrics,
    log_views: LogViewMetrics,
}

impl Report {
    pub(super) fn from_window(
        counts: Day,
        reasons: ReasonDay,
        log_views: LogViewDay,
        log_view_metrics: LogViewMetrics,
        exact: &ExactWindow,
        exact_reasons: &ExactReasons,
    ) -> Self {
        let modes = counts.volumes_by_mode();
        let metrics = build_metrics(
            modes,
            &reasons.child_zero_failure_reasons,
            log_view_metrics,
            exact,
            exact_reasons,
        );
        Self {
            counts,
            reasons,
            log_views,
            metrics,
        }
    }
}

fn sum_matching(map: &BTreeMap<FailureReason, u64>, pred: impl Fn(FailureReason) -> bool) -> u64 {
    map.iter()
        .filter(|&(reason, _)| pred(*reason))
        .fold(0u64, |acc, (_, &count)| acc.saturating_add(count))
}

fn classify_reasons_status(exact: &ExactWindow, reasons: &ExactReasons) -> ReasonsStatus {
    if exact.failed_total == 0 && reasons.failed_calls == 0 {
        ReasonsStatus::Complete
    } else if reasons.failed_calls == 0 && reasons.partial_redaction_omissions == 0 {
        ReasonsStatus::Unavailable
    } else if reasons.failed_calls == exact.failed_total
        && reasons.child_zero_calls == exact.child_zero_and_output_failed
    {
        ReasonsStatus::Complete
    } else {
        ReasonsStatus::Partial
    }
}

fn build_metrics(
    modes: (Totals, Totals, Totals, Totals),
    child_zero_failure_reasons: &BTreeMap<FailureReason, u64>,
    log_views: LogViewMetrics,
    exact: &ExactWindow,
    exact_reasons: &ExactReasons,
) -> Metrics {
    let (pairs, raw, logs, local) = modes;
    let vol = exact.volumes;
    let exits = exact.child_exit_zero + exact.child_exit_nonzero;
    let started = exits + exact.child_signal + exact.child_unknown;
    let known_calls = vol.all_calls.saturating_sub(exact.purpose.unknown);
    let attr = AttributionSummary::from_exact(exact);
    let steps = StepSummary::from_exact(exact.steps);
    let child_zero_unattributed = fit_u64(
        exact
            .child_zero_and_output_failed
            .saturating_sub(exact_reasons.child_zero_calls),
    )
    .unwrap_or(u64::MAX);
    Metrics {
        call_coverage: ratio_u128(known_calls, vol.all_calls),
        byte_coverage: ratio_u128(
            vol.all_output
                .saturating_sub(exact.purpose.unknown_output_bytes),
            vol.all_output,
        ),
        log_call_coverage: ratio_u128(
            vol.logs_calls.saturating_sub(exact.log_drill_unknown_calls),
            vol.logs_calls,
        ),
        log_byte_coverage: ratio_u128(
            vol.logs_output
                .saturating_sub(exact.log_drill_unknown_bytes),
            vol.logs_output,
        ),
        log_read_share: ratio_u128(vol.logs_output, vol.pairs_input),
        forced_lower: ratio_u128(exact.log_drill_forced_bytes, vol.pairs_input),
        forced_upper: ratio_u128(
            exact.log_drill_forced_bytes + exact.log_drill_unknown_bytes,
            vol.pairs_input,
        ),
        expansion_share: ratio_u128(vol.pairs_expanded, vol.pairs_input),
        retry_rate: ratio_u128(exact.purpose.retry, known_calls),
        first_pass_rate: steps.first_pass_rate,
        nonzero_rate: ratio_u128(exact.child_exit_nonzero, exits),
        failure_after_spawn_rate: ratio_u128(exact.failed_after_spawn, started),
        reasons_status: classify_reasons_status(exact, exact_reasons),
        child_zero_protection_refusals: sum_matching(
            child_zero_failure_reasons,
            FailureReason::is_protection_refusal,
        ),
        child_zero_delivery_losses: sum_matching(
            child_zero_failure_reasons,
            FailureReason::is_delivery_loss,
        ),
        child_zero_ipc_failures: sum_matching(
            child_zero_failure_reasons,
            FailureReason::is_ipc_failure,
        ),
        child_zero_unattributed,
        attribution: attr.attribution,
        retry_bounds: attr.retry_bounds,
        forced_retry_bounds: attr.forced_retry_bounds,
        forced_drill_bounds: attr.forced_drill_bounds,
        forced_rework_bounds: attr.forced_rework_bounds,
        planned_check_bounds: attr.planned_check_bounds,
        task_fix_bounds: attr.task_fix_bounds,
        log_forced_rework_bounds: attr.log_forced_rework_bounds,
        steps: steps.metrics,
        actions: ActionMetrics::from_exact(exact),
        log_views,
        pairs,
        local,
        raw,
        logs,
    }
}
