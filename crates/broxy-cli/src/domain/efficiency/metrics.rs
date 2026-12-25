//! Derived window metrics for `efficiency1` reports, separating protection refusals from delivery loss.

use serde::Serialize;

use super::{
    Child, Day, Drill, FailureReason, Purpose, Step,
    totals::{Totals, ratio},
};

#[derive(Serialize)]
pub struct Report {
    counts: Day,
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
    child_zero_protection_refusals: u64,
    child_zero_delivery_losses: u64,
    child_zero_ipc_failures: u64,
}

impl Report {
    pub(super) fn from_counts(counts: Day) -> Self {
        Self {
            metrics: build_metrics(&counts),
            counts,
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

fn build_metrics(day: &Day) -> Metrics {
    let (pairs, raw, logs, local, all) = day.volumes_by_mode();
    let missing = day
        .purpose
        .get(&Purpose::Unknown)
        .copied()
        .unwrap_or_default();
    let retries = day.purpose.get(&Purpose::Retry).map_or(0, |v| v.calls);
    let unknown = day
        .log_drill
        .get(&Drill::Unknown)
        .copied()
        .unwrap_or_default();
    let forced = day
        .log_drill
        .get(&Drill::Forced)
        .map_or(0, |v| v.output_bytes);
    let step = |key| day.steps.get(&key).copied().unwrap_or(0);
    let first = step(Step::FirstPass);
    let closed = first
        .saturating_add(step(Step::Recovered))
        .saturating_add(step(Step::Unresolved));
    let child = |key| day.child.get(&key).copied().unwrap_or(0);
    let nonzero = child(Child::ExitNonzero);
    let exits = child(Child::ExitZero).saturating_add(nonzero);
    let started = exits
        .saturating_add(child(Child::Signal))
        .saturating_add(child(Child::Unknown));
    let known_calls = all.calls.saturating_sub(missing.calls);
    Metrics {
        call_coverage: ratio(known_calls, all.calls),
        byte_coverage: ratio(
            all.output_bytes.saturating_sub(missing.output_bytes),
            all.output_bytes,
        ),
        log_call_coverage: ratio(logs.calls.saturating_sub(unknown.calls), logs.calls),
        log_byte_coverage: ratio(
            logs.output_bytes.saturating_sub(unknown.output_bytes),
            logs.output_bytes,
        ),
        log_read_share: ratio(logs.output_bytes, pairs.input_bytes),
        forced_lower: ratio(forced, pairs.input_bytes),
        forced_upper: ratio(
            forced.saturating_add(unknown.output_bytes),
            pairs.input_bytes,
        ),
        expansion_share: ratio(pairs.expanded_bytes, pairs.input_bytes),
        retry_rate: ratio(retries, known_calls),
        first_pass_rate: ratio(first, closed),
        nonzero_rate: ratio(nonzero, exits),
        failure_after_spawn_rate: ratio(day.failed_after_spawn, started),
        child_zero_protection_refusals: sum_matching(
            &day.child_zero_failure_reasons,
            FailureReason::is_protection_refusal,
        ),
        child_zero_delivery_losses: sum_matching(
            &day.child_zero_failure_reasons,
            FailureReason::is_delivery_loss,
        ),
        child_zero_ipc_failures: sum_matching(
            &day.child_zero_failure_reasons,
            FailureReason::is_ipc_failure,
        ),
        pairs,
        local,
        raw,
        logs,
    }
}
