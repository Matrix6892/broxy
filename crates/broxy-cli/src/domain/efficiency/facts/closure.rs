//! Per-day, per-shard accounting closure checks between legacy `Operation::GrepView` and
//! companion `LogViewDay` with component-wise triple/remainder invariants and per-axis saturation.

use std::collections::BTreeMap;

use super::{LogViewDay, LogViewKind, sum_kind_reasons, window::ExactTriple};
use crate::domain::efficiency::{Day, Operation, Purpose, Reason};

/// Per-axis closure remainder for one day and one shard.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AxisGap {
    /// Exact non-negative remainder `legacy - companion` on an unsaturated axis.
    Exact(u128),
    /// Legacy `u64::MAX` saturation prevents recovering the exact remainder on this axis.
    Saturated,
}

/// Independent per-axis gaps for `(calls, complete, output_bytes)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct TripleGaps {
    pub(super) calls: AxisGap,
    pub(super) complete: AxisGap,
    pub(super) output_bytes: AxisGap,
}

/// Complete closure verdict for one `(Day, LogViewDay)` pair on a single shard.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DayClosure {
    Exact,
    Incomplete(TripleGaps),
    Contradictory,
}

pub(super) fn legacy_triple(eff: Option<&Day>) -> ExactTriple {
    let Some(totals) = eff.and_then(|day| day.operations.get(&Operation::GrepView)) else {
        return ExactTriple::default();
    };
    ExactTriple {
        calls: u128::from(totals.calls),
        complete: u128::from(totals.complete),
        output_bytes: u128::from(totals.output_bytes),
    }
}

fn companion_triple(day: &LogViewDay) -> ExactTriple {
    let mut sum = ExactTriple::default();
    for &totals in day.views.values() {
        sum.calls += u128::from(totals.calls);
        sum.complete += u128::from(totals.complete);
        sum.output_bytes += u128::from(totals.output_bytes);
    }
    sum
}

fn collapse_reasons(
    table: &BTreeMap<LogViewKind, BTreeMap<Reason, u64>>,
) -> BTreeMap<Reason, u128> {
    let mut out = BTreeMap::new();
    for row in table.values() {
        for (&reason, &count) in row {
            if count > 0 {
                *out.entry(reason).or_default() += u128::from(count);
            }
        }
    }
    out
}

fn reasons_fit_upper(
    legacy: Option<&BTreeMap<Reason, u64>>,
    companion: &BTreeMap<Reason, u128>,
) -> bool {
    let max = u128::from(u64::MAX);
    for (&reason, &c_val) in companion {
        let l_val = u128::from(legacy.and_then(|m| m.get(&reason)).copied().unwrap_or(0));
        if l_val < max && c_val > l_val {
            return false;
        }
    }
    true
}

fn unattributed_reason_floor(
    legacy: Option<&BTreeMap<Reason, u64>>,
    companion: &BTreeMap<Reason, u128>,
) -> u128 {
    let Some(map) = legacy else {
        return 0;
    };
    map.iter().fold(0u128, |acc, (&reason, &l_val)| {
        let c_val = companion.get(&reason).copied().unwrap_or(0);
        acc + u128::from(l_val).saturating_sub(c_val)
    })
}

fn other_log_verify_capacity(eff: Option<&Day>) -> Option<u128> {
    let Some(day) = eff else {
        return Some(0);
    };
    let mut cap = 0u128;
    for (&op, totals) in &day.operations {
        if !op.is_log() || op == Operation::GrepView {
            continue;
        }
        if totals.calls == u64::MAX {
            return None;
        }
        let follow = sum_kind_reasons(day.retry_reasons.get(&op))
            + sum_kind_reasons(day.drill_reasons.get(&op));
        cap += u128::from(totals.calls).saturating_sub(follow);
    }
    Some(cap)
}

fn calls_and_complete_gaps(legacy: ExactTriple, comp: ExactTriple) -> Option<(AxisGap, AxisGap)> {
    let max = u128::from(u64::MAX);
    match (legacy.calls == max, legacy.complete == max) {
        (false, false) => {
            let rem_calls = legacy.calls.checked_sub(comp.calls)?;
            let rem_complete = legacy.complete.checked_sub(comp.complete)?;
            (rem_complete <= rem_calls)
                .then_some((AxisGap::Exact(rem_calls), AxisGap::Exact(rem_complete)))
        }
        (true, false) => {
            let rem_complete = legacy.complete.checked_sub(comp.complete)?;
            let calls_gap = if comp.calls == max && rem_complete == 0 {
                AxisGap::Exact(0)
            } else {
                AxisGap::Saturated
            };
            Some((calls_gap, AxisGap::Exact(rem_complete)))
        }
        (true, true) => {
            if comp.calls == max && comp.complete == max {
                Some((AxisGap::Exact(0), AxisGap::Exact(0)))
            } else {
                Some((AxisGap::Saturated, AxisGap::Saturated))
            }
        }
        (false, true) => None,
    }
}

fn output_bytes_gap(
    legacy: ExactTriple,
    comp: ExactTriple,
    complete: AxisGap,
) -> Option<AxisGap> {
    let max = u128::from(u64::MAX);
    if legacy.output_bytes < max {
        let rem_bytes = legacy.output_bytes.checked_sub(comp.output_bytes)?;
        if complete == AxisGap::Exact(0) && rem_bytes > 0 {
            return None;
        }
        return Some(AxisGap::Exact(rem_bytes));
    }
    if comp.output_bytes > max {
        return Some(AxisGap::Saturated);
    }
    if comp.output_bytes < max {
        return (complete != AxisGap::Exact(0)).then_some(AxisGap::Saturated);
    }
    Some(if complete == AxisGap::Exact(0) {
        AxisGap::Exact(0)
    } else {
        AxisGap::Saturated
    })
}

fn triple_gaps(legacy: ExactTriple, comp: ExactTriple) -> Option<TripleGaps> {
    let (calls, complete) = calls_and_complete_gaps(legacy, comp)?;
    let output_bytes = output_bytes_gap(legacy, comp, complete)?;
    Some(TripleGaps {
        calls,
        complete,
        output_bytes,
    })
}

fn verify_upper_fits(eff: Option<&Day>, c_verify: u128) -> bool {
    let max = u128::from(u64::MAX);
    let log_verify = eff
        .and_then(|d| d.log_purpose.get(&Purpose::Verify))
        .map_or(0, |v| u128::from(v.calls));
    let all_verify = eff
        .and_then(|d| d.purpose.get(&Purpose::Verify))
        .map_or(0, |v| u128::from(v.calls));
    (log_verify == max || c_verify <= log_verify) && (all_verify == max || c_verify <= all_verify)
}

fn verify_lower_fits(
    eff: Option<&Day>,
    c_verify: u128,
    rem_calls: u128,
    min_unattr_follow: u128,
) -> bool {
    let Some(other_cap) = other_log_verify_capacity(eff) else {
        return true;
    };
    let log_verify = eff
        .and_then(|d| d.log_purpose.get(&Purpose::Verify))
        .map_or(0, |v| u128::from(v.calls));
    let max_unattr_verify = rem_calls.saturating_sub(min_unattr_follow);
    c_verify + max_unattr_verify + other_cap >= log_verify
}

fn resolve_followup_gaps(
    eff: Option<&Day>,
    legacy: ExactTriple,
    day: &LogViewDay,
    mut gaps: TripleGaps,
) -> Option<TripleGaps> {
    let l_retry = eff.and_then(|d| d.retry_reasons.get(&Operation::GrepView));
    let l_drill = eff.and_then(|d| d.drill_reasons.get(&Operation::GrepView));
    let c_retry = collapse_reasons(&day.retry_reasons);
    let c_drill = collapse_reasons(&day.drill_reasons);
    let c_verify: u128 = day.verify_calls.values().map(|&n| u128::from(n)).sum();
    if !reasons_fit_upper(l_retry, &c_retry)
        || !reasons_fit_upper(l_drill, &c_drill)
        || !verify_upper_fits(eff, c_verify)
    {
        return None;
    }
    let min_unattr_follow = unattributed_reason_floor(l_retry, &c_retry)
        + unattributed_reason_floor(l_drill, &c_drill);
    if let AxisGap::Exact(rem_calls) = gaps.calls
        && (min_unattr_follow > rem_calls
            || !verify_lower_fits(eff, c_verify, rem_calls, min_unattr_follow))
    {
        let max = u128::from(u64::MAX);
        if legacy.calls < max {
            return None;
        }
        gaps.calls = AxisGap::Saturated;
        if legacy.complete == max {
            gaps.complete = AxisGap::Saturated;
            if legacy.output_bytes == max {
                gaps.output_bytes = AxisGap::Saturated;
            }
        }
    }
    Some(gaps)
}

pub(super) fn check_day_closure(
    eff: Option<&Day>,
    legacy: ExactTriple,
    facts: Option<&LogViewDay>,
) -> DayClosure {
    let empty = LogViewDay::default();
    let day = facts.unwrap_or(&empty);
    if !legacy.is_valid() || !day.is_valid() {
        return DayClosure::Contradictory;
    }
    let comp = companion_triple(day);
    if !comp.is_valid() {
        return DayClosure::Contradictory;
    }
    let Some(base_gaps) = triple_gaps(legacy, comp) else {
        return DayClosure::Contradictory;
    };
    let Some(gaps) = resolve_followup_gaps(eff, legacy, day, base_gaps) else {
        return DayClosure::Contradictory;
    };
    if gaps.calls == AxisGap::Exact(0)
        && gaps.complete == AxisGap::Exact(0)
        && gaps.output_bytes == AxisGap::Exact(0)
    {
        DayClosure::Exact
    } else {
        DayClosure::Incomplete(gaps)
    }
}
