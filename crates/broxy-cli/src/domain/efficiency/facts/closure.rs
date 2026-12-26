//! Per-day, per-shard accounting closure checks between legacy `Operation::GrepView` and
//! companion `LogViewDay` with component-wise triple/remainder invariants and per-axis saturation.

use std::collections::BTreeMap;

use super::bounds::check_day_bounds;
use super::{LogViewDay, LogViewKind, LogViewStatus, window::ExactTriple};
use crate::domain::efficiency::{Day, Operation, Reason};

/// Per-axis closure remainder for one day and one shard.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AxisGap {
    /// Exact non-negative remainder `legacy - companion` on an unsaturated axis.
    Exact(u128),
    /// Legacy `u64::MAX` saturation prevents recovering the exact remainder on this axis.
    Saturated,
}

impl AxisGap {
    pub(super) const fn exact(self) -> Option<u128> {
        match self {
            Self::Exact(n) => Some(n),
            Self::Saturated => None,
        }
    }
}

/// Independent per-axis gaps for `(calls, complete, output_bytes)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct TripleGaps {
    pub(super) calls: AxisGap,
    pub(super) complete: AxisGap,
    pub(super) output_bytes: AxisGap,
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

// The old writer saturates each axis separately. Even identical saturated
// counters cannot exclude additional zero-byte or unmeasured calls.
fn triple_gaps(legacy: ExactTriple, comp: ExactTriple) -> Option<TripleGaps> {
    let max = u128::from(u64::MAX);
    let calls = if legacy.calls == max {
        AxisGap::Saturated
    } else {
        AxisGap::Exact(legacy.calls.checked_sub(comp.calls)?)
    };
    let complete = if legacy.complete == max {
        AxisGap::Saturated
    } else {
        AxisGap::Exact(legacy.complete.checked_sub(comp.complete)?)
    };
    if let (AxisGap::Exact(n), AxisGap::Exact(k)) = (calls, complete)
        && k > n
    {
        return None;
    }
    let output_bytes = if legacy.output_bytes == max {
        AxisGap::Saturated
    } else {
        AxisGap::Exact(legacy.output_bytes.checked_sub(comp.output_bytes)?)
    };
    if complete == AxisGap::Exact(0) && legacy.output_bytes > comp.output_bytes {
        return None;
    }
    Some(TripleGaps {
        calls,
        complete,
        output_bytes,
    })
}

/// Contradictions cannot be cancelled by a different day or shard.
pub(super) fn check_day_closure(
    eff: Option<&Day>,
    legacy: ExactTriple,
    facts: Option<&LogViewDay>,
) -> Result<TripleGaps, LogViewStatus> {
    let empty = LogViewDay::default();
    let day = facts.unwrap_or(&empty);
    if !legacy.is_valid() || !day.is_valid() {
        return Err(LogViewStatus::Inconsistent);
    }
    let comp = companion_triple(day);
    if !comp.is_valid() {
        return Err(LogViewStatus::Inconsistent);
    }
    let gaps = triple_gaps(legacy, comp).ok_or(LogViewStatus::Inconsistent)?;
    let l_retry = eff.and_then(|d| d.retry_reasons.get(&Operation::GrepView));
    let l_drill = eff.and_then(|d| d.drill_reasons.get(&Operation::GrepView));
    let c_retry = collapse_reasons(&day.retry_reasons);
    let c_drill = collapse_reasons(&day.drill_reasons);
    if !reasons_fit_upper(l_retry, &c_retry) || !reasons_fit_upper(l_drill, &c_drill) {
        return Err(LogViewStatus::Inconsistent);
    }
    check_day_bounds(eff, day, gaps, &c_retry, &c_drill)?;
    Ok(gaps)
}
