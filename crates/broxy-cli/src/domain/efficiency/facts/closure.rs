//! Per-day, per-shard accounting closure checks between legacy `Operation::GrepView` and
//! companion `LogViewDay` with component-wise triple/remainder invariants and per-axis saturation.

use std::collections::BTreeMap;

use super::bounds::check_day_bounds;
use super::{LogViewDay, LogViewKind, window::ExactTriple};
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

fn bytes_gap_exact_complete(
    legacy: ExactTriple,
    comp: ExactTriple,
    rem_complete: u128,
) -> Option<AxisGap> {
    let max = u128::from(u64::MAX);
    if legacy.output_bytes < max {
        let rem_bytes = legacy.output_bytes.checked_sub(comp.output_bytes)?;
        return (rem_complete > 0 || rem_bytes == 0).then_some(AxisGap::Exact(rem_bytes));
    }
    if comp.output_bytes > max {
        return Some(AxisGap::Saturated);
    }
    if comp.output_bytes < max {
        return (rem_complete > 0).then_some(AxisGap::Saturated);
    }
    Some(if rem_complete == 0 {
        AxisGap::Exact(0)
    } else {
        AxisGap::Saturated
    })
}

fn saturated_calls_and_complete_gaps(
    legacy: ExactTriple,
    comp: ExactTriple,
) -> Option<TripleGaps> {
    let max = u128::from(u64::MAX);
    let counts_match = comp.calls == max && comp.complete == max;
    if legacy.output_bytes < max {
        let rem_bytes = legacy.output_bytes.checked_sub(comp.output_bytes)?;
        let count_gap = if counts_match && rem_bytes == 0 {
            AxisGap::Exact(0)
        } else {
            AxisGap::Saturated
        };
        return Some(TripleGaps {
            calls: count_gap,
            complete: count_gap,
            output_bytes: AxisGap::Exact(rem_bytes),
        });
    }
    if counts_match && comp.output_bytes == max {
        return Some(TripleGaps {
            calls: AxisGap::Exact(0),
            complete: AxisGap::Exact(0),
            output_bytes: AxisGap::Exact(0),
        });
    }
    if counts_match && comp.output_bytes > max {
        return Some(TripleGaps {
            calls: AxisGap::Exact(0),
            complete: AxisGap::Exact(0),
            output_bytes: AxisGap::Saturated,
        });
    }
    Some(TripleGaps {
        calls: AxisGap::Saturated,
        complete: AxisGap::Saturated,
        output_bytes: AxisGap::Saturated,
    })
}

fn triple_gaps(legacy: ExactTriple, comp: ExactTriple) -> Option<TripleGaps> {
    let max = u128::from(u64::MAX);
    match (legacy.calls == max, legacy.complete == max) {
        (false, true) => None,
        (false, false) => {
            let rem_calls = legacy.calls.checked_sub(comp.calls)?;
            let rem_complete = legacy.complete.checked_sub(comp.complete)?;
            if rem_complete > rem_calls {
                return None;
            }
            let output_bytes = bytes_gap_exact_complete(legacy, comp, rem_complete)?;
            Some(TripleGaps {
                calls: AxisGap::Exact(rem_calls),
                complete: AxisGap::Exact(rem_complete),
                output_bytes,
            })
        }
        (true, false) => {
            let rem_complete = legacy.complete.checked_sub(comp.complete)?;
            let output_bytes = bytes_gap_exact_complete(legacy, comp, rem_complete)?;
            let calls = if comp.calls == max && rem_complete == 0 {
                AxisGap::Exact(0)
            } else {
                AxisGap::Saturated
            };
            Some(TripleGaps {
                calls,
                complete: AxisGap::Exact(rem_complete),
                output_bytes,
            })
        }
        (true, true) => saturated_calls_and_complete_gaps(legacy, comp),
    }
}

fn promote_saturated_gaps(legacy: ExactTriple, gaps: TripleGaps) -> Option<TripleGaps> {
    let max = u128::from(u64::MAX);
    if gaps.calls != AxisGap::Exact(0) || legacy.calls < max {
        return None;
    }
    let complete = if legacy.complete == max {
        AxisGap::Saturated
    } else {
        gaps.complete
    };
    let output_bytes = if legacy.complete == max && legacy.output_bytes == max {
        AxisGap::Saturated
    } else {
        gaps.output_bytes
    };
    Some(TripleGaps {
        calls: AxisGap::Saturated,
        complete,
        output_bytes,
    })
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
    let l_retry = eff.and_then(|d| d.retry_reasons.get(&Operation::GrepView));
    let l_drill = eff.and_then(|d| d.drill_reasons.get(&Operation::GrepView));
    let c_retry = collapse_reasons(&day.retry_reasons);
    let c_drill = collapse_reasons(&day.drill_reasons);
    if !reasons_fit_upper(l_retry, &c_retry) || !reasons_fit_upper(l_drill, &c_drill) {
        return DayClosure::Contradictory;
    }
    let gaps = if check_day_bounds(eff, day, base_gaps, &c_retry, &c_drill) {
        base_gaps
    } else if let Some(promoted) = promote_saturated_gaps(legacy, base_gaps)
        && check_day_bounds(eff, day, promoted, &c_retry, &c_drill)
    {
        promoted
    } else {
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
