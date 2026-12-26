//! Exact partition-subset and discrete support bounds reconciling `LogViewDay` against legacy
//! `Day` histograms without false inconsistencies or value-dependent search cost.

use std::collections::BTreeMap;

mod candidates;
mod interval;
mod layer1;
mod reasons;
mod solver;
mod sources;
#[cfg(test)]
mod tests;

use interval::Bound;
use layer1::{AxisDemands, BucketDemand};
use reasons::check_reason_bounds;
use solver::check_axis_feasible;
use sources::{
    AxisClosure, ClosureState, D_FORCED, D_OTHER, D_UNKNOWN, P_DRILL, P_RETRY, P_UNTAGGED,
    P_VERIFY, PartitionAxis, Source,
};

use super::closure::TripleGaps;
use super::{LogViewDay, LogViewKind};
use crate::domain::efficiency::{Day, Drill, Operation, Purpose, Reason, totals::Volume};

fn purpose_demand(map: Option<&BTreeMap<Purpose, Volume>>, mask: u8) -> BucketDemand {
    let mut out = BucketDemand::empty();
    let Some(table) = map else {
        return out;
    };
    for (bit, purpose) in [
        (P_VERIFY, Purpose::Verify),
        (P_RETRY, Purpose::Retry),
        (P_DRILL, Purpose::Drill),
        (P_UNTAGGED, Purpose::Initial),
        (P_UNTAGGED, Purpose::Unknown),
    ] {
        if (mask & bit) != 0
            && let Some(&vol) = table.get(&purpose)
        {
            out.add_volume(vol);
        }
    }
    out
}

fn drill_demand(map: &BTreeMap<Drill, Volume>, mask: u8) -> BucketDemand {
    let mut out = BucketDemand::empty();
    for (bit, bucket) in [
        (D_FORCED, Drill::Forced),
        (D_OTHER, Drill::Other),
        (D_UNKNOWN, Drill::Unknown),
    ] {
        if (mask & bit) != 0
            && let Some(&vol) = map.get(&bucket)
        {
            out.add_volume(vol);
        }
    }
    out
}

fn build_purpose_demands(eff: Option<&Day>, closure: AxisClosure) -> AxisDemands {
    let table = eff.map(|d| &d.log_purpose);
    let untagged = match closure {
        AxisClosure::Closed => purpose_demand(table, P_UNTAGGED),
        AxisClosure::Open => BucketDemand::unbounded(),
    };
    let buckets = [
        purpose_demand(table, P_VERIFY),
        purpose_demand(table, P_RETRY),
        purpose_demand(table, P_DRILL),
        untagged,
    ];
    AxisDemands::new(buckets, 4)
}

fn build_drill_demands(log_drill: &BTreeMap<Drill, Volume>, closure: AxisClosure) -> AxisDemands {
    let buckets = [
        drill_demand(log_drill, D_FORCED),
        drill_demand(log_drill, D_OTHER),
        drill_demand(log_drill, D_UNKNOWN),
        BucketDemand::unbounded(),
    ];
    let count = match closure {
        AxisClosure::Closed => 3,
        AxisClosure::Open => 4,
    };
    AxisDemands::new(buckets, count)
}

fn check_all_purpose(sources: &[Source], all_purpose: Option<&BTreeMap<Purpose, Volume>>) -> bool {
    let Some(table) = all_purpose else {
        return true;
    };
    for mask in 1u8..8u8 {
        let ceil = purpose_demand(Some(table), mask);
        let (mut forced_c, mut forced_b) = (0u128, 0u128);
        for &src in sources {
            let (fc, fb) = src.forced_on_all_purpose(mask);
            forced_c += fc;
            forced_b += fb;
        }
        if !ceil.calls.max.covers(forced_c) || !ceil.bytes.max.covers(forced_b) {
            return false;
        }
    }
    true
}

fn log_purpose_complete(eff: Option<&Day>) -> bool {
    let Some(day) = eff else {
        return false;
    };
    let mut log_calls = 0u128;
    for (&op, totals) in &day.operations {
        if !op.is_log() {
            continue;
        }
        if totals.calls == u64::MAX {
            return false;
        }
        log_calls += u128::from(totals.calls);
    }
    let mut sum = 0u128;
    for vol in day.log_purpose.values() {
        if vol.calls == u64::MAX {
            return false;
        }
        sum += u128::from(vol.calls);
    }
    sum == log_calls
}

fn log_drill_complete(eff: Option<&Day>) -> bool {
    let Some(day) = eff else {
        return false;
    };
    let mut log_calls = 0u128;
    for (&op, totals) in &day.operations {
        if !op.is_log() {
            continue;
        }
        if totals.calls == u64::MAX {
            return false;
        }
        log_calls += u128::from(totals.calls);
    }
    let mut sum = 0u128;
    for vol in day.log_drill.values() {
        if vol.calls == u64::MAX {
            return false;
        }
        sum += u128::from(vol.calls);
    }
    sum == log_calls
}

fn collect_sources(
    eff: Option<&Day>,
    day: &LogViewDay,
    gaps: TripleGaps,
    c_retry: &BTreeMap<Reason, u128>,
    c_drill: &BTreeMap<Reason, u128>,
) -> Option<Vec<Source>> {
    let unattr = Source::from_unattr(eff, gaps, c_retry, c_drill)?;
    let mut sources = Vec::with_capacity(11);
    for kind in LogViewKind::ALL {
        sources.push(Source::from_kind(day, kind));
    }
    sources.push(unattr);
    if let Some(eff_day) = eff {
        for &op in eff_day.operations.keys() {
            if op.is_log() && op != Operation::GrepView {
                sources.push(Source::from_other_op(eff_day, op)?);
            }
        }
    }
    Some(sources)
}

fn check_axes(
    sources: &[Source],
    eff: Option<&Day>,
    log_drill: Option<&BTreeMap<Drill, Volume>>,
    closure: ClosureState,
) -> bool {
    let purpose_sources: Vec<_> = sources
        .iter()
        .map(|&s| {
            s.project_axis(PartitionAxis::Purpose, closure, |dm| {
                log_drill.map_or(Bound::Unbounded, |ld| drill_demand(ld, dm).bytes.max)
            })
        })
        .collect();
    if !check_axis_feasible(&purpose_sources, &build_purpose_demands(eff, closure.purpose)) {
        return false;
    }
    let Some(ld) = log_drill else {
        return true;
    };
    let log_purpose = eff.map(|d| &d.log_purpose);
    let drill_sources: Vec<_> = sources
        .iter()
        .map(|&s| {
            s.project_axis(PartitionAxis::Drill, closure, |pm| {
                purpose_demand(log_purpose, pm).bytes.max
            })
        })
        .collect();
    check_axis_feasible(&drill_sources, &build_drill_demands(ld, closure.drill))
}

/// Verifies cross-axis purpose, drill, and reason bounds for one shard and UTC day.
pub(super) fn check_day_bounds(
    eff: Option<&Day>,
    day: &LogViewDay,
    gaps: TripleGaps,
    c_retry: &BTreeMap<Reason, u128>,
    c_drill: &BTreeMap<Reason, u128>,
) -> bool {
    let Some(sources) = collect_sources(eff, day, gaps, c_retry, c_drill) else {
        return false;
    };
    let log_drill = eff.map(|d| &d.log_drill).filter(|m| !m.is_empty());
    let closure = ClosureState {
        purpose: if log_purpose_complete(eff) { AxisClosure::Closed } else { AxisClosure::Open },
        drill: if log_drill.is_some() && log_drill_complete(eff) {
            AxisClosure::Closed
        } else {
            AxisClosure::Open
        },
    };
    check_all_purpose(&sources, eff.map(|d| &d.purpose))
        && check_axes(&sources, eff, log_drill, closure)
        && check_reason_bounds(eff, day, c_retry, c_drill)
}
