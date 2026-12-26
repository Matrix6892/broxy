//! Exact partition-subset bounds reconciling `LogViewDay` against legacy `Day` histograms.
//!
//! Unifies companion kinds, unattributed `GrepView` remainders, and other log operations under
//! one `Source` model to prove homogeneous byte/complete bounds without false inconsistencies.

use std::collections::{BTreeMap, BTreeSet};

mod sources;

use sources::{
    Bound, D_FORCED, D_OTHER, D_UNKNOWN, P_DRILL, P_RETRY, P_UNTAGGED, P_VERIFY, PartitionAxis,
    Source, SourceBounds,
};

use super::closure::TripleGaps;
use super::{LogViewDay, LogViewKind, sum_kind_reasons};
use crate::domain::efficiency::{Day, Drill, Operation, Purpose, Reason, totals::Volume};

#[derive(Clone, Copy)]
struct Demand {
    calls_min: u128,
    calls_max: Bound,
    bytes_min: u128,
    bytes_max: Bound,
    min_complete: u128,
}

impl Demand {
    const fn empty() -> Self {
        Self {
            calls_min: 0,
            calls_max: Bound::Exact(0),
            bytes_min: 0,
            bytes_max: Bound::Exact(0),
            min_complete: 0,
        }
    }

    fn add_volume(&mut self, vol: Volume) {
        self.calls_min += u128::from(vol.calls);
        self.calls_max = self.calls_max.add(Bound::from_u64(vol.calls));
        self.bytes_min += u128::from(vol.output_bytes);
        self.bytes_max = self.bytes_max.add(Bound::from_u64(vol.output_bytes));
        if vol.output_bytes > 0 {
            self.min_complete += 1;
        }
    }
}

fn purpose_demand(map: Option<&BTreeMap<Purpose, Volume>>, mask: u8) -> Demand {
    let mut out = Demand::empty();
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

fn drill_demand(map: &BTreeMap<Drill, Volume>, mask: u8) -> Demand {
    let mut out = Demand::empty();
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

fn check_subset(sources: &[SourceBounds], demand: Demand, leg_need_complete: u128) -> bool {
    let (mut forced_calls, mut forced_complete, mut forced_bytes) = (0u128, 0u128, 0u128);
    for &src in sources {
        forced_calls += src.forced_calls;
        forced_complete += src.forced_complete;
        forced_bytes += src.forced_bytes;
    }
    if !demand.calls_max.covers(forced_calls) || !demand.bytes_max.covers(forced_bytes) {
        return false;
    }
    let extra = match demand.calls_max {
        Bound::Exact(max_c) => Bound::Exact(max_c - forced_calls),
        Bound::Unbounded => Bound::Unbounded,
    };
    let (mut max_c, mut max_k, mut max_b) = (Bound::Exact(0), Bound::Exact(0), Bound::Exact(0));
    for &src in sources {
        let sc = Bound::Exact(src.forced_calls).add(src.non_forced_calls.min_with(extra));
        let sk = src.complete_cap.min_with(sc);
        let sb = if sk.is_zero() {
            Bound::Exact(0)
        } else {
            src.bytes_cap
        };
        max_c = max_c.add(sc);
        max_k = max_k.add(sk);
        max_b = max_b.add(sb);
    }
    max_c.covers(demand.calls_min)
        && max_b.covers(demand.bytes_min)
        && max_k.covers(forced_complete.max(leg_need_complete))
}

fn check_partition(
    sources: &[Source],
    axis: PartitionAxis,
    mask_end: u8,
    demand_of: impl Fn(u8) -> Demand,
    all_purpose: Option<&BTreeMap<Purpose, Volume>>,
) -> bool {
    let bits = axis.bits();
    let mut single_need = Vec::with_capacity(bits.len());
    for &bit in bits {
        let forced: u128 = sources
            .iter()
            .map(|s| s.project(axis, bit).forced_complete)
            .sum();
        single_need.push((bit, forced.max(demand_of(bit).min_complete)));
    }
    let mut projected = Vec::with_capacity(sources.len());
    for mask in 1u8..mask_end {
        projected.clear();
        for &src in sources {
            projected.push(src.project(axis, mask));
        }
        let leg_need: u128 = single_need
            .iter()
            .filter(|&&(bit, _)| (mask & bit) != 0)
            .map(|&(_, need)| need)
            .sum();
        if !check_subset(&projected, demand_of(mask), leg_need) {
            return false;
        }
        if let Some(table) = all_purpose
            && mask < 8
        {
            let ceil = purpose_demand(Some(table), mask);
            let forced_c: u128 = projected.iter().map(|s| s.forced_calls).sum();
            let forced_b: u128 = projected.iter().map(|s| s.forced_bytes).sum();
            if !ceil.calls_max.covers(forced_c) || !ceil.bytes_max.covers(forced_b) {
                return false;
            }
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

fn reason_subset_fits(day: &LogViewDay, reasons: &BTreeMap<Reason, Volume>, mask: u8) -> bool {
    let mut active = BTreeSet::new();
    let (mut calls, mut bytes) = (0u128, 0u128);
    for (bit, kind) in [1u8, 2u8, 4u8].into_iter().zip(LogViewKind::ALL) {
        if (mask & bit) == 0 {
            continue;
        }
        let totals = day.views.get(&kind).copied().unwrap_or_default();
        let verify = day.verify_calls.get(&kind).copied().unwrap_or(0);
        let follow = sum_kind_reasons(day.retry_reasons.get(&kind))
            + sum_kind_reasons(day.drill_reasons.get(&kind));
        if totals.calls == 0 || verify > 0 || follow != u128::from(totals.calls) {
            return true;
        }
        calls += u128::from(totals.calls);
        bytes += u128::from(totals.output_bytes);
        for table in [&day.retry_reasons, &day.drill_reasons] {
            if let Some(row) = table.get(&kind) {
                for (&r, &n) in row {
                    if n > 0 {
                        active.insert(r);
                    }
                }
            }
        }
    }
    let mut dem = Demand::empty();
    for r in active {
        if let Some(&vol) = reasons.get(&r) {
            dem.add_volume(vol);
        }
    }
    dem.calls_max.covers(calls) && dem.bytes_max.covers(bytes)
}

fn check_reason_bounds(
    eff: Option<&Day>,
    day: &LogViewDay,
    c_retry: &BTreeMap<Reason, u128>,
    c_drill: &BTreeMap<Reason, u128>,
) -> bool {
    let Some(reasons) = eff.map(|d| &d.reason).filter(|m| !m.is_empty()) else {
        return true;
    };
    let max = u128::from(u64::MAX);
    let mut by_reason = BTreeMap::<Reason, u128>::new();
    for (&r, &n) in c_retry.iter().chain(c_drill.iter()) {
        *by_reason.entry(r).or_default() += n;
    }
    for (r, count) in by_reason {
        let leg = reasons.get(&r).map_or(0, |v| u128::from(v.calls));
        if leg < max && count > leg {
            return false;
        }
    }
    (1u8..8u8).all(|mask| reason_subset_fits(day, reasons, mask))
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
            if op.is_log()
                && op != Operation::GrepView
                && let Some(src) = Source::from_other_op(eff_day, op)
            {
                sources.push(src);
            }
        }
    }
    Some(sources)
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
    let mask_end = if log_purpose_complete(eff) { 16 } else { 8 };
    if !check_partition(
        &sources,
        PartitionAxis::Purpose,
        mask_end,
        |m| purpose_demand(eff.map(|d| &d.log_purpose), m),
        eff.map(|d| &d.purpose),
    ) {
        return false;
    }
    if let Some(log_drill) = eff.map(|d| &d.log_drill).filter(|m| !m.is_empty())
        && !check_partition(
            &sources,
            PartitionAxis::Drill,
            8,
            |m| drill_demand(log_drill, m),
            None,
        )
    {
        return false;
    }
    check_reason_bounds(eff, day, c_retry, c_drill)
}
