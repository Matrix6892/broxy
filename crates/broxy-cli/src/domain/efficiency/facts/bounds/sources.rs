//! Unified `Source` and `AxisSource` models projecting companion, unattributed, and sibling
//! log operations onto `Purpose` and `Drill` partitions with cross-axis ceiling masks.

use std::collections::BTreeMap;

use super::super::closure::{AxisGap, TripleGaps};
use super::super::{LogViewDay, LogViewKind, sum_kind_reasons};
use super::interval::{Bound, Interval};
use crate::domain::efficiency::{Day, Drill, Labels, Operation, Purpose, Reason, Switch};

pub(super) const P_VERIFY: u8 = 1 << 0;
pub(super) const P_RETRY: u8 = 1 << 1;
pub(super) const P_DRILL: u8 = 1 << 2;
pub(super) const P_UNTAGGED: u8 = 1 << 3;
pub(super) const P_ALL: u8 = P_VERIFY | P_RETRY | P_DRILL | P_UNTAGGED;

pub(super) const D_FORCED: u8 = 1 << 0;
pub(super) const D_OTHER: u8 = 1 << 1;
pub(super) const D_UNKNOWN: u8 = 1 << 2;
pub(super) const D_OVERFLOW: u8 = 1 << 3;
pub(super) const D_CORE: u8 = D_FORCED | D_OTHER | D_UNKNOWN;
pub(super) const D_ALL: u8 = D_CORE | D_OVERFLOW;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PartitionAxis {
    Purpose,
    Drill,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AxisClosure {
    Closed,
    Open,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ClosureState {
    pub(super) purpose: AxisClosure,
    pub(super) drill: AxisClosure,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SourceOrigin {
    GrepView,
    OtherLogOp,
}

/// Axis-projected source consumed uniformly by both Layer 1 bounds and Layer 2 exact search.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct AxisSource {
    pub(super) fixed: [u128; 4],
    pub(super) flex_mask: u8,
    pub(super) flex: Interval,
    pub(super) complete: Interval,
    pub(super) bytes: Interval,
    pub(super) cross_byte_caps: [Bound; 16],
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Source {
    verify: u128,
    retry: u128,
    dr_forced: u128,
    dr_other: u128,
    dr_unknown: u128,
    untagged: u128,
    any_tag: Interval,
    complete: Interval,
    bytes: Interval,
    origin: SourceOrigin,
}

fn split_drill(iter: impl Iterator<Item = (Reason, u128)>) -> (u128, u128, u128) {
    let (mut forced, mut other, mut unknown) = (0u128, 0u128, 0u128);
    for (reason, n) in iter {
        // Reuse the exact classifier that produced the legacy log histogram.
        let bucket = Labels { purpose: Purpose::Drill, reason, switch: Switch::Unknown }.drill();
        match bucket {
            Drill::Forced => forced += n,
            Drill::Other => other += n,
            Drill::Unknown => unknown += n,
        }
    }
    (forced, other, unknown)
}

fn split_drill_map(row: Option<&BTreeMap<Reason, u64>>) -> (u128, u128, u128) {
    row.map_or((0, 0, 0), |map| split_drill(map.iter().map(|(&r, &n)| (r, u128::from(n)))))
}

fn unattr_drill_floors(
    legacy: Option<&BTreeMap<Reason, u64>>,
    companion: &BTreeMap<Reason, u128>,
) -> (u128, u128, u128) {
    legacy.map_or((0, 0, 0), |map| {
        split_drill(map.iter().map(|(&r, &lv)| {
            (r, u128::from(lv).saturating_sub(companion.get(&r).copied().unwrap_or(0)))
        }))
    })
}

fn unattr_reason_floor(
    legacy: Option<&BTreeMap<Reason, u64>>,
    companion: &BTreeMap<Reason, u128>,
) -> u128 {
    legacy.map_or(0, |map| {
        map.iter().fold(0u128, |acc, (&r, &lv)| {
            acc + u128::from(lv).saturating_sub(companion.get(&r).copied().unwrap_or(0))
        })
    })
}

const fn add_if(mask: u8, bit: u8, val: u128) -> u128 {
    if (mask & bit) != 0 { val } else { 0 }
}

impl Source {
    fn from_follow(
        retry: u128,
        dr: (u128, u128, u128),
        triples: (Interval, Interval, Interval),
        origin: SourceOrigin,
    ) -> Self {
        Self {
            verify: 0,
            retry,
            dr_forced: dr.0,
            dr_other: dr.1,
            dr_unknown: dr.2,
            untagged: 0,
            any_tag: triples.0,
            complete: triples.1,
            bytes: triples.2,
            origin,
        }
    }

    pub(super) fn from_kind(day: &LogViewDay, kind: LogViewKind) -> Self {
        let totals = day.views.get(&kind).copied().unwrap_or_default();
        let calls = u128::from(totals.calls);
        let verify = u128::from(day.verify_calls.get(&kind).copied().unwrap_or(0));
        let retry = sum_kind_reasons(day.retry_reasons.get(&kind));
        let (dr_forced, dr_other, dr_unknown) = split_drill_map(day.drill_reasons.get(&kind));
        let drill = dr_forced + dr_other + dr_unknown;
        Self {
            verify,
            retry,
            dr_forced,
            dr_other,
            dr_unknown,
            untagged: calls.saturating_sub(verify + retry + drill),
            any_tag: Interval::exact(0),
            complete: Interval::exact(u128::from(totals.complete)),
            bytes: Interval::from_u64(totals.output_bytes),
            origin: SourceOrigin::GrepView,
        }
    }

    pub(super) fn from_unattr(
        eff: Option<&Day>,
        gaps: TripleGaps,
        c_retry: &BTreeMap<Reason, u128>,
        c_drill: &BTreeMap<Reason, u128>,
    ) -> Option<Self> {
        let l_retry = eff.and_then(|d| d.retry_reasons.get(&Operation::GrepView));
        let l_drill = eff.and_then(|d| d.drill_reasons.get(&Operation::GrepView));
        let retry = unattr_reason_floor(l_retry, c_retry);
        let dr = unattr_drill_floors(l_drill, c_drill);
        let follow = retry + dr.0 + dr.1 + dr.2;
        let any_tag = match gaps.calls {
            AxisGap::Exact(rc) => Interval::exact(rc.checked_sub(follow)?),
            AxisGap::Saturated => Interval::unbounded(),
        };
        let triples = (any_tag, Interval::from_gap(gaps.complete), Interval::from_gap(gaps.output_bytes));
        Some(Self::from_follow(retry, dr, triples, SourceOrigin::GrepView))
    }

    pub(super) fn from_other_op(day: &Day, op: Operation) -> Option<Self> {
        let totals = day.operations.get(&op)?;
        let retry = sum_kind_reasons(day.retry_reasons.get(&op));
        let (dr_forced, dr_other, dr_unknown) = split_drill_map(day.drill_reasons.get(&op));
        let follow = retry + dr_forced + dr_other + dr_unknown;
        let any_tag = if totals.calls == u64::MAX {
            Interval { min: u128::from(u64::MAX).saturating_sub(follow), max: Bound::Unbounded }
        } else {
            Interval::exact(u128::from(totals.calls).checked_sub(follow)?)
        };
        let triples = (any_tag, Interval::from_u64(totals.complete), Interval::from_u64(totals.output_bytes));
        Some(Self::from_follow(retry, (dr_forced, dr_other, dr_unknown), triples, SourceOrigin::OtherLogOp))
    }

    pub(super) fn forced_on_all_purpose(self, mask: u8) -> (u128, u128) {
        if matches!(self.origin, SourceOrigin::OtherLogOp) {
            return (0, 0);
        }
        let drill = self.dr_forced + self.dr_other + self.dr_unknown;
        let tagged = add_if(mask, P_VERIFY, self.verify)
            + add_if(mask, P_RETRY, self.retry)
            + add_if(mask, P_DRILL, drill)
            + add_if(mask, P_UNTAGGED, self.untagged);
        let fixed_all = self.verify + self.retry + drill + self.untagged;
        let forced_bytes = match Bound::Exact(fixed_all).add(self.any_tag.max) {
            Bound::Exact(total) if tagged == total => self.bytes.min,
            Bound::Exact(_) | Bound::Unbounded => 0,
        };
        (tagged, forced_bytes)
    }

    fn cross_mask(self, axis: PartitionAxis, mask: u8, closure: ClosureState) -> Option<u8> {
        let other_op = matches!(self.origin, SourceOrigin::OtherLogOp);
        if matches!(axis, PartitionAxis::Purpose) && other_op && matches!(closure.drill, AxisClosure::Open) {
            return None;
        }
        if matches!(axis, PartitionAxis::Drill)
            && ((mask & D_OVERFLOW) != 0 || (other_op && matches!(closure.purpose, AxisClosure::Open)))
        {
            return None;
        }
        let has_any = !self.any_tag.max.is_zero();
        let cells = [
            (self.verify, P_VERIFY, D_OTHER),
            (self.retry, P_RETRY, D_OTHER),
            (self.dr_forced, P_DRILL, D_FORCED),
            (self.dr_other, P_DRILL, D_OTHER),
            (self.dr_unknown, P_DRILL, D_UNKNOWN),
            (self.untagged, P_UNTAGGED, D_OTHER | D_UNKNOWN),
        ];
        let mut out = 0u8;
        for (count, p_bit, d_bits) in cells {
            if count == 0 && !has_any {
                continue;
            }
            match axis {
                PartitionAxis::Purpose if (mask & p_bit) != 0 => out |= d_bits,
                PartitionAxis::Drill if (mask & d_bits) != 0 => out |= p_bit,
                PartitionAxis::Purpose | PartitionAxis::Drill => (),
            }
        }
        if matches!(axis, PartitionAxis::Drill)
            && (out & P_UNTAGGED) != 0
            && matches!(closure.purpose, AxisClosure::Open)
        {
            return None;
        }
        Some(out)
    }

    fn axis_calls(self, axis: PartitionAxis, drill: AxisClosure) -> ([u128; 4], u8, Interval) {
        match axis {
            PartitionAxis::Purpose => {
                let drill_calls = self.dr_forced + self.dr_other + self.dr_unknown;
                let mask = if self.any_tag.max.is_zero() { 0 } else { P_ALL };
                ([self.verify, self.retry, drill_calls, self.untagged], mask, self.any_tag)
            }
            PartitionAxis::Drill => {
                let fixed =
                    [self.dr_forced, self.verify + self.retry + self.dr_other, self.dr_unknown, 0];
                let (mask, flex) = if self.untagged > 0 {
                    (D_OTHER | D_UNKNOWN, Interval::exact(self.untagged))
                } else if !self.any_tag.max.is_zero() {
                    let overflow = matches!(self.origin, SourceOrigin::OtherLogOp)
                        && matches!(drill, AxisClosure::Open);
                    (if overflow { D_ALL } else { D_CORE }, self.any_tag)
                } else {
                    (0, Interval::exact(0))
                };
                (fixed, mask, flex)
            }
        }
    }

    pub(super) fn split_reads(self) -> AxisSource {
        AxisSource {
            fixed: [
                self.verify,
                self.retry + self.untagged,
                self.dr_forced,
                self.dr_other + self.dr_unknown,
            ],
            flex_mask: if self.any_tag.max.is_zero() { 0 } else { P_ALL },
            flex: self.any_tag,
            complete: self.complete,
            bytes: self.bytes,
            cross_byte_caps: [Bound::Unbounded; 16],
        }
    }

    pub(super) fn project_axis(
        self,
        axis: PartitionAxis,
        closure: ClosureState,
        other_cap: impl Fn(u8) -> Bound,
    ) -> AxisSource {
        let mut cross_byte_caps = [Bound::Unbounded; 16];
        for mask in 1u8..16u8 {
            if let Some(other) = self.cross_mask(axis, mask, closure)
                && let Some(slot) = cross_byte_caps.get_mut(usize::from(mask))
            {
                *slot = other_cap(other);
            }
        }
        let (fixed, flex_mask, flex) = self.axis_calls(axis, closure.drill);
        AxisSource { fixed, flex_mask, flex, complete: self.complete, bytes: self.bytes, cross_byte_caps }
    }
}
