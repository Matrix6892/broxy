//! Unified `Source` and `Bound` models for cross-axis `LogViewDay` closure bounds.

use std::collections::BTreeMap;

use super::super::closure::{AxisGap, TripleGaps};
use super::super::{LogViewDay, LogViewKind, sum_kind_reasons};
use crate::domain::efficiency::{Day, Drill, Operation, Reason};

pub(super) const P_VERIFY: u8 = 1 << 0;
pub(super) const P_RETRY: u8 = 1 << 1;
pub(super) const P_DRILL: u8 = 1 << 2;
pub(super) const P_UNTAGGED: u8 = 1 << 3;

pub(super) const D_FORCED: u8 = 1 << 0;
pub(super) const D_OTHER: u8 = 1 << 1;
pub(super) const D_UNKNOWN: u8 = 1 << 2;

/// Possibly-saturated upper bound where `u64::MAX` loses the finite ceiling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Bound {
    Exact(u128),
    Unbounded,
}

impl Bound {
    pub(super) const fn from_gap(gap: AxisGap) -> Self {
        match gap {
            AxisGap::Exact(n) => Self::Exact(n),
            AxisGap::Saturated => Self::Unbounded,
        }
    }

    pub(super) fn from_u64(value: u64) -> Self {
        if value == u64::MAX {
            Self::Unbounded
        } else {
            Self::Exact(u128::from(value))
        }
    }

    pub(super) const fn add(self, other: Self) -> Self {
        match (self, other) {
            (Self::Exact(a), Self::Exact(b)) => Self::Exact(a + b),
            (Self::Unbounded, Self::Exact(_) | Self::Unbounded)
            | (Self::Exact(_), Self::Unbounded) => Self::Unbounded,
        }
    }

    pub(super) fn min_with(self, limit: Self) -> Self {
        match (self, limit) {
            (Self::Exact(a), Self::Exact(b)) => Self::Exact(a.min(b)),
            (Self::Exact(a), Self::Unbounded) | (Self::Unbounded, Self::Exact(a)) => {
                Self::Exact(a)
            }
            (Self::Unbounded, Self::Unbounded) => Self::Unbounded,
        }
    }

    pub(super) const fn is_zero(self) -> bool {
        matches!(self, Self::Exact(0))
    }

    pub(super) const fn covers(self, demand: u128) -> bool {
        match self {
            Self::Exact(cap) => demand <= cap,
            Self::Unbounded => true,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum PartitionAxis {
    Purpose,
    Drill,
}

impl PartitionAxis {
    pub(super) const fn bits(self) -> &'static [u8] {
        match self {
            Self::Purpose => &[P_VERIFY, P_RETRY, P_DRILL, P_UNTAGGED],
            Self::Drill => &[D_FORCED, D_OTHER, D_UNKNOWN],
        }
    }
}

#[derive(Clone, Copy)]
enum ForceMode {
    Enforced {
        exact_calls: Option<u128>,
        exact_complete: Option<u128>,
        exact_bytes: Option<u128>,
    },
    CapacityOnly {
        calls_cap: Bound,
    },
}

#[derive(Clone, Copy)]
pub(super) struct Source {
    verify: u128,
    retry: u128,
    dr_forced: u128,
    dr_other: u128,
    dr_unknown: u128,
    untagged: u128,
    any_tag: Bound,
    complete_cap: Bound,
    bytes_cap: Bound,
    mode: ForceMode,
}

#[derive(Clone, Copy)]
pub(super) struct SourceBounds {
    pub(super) forced_calls: u128,
    pub(super) forced_complete: u128,
    pub(super) forced_bytes: u128,
    pub(super) non_forced_calls: Bound,
    pub(super) complete_cap: Bound,
    pub(super) bytes_cap: Bound,
}

const fn drill_bucket(reason: Reason) -> Drill {
    match reason {
        Reason::MissingDetail | Reason::CaptureGap | Reason::ReferenceUnavailable => Drill::Forced,
        Reason::Unknown | Reason::Other => Drill::Unknown,
        Reason::Planned
        | Reason::FilterFailure
        | Reason::ChildFailure
        | Reason::WrongRequest
        | Reason::ChangedInput => Drill::Other,
    }
}

fn split_drill(iter: impl Iterator<Item = (Reason, u128)>) -> (u128, u128, u128) {
    let (mut forced, mut other, mut unknown) = (0u128, 0u128, 0u128);
    for (reason, n) in iter {
        match drill_bucket(reason) {
            Drill::Forced => forced += n,
            Drill::Other => other += n,
            Drill::Unknown => unknown += n,
        }
    }
    (forced, other, unknown)
}

fn split_drill_map(row: Option<&BTreeMap<Reason, u64>>) -> (u128, u128, u128) {
    row.map_or((0, 0, 0), |map| {
        split_drill(map.iter().map(|(&r, &n)| (r, u128::from(n))))
    })
}

fn unattr_drill_floors(
    legacy: Option<&BTreeMap<Reason, u64>>,
    companion: &BTreeMap<Reason, u128>,
) -> (u128, u128, u128) {
    legacy.map_or((0, 0, 0), |map| {
        split_drill(map.iter().map(|(&r, &lv)| {
            (
                r,
                u128::from(lv).saturating_sub(companion.get(&r).copied().unwrap_or(0)),
            )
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
            any_tag: Bound::Exact(0),
            complete_cap: Bound::Exact(u128::from(totals.complete)),
            bytes_cap: Bound::from_u64(totals.output_bytes),
            mode: ForceMode::Enforced {
                exact_calls: Some(calls),
                exact_complete: Some(u128::from(totals.complete)),
                exact_bytes: Some(u128::from(totals.output_bytes)),
            },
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
            AxisGap::Exact(rc) => Bound::Exact(rc.checked_sub(follow)?),
            AxisGap::Saturated => Bound::Unbounded,
        };
        Some(Self {
            verify: 0,
            retry,
            dr_forced: dr.0,
            dr_other: dr.1,
            dr_unknown: dr.2,
            untagged: 0,
            any_tag,
            complete_cap: Bound::from_gap(gaps.complete),
            bytes_cap: Bound::from_gap(gaps.output_bytes),
            mode: ForceMode::Enforced {
                exact_calls: gaps.calls.exact(),
                exact_complete: gaps.complete.exact(),
                exact_bytes: gaps.output_bytes.exact(),
            },
        })
    }

    pub(super) fn from_other_op(day: &Day, op: Operation) -> Option<Self> {
        let totals = day.operations.get(&op)?;
        let retry = sum_kind_reasons(day.retry_reasons.get(&op));
        let (dr_forced, dr_other, dr_unknown) = split_drill_map(day.drill_reasons.get(&op));
        let follow = retry + dr_forced + dr_other + dr_unknown;
        let calls_cap = Bound::from_u64(totals.calls);
        let any_tag = match calls_cap {
            Bound::Exact(n) => Bound::Exact(n.saturating_sub(follow)),
            Bound::Unbounded => Bound::Unbounded,
        };
        Some(Self {
            verify: 0,
            retry,
            dr_forced,
            dr_other,
            dr_unknown,
            untagged: 0,
            any_tag,
            complete_cap: Bound::from_u64(totals.complete),
            bytes_cap: Bound::from_u64(totals.output_bytes),
            mode: ForceMode::CapacityOnly { calls_cap },
        })
    }

    fn select_tagged(self, axis: PartitionAxis, mask: u8) -> (u128, u128) {
        match axis {
            PartitionAxis::Purpose => {
                let drill = self.dr_forced + self.dr_other + self.dr_unknown;
                let tagged = add_if(mask, P_VERIFY, self.verify)
                    + add_if(mask, P_RETRY, self.retry)
                    + add_if(mask, P_DRILL, drill)
                    + add_if(mask, P_UNTAGGED, self.untagged);
                (tagged, 0)
            }
            PartitionAxis::Drill => {
                let tagged = add_if(mask, D_FORCED, self.dr_forced)
                    + add_if(mask, D_OTHER, self.verify + self.retry + self.dr_other)
                    + add_if(mask, D_UNKNOWN, self.dr_unknown);
                let (other, unknown) = ((mask & D_OTHER) != 0, (mask & D_UNKNOWN) != 0);
                if other && unknown {
                    (tagged + self.untagged, 0)
                } else if other || unknown {
                    (tagged, self.untagged)
                } else {
                    (tagged, 0)
                }
            }
        }
    }

    pub(super) fn project(self, axis: PartitionAxis, mask: u8) -> SourceBounds {
        let (tagged, ambig) = self.select_tagged(axis, mask);
        match self.mode {
            ForceMode::Enforced {
                exact_calls,
                exact_complete,
                exact_bytes,
            } => {
                let forced_complete = exact_calls
                    .zip(exact_complete)
                    .map_or(0, |(c, k)| tagged.saturating_sub(c.saturating_sub(k)));
                let forced_bytes = exact_calls
                    .zip(exact_bytes)
                    .filter(|&(c, _)| tagged == c)
                    .map_or(0, |(_, b)| b);
                SourceBounds {
                    forced_calls: tagged,
                    forced_complete,
                    forced_bytes,
                    non_forced_calls: Bound::Exact(ambig).add(self.any_tag),
                    complete_cap: self.complete_cap,
                    bytes_cap: self.bytes_cap,
                }
            }
            ForceMode::CapacityOnly { calls_cap } => SourceBounds {
                forced_calls: 0,
                forced_complete: 0,
                forced_bytes: 0,
                non_forced_calls: Bound::Exact(tagged).add(self.any_tag).min_with(calls_cap),
                complete_cap: self.complete_cap,
                bytes_cap: self.bytes_cap,
            },
        }
    }
}
