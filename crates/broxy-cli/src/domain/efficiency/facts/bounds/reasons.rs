//! Cross-kind `Day::reason` bounds including indivisible `complete == 1` follow-up checks.

use std::collections::{BTreeMap, BTreeSet};

use super::super::{LogViewDay, LogViewKind, sum_kind_reasons};
use super::interval::Bound;
use super::layer1::BucketDemand;
use crate::domain::efficiency::{Day, Reason, totals::Volume};

fn kind_follow_reasons(day: &LogViewDay, kind: LogViewKind) -> BTreeSet<Reason> {
    let mut out = BTreeSet::new();
    for table in [&day.retry_reasons, &day.drill_reasons] {
        if let Some(row) = table.get(&kind) {
            for (&r, &n) in row {
                if n > 0 {
                    out.insert(r);
                }
            }
        }
    }
    out
}

fn collect_atomic_fit(
    kind_reasons: &BTreeSet<Reason>,
    reasons: &BTreeMap<Reason, Volume>,
    kind_bytes: u128,
    atomic_fit: &mut BTreeSet<Reason>,
) -> bool {
    let mut matched = false;
    for &r in kind_reasons {
        if let Some(&vol) = reasons.get(&r)
            && Bound::from_u64(vol.calls).covers(1)
            && Bound::from_u64(vol.output_bytes).covers(kind_bytes)
        {
            atomic_fit.insert(r);
            matched = true;
        }
    }
    matched
}

fn atomic_cap_covers(
    atomic_fit: &BTreeSet<Reason>,
    reasons: &BTreeMap<Reason, Volume>,
    atomic_bytes: u128,
) -> bool {
    if atomic_bytes == 0 {
        return true;
    }
    let cap = atomic_fit.iter().fold(Bound::Exact(0), |acc, r| {
        reasons
            .get(r)
            .map_or(acc, |vol| acc.add(Bound::from_u64(vol.output_bytes)))
    });
    cap.covers(atomic_bytes)
}

fn reason_subset_fits(day: &LogViewDay, reasons: &BTreeMap<Reason, Volume>, mask: u8) -> bool {
    let (mut active, mut atomic_fit) = (BTreeSet::new(), BTreeSet::new());
    let (mut calls, mut bytes, mut atomic_bytes) = (0u128, 0u128, 0u128);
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
        let kind_reasons = kind_follow_reasons(day, kind);
        let kind_bytes = u128::from(totals.output_bytes);
        calls += u128::from(totals.calls);
        bytes += kind_bytes;
        if totals.complete == 1 && kind_bytes > 0 {
            if !collect_atomic_fit(&kind_reasons, reasons, kind_bytes, &mut atomic_fit) {
                return false;
            }
            atomic_bytes += kind_bytes;
        }
        active.extend(kind_reasons);
    }
    let mut dem = BucketDemand::empty();
    for r in active {
        if let Some(&vol) = reasons.get(&r) {
            dem.add_volume(vol);
        }
    }
    dem.calls.max.covers(calls)
        && dem.bytes.max.covers(bytes)
        && atomic_cap_covers(&atomic_fit, reasons, atomic_bytes)
}

pub(super) fn check_reason_bounds(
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
