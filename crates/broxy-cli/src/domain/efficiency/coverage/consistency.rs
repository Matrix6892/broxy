//! Narrow missing-purpose bounds only if the detailed counts fit the daily totals.
use super::super::{Drill, Labels, Purpose, Switch};
use super::{Day, ExactPurposes};
use std::collections::BTreeMap;

pub(super) fn fits(day: &Day, all: ExactPurposes, logs: ExactPurposes) -> bool {
    if day.retry_reasons.is_empty() && day.drill_reasons.is_empty() {
        return true;
    }
    let mut remaining: BTreeMap<_, _> = day
        .reason
        .iter()
        .map(|(&reason, volume)| (reason, u128::from(volume.calls)))
        .collect();
    if remaining.values().sum::<u128>() != all.total() {
        return false;
    }

    // The legacy log histogram includes non-drill calls. Reserve their buckets
    // before matching detailed log reads to the remaining reason counts.
    let mut used = BTreeMap::from([
        (Drill::Unknown, logs.unknown),
        (Drill::Other, logs.initial + logs.verify + logs.retry),
        (Drill::Forced, 0),
    ]);
    for (table, purpose) in [
        (&day.retry_reasons, Purpose::Retry),
        (&day.drill_reasons, Purpose::Drill),
    ] {
        for (&op, row) in table {
            for (&reason, &calls) in row {
                let count = u128::from(calls);
                let left = remaining.entry(reason).or_default();
                if count > *left {
                    return false;
                }
                *left -= count;
                if op.is_log() && purpose == Purpose::Drill {
                    let bucket = Labels {
                        purpose,
                        reason,
                        switch: Switch::Unknown,
                    }
                    .drill();
                    *used.entry(bucket).or_default() += count;
                }
            }
        }
    }
    let mut available = BTreeMap::<Drill, u128>::new();
    for (reason, count) in remaining {
        let bucket = Labels {
            purpose: Purpose::Drill,
            reason,
            switch: Switch::Unknown,
        }
        .drill();
        *available.entry(bucket).or_default() += count;
    }
    if day
        .log_drill
        .values()
        .map(|v| u128::from(v.calls))
        .sum::<u128>()
        != logs.total()
    {
        return false;
    }
    used.into_iter().all(|(bucket, known)| {
        let total = day
            .log_drill
            .get(&bucket)
            .map_or(0, |v| u128::from(v.calls));
        let capacity = available.get(&bucket).copied().unwrap_or(0);
        total
            .checked_sub(known)
            .is_some_and(|need| need <= capacity)
    })
}
