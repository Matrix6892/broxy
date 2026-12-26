//! Reconcile daily totals before computing shares over multiple shards or dates.
use super::{Day, LogViewDay, LogViewKind};
use crate::domain::efficiency::{Operation, totals::Volume};

/// Exact view total, including any excess that belongs to one clipped kind.
pub(super) struct KnownBytes {
    pub(super) total: u128,
    pub(super) excess: Option<(LogViewKind, u128)>,
}

#[derive(Clone, Copy)]
pub(super) struct LogTotals {
    pub(super) calls: Option<u128>,
    pub(super) bytes: Option<u128>,
}

impl Default for LogTotals {
    fn default() -> Self {
        Self {
            calls: Some(0),
            bytes: Some(0),
        }
    }
}

fn exact_bytes<'a>(rows: impl Iterator<Item = &'a Volume>, calls: u128) -> Option<u128> {
    let mut observed = 0u128;
    let mut bytes = 0u128;
    for row in rows {
        if row.calls == u64::MAX || row.output_bytes == u64::MAX {
            return None;
        }
        observed += u128::from(row.calls);
        bytes += u128::from(row.output_bytes);
    }
    (observed == calls).then_some(bytes)
}

impl LogTotals {
    pub(super) fn from_day(day: &Day) -> Option<Self> {
        let mut totals = Self::default();
        for (op, row) in &day.operations {
            if op.is_log() {
                totals.add(Self {
                    calls: (row.calls < u64::MAX).then_some(u128::from(row.calls)),
                    bytes: (row.output_bytes < u64::MAX).then_some(u128::from(row.output_bytes)),
                });
            }
        }
        if totals.bytes.is_none()
            && let Some(calls) = totals.calls
        {
            // Both histograms cover logs only. Incomplete or saturated rows
            // cannot establish the exact number of bytes on their own.
            let purpose = exact_bytes(day.log_purpose.values(), calls);
            let drill = exact_bytes(day.log_drill.values(), calls);
            if matches!((purpose, drill), (Some(p), Some(d)) if p != d) {
                return None;
            }
            totals.bytes = purpose.or(drill);
            if let Some(total) = totals.bytes {
                let floor: u128 = day.operations.iter()
                    .filter(|(op, _)| op.is_log())
                    .map(|(_, row)| u128::from(row.output_bytes))
                    .sum();
                if total < floor {
                    return None;
                }
            }
        }
        Some(totals)
    }

    pub(super) fn add(&mut self, day: Self) {
        self.calls = self.calls.zip(day.calls).map(|(a, b)| a + b);
        self.bytes = self.bytes.zip(day.bytes).map(|(a, b)| a + b);
    }

    // Only one clipped view may receive the excess. The caller must
    // establish that there are no other unaccounted complete reads.
    pub(super) fn correction(
        self,
        day: &Day,
        facts: &LogViewDay,
    ) -> Option<KnownBytes> {
        let mut available = self.bytes?;
        for (&op, row) in &day.operations {
            if op.is_log() && op != Operation::GrepView {
                if row.output_bytes == u64::MAX {
                    return None;
                }
                available = available.checked_sub(u128::from(row.output_bytes))?;
            }
        }
        let total = available;
        let mut targets = facts
            .views
            .iter()
            .filter(|(_, row)| row.output_bytes == u64::MAX);
        for row in facts.views.values() {
            available = available.checked_sub(u128::from(row.output_bytes))?;
        }
        // With no remainder even a sum at the limit is proven. Positive
        // excess requires one and only one possible recipient.
        let excess = if available == 0 {
            None
        } else {
            let (&only, _) = targets.next()?;
            if targets.next().is_some() {
                return None;
            }
            Some((only, available))
        };
        Some(KnownBytes { total, excess })
    }
}
