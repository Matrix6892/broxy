//! Sparse daily histograms. All keys are closed enums, all values are sums.
//! Kept strictly wire-compatible with `0.2.7-efficiency1` (`deny_unknown_fields`).
use super::facts::{LogViewAccumulator, LogViewHistory};
use super::metrics::Report;
use super::reasons::ReasonDay;
use super::wide::ExactWindow;
use super::*;
use crate::domain::counter_map::{reasons, unique};

#[derive(Default, Copy, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Volume {
    pub(super) calls: u64,
    pub(super) output_bytes: u64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Totals {
    pub(super) calls: u64,
    pub(super) complete: u64,
    pub(super) input_bytes: u64,
    pub(super) output_bytes: u64,
    pub(super) expanded_bytes: u64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Day {
    #[serde(deserialize_with = "unique")]
    pub(super) operations: BTreeMap<Operation, Totals>,
    #[serde(default, deserialize_with = "reasons")]
    pub(super) retry_reasons: BTreeMap<Operation, BTreeMap<Reason, u64>>,
    #[serde(default, deserialize_with = "reasons")]
    pub(super) drill_reasons: BTreeMap<Operation, BTreeMap<Reason, u64>>,
    #[serde(deserialize_with = "unique")]
    pub(super) child: BTreeMap<Child, u64>,
    #[serde(deserialize_with = "unique")]
    stage: BTreeMap<Stage, u64>,
    #[serde(deserialize_with = "unique")]
    delivery: BTreeMap<Delivery, u64>,
    #[serde(deserialize_with = "unique")]
    measurement: BTreeMap<Measurement, u64>,
    #[serde(deserialize_with = "unique")]
    pub(super) purpose: BTreeMap<Purpose, Volume>,
    #[serde(deserialize_with = "unique")]
    pub(super) reason: BTreeMap<Reason, Volume>,
    #[serde(deserialize_with = "unique")]
    mode_switch: BTreeMap<Switch, Volume>,
    #[serde(deserialize_with = "unique")]
    pub(super) log_purpose: BTreeMap<Purpose, Volume>,
    #[serde(deserialize_with = "unique")]
    pub(super) log_drill: BTreeMap<Drill, Volume>,
    #[serde(deserialize_with = "unique")]
    pub(super) steps: BTreeMap<Step, u64>,
    raw_input: Streams,
    raw_output: Streams,
    failed_before_spawn: u64,
    pub(super) failed_after_spawn: u64,
    pub(super) child_zero_and_output_failed: u64,
    capture_abort_requested: u64,
    late_flush_failed: u64,
}

trait Merge {
    fn merge(&mut self, other: &Self);
}

impl Merge for u64 {
    fn merge(&mut self, other: &Self) {
        *self = self.saturating_add(*other);
    }
}

impl<K: Copy + Ord, V: Default + Merge> Merge for BTreeMap<K, V> {
    fn merge(&mut self, other: &Self) {
        for (&key, value) in other {
            self.entry(key).or_default().merge(value);
        }
    }
}

impl Day {
    pub fn record(&mut self, event: Event) {
        match event {
            Event::Finished(call, delivery, output, flush) => {
                self.observe(&call, delivery, output, flush)
            }
            Event::Step(step) => self.steps.entry(step).or_default().merge(&1),
        }
    }

    pub(super) fn failed_total_u128(&self) -> u128 {
        let partial = self
            .measurement
            .get(&Measurement::Partial)
            .copied()
            .unwrap_or(0);
        let unavailable = self
            .measurement
            .get(&Measurement::Unavailable)
            .copied()
            .unwrap_or(0);
        u128::from(partial) + u128::from(unavailable)
    }

    fn observe(&mut self, call: &Call, delivery: Delivery, output: Streams, flush: Flush) {
        let failed = call.stage != Stage::Ok || delivery != Delivery::Complete;
        let measurement = if !failed {
            Measurement::Complete
        } else if matches!(call.child, Child::SpawnFailed | Child::NotStarted) {
            Measurement::Unavailable
        } else {
            Measurement::Partial
        };
        self.child.entry(call.child).or_default().merge(&1);
        self.stage.entry(call.stage).or_default().merge(&1);
        self.delivery.entry(delivery).or_default().merge(&1);
        self.measurement.entry(measurement).or_default().merge(&1);
        self.late_flush_failed
            .merge(&u64::from(matches!(flush, Flush::LateFailure)));
        self.capture_abort_requested
            .merge(&u64::from(call.abort_requested));
        if failed {
            match call.child {
                Child::NotStarted | Child::SpawnFailed => self.failed_before_spawn.merge(&1),
                Child::ExitZero | Child::ExitNonzero | Child::Signal | Child::Unknown => {
                    self.failed_after_spawn.merge(&1)
                }
                Child::NotApplicable => (),
            }
            if call.child == Child::ExitZero {
                self.child_zero_and_output_failed.merge(&1);
            }
        }
        self.follow_up(call);
        self.volumes(call, measurement, output);
    }

    fn follow_up(&mut self, call: &Call) {
        let reasons = match call.labels.purpose {
            Purpose::Retry => &mut self.retry_reasons,
            Purpose::Drill => &mut self.drill_reasons,
            Purpose::Initial | Purpose::Verify | Purpose::Unknown => return,
        };
        let operation = reasons.entry(call.op).or_default();
        operation.entry(call.labels.reason).or_default().merge(&1);
    }

    fn volumes(&mut self, call: &Call, measurement: Measurement, output: Streams) {
        let totals = self.operations.entry(call.op).or_default();
        totals.calls.merge(&1);
        let mut volume = Volume {
            calls: 1,
            output_bytes: 0,
        };
        if measurement == Measurement::Complete {
            let bytes = output.stdout.saturating_add(output.stderr);
            let input = call.input.stdout.saturating_add(call.input.stderr);
            totals.complete.merge(&1);
            totals.input_bytes.merge(&input);
            totals.output_bytes.merge(&bytes);
            volume.output_bytes = bytes;
            if !call.op.is_log() {
                totals.expanded_bytes.merge(&bytes.saturating_sub(input));
            }
            if call.op.is_raw() {
                self.raw_input.merge(&call.input);
                self.raw_output.merge(&output);
            }
        }
        self.purpose
            .entry(call.labels.purpose)
            .or_default()
            .merge(&volume);
        self.reason
            .entry(call.labels.reason)
            .or_default()
            .merge(&volume);
        self.mode_switch
            .entry(call.labels.switch)
            .or_default()
            .merge(&volume);
        if call.op.is_log() {
            self.log_purpose
                .entry(call.labels.purpose)
                .or_default()
                .merge(&volume);
            self.log_drill
                .entry(call.labels.drill())
                .or_default()
                .merge(&volume);
        }
    }

    /// Exact per-day legacy denominators and upper bounds for companion recovery parity checks.
    #[must_use]
    pub(super) fn recovery_denominator(&self) -> RecoveryDenominator {
        let delivery_failed_upper = u128::from(
            self.delivery
                .get(&Delivery::ReaderClosed)
                .copied()
                .unwrap_or(0),
        ) + u128::from(
            self.delivery
                .get(&Delivery::WriteFault)
                .copied()
                .unwrap_or(0),
        );
        let stage_failed_upper: u128 = self
            .stage
            .iter()
            .filter(|&(&stage, _)| stage != Stage::Ok)
            .map(|(_, &count)| u128::from(count))
            .sum();
        RecoveryDenominator {
            failed_total: self.failed_total_u128(),
            failed_before_spawn: u128::from(self.failed_before_spawn),
            failed_after_spawn: u128::from(self.failed_after_spawn),
            child_zero_failed: u128::from(self.child_zero_and_output_failed),
            delivery_failed_upper,
            stage_failed_upper,
        }
    }

    #[cfg(test)]
    pub fn report_with_reasons<'a>(
        history: &History,
        reasons: impl IntoIterator<Item = (&'a u64, &'a ReasonDay)>,
        today: u64,
        days: u64,
    ) -> Report {
        Self::report_with_companions(
            &[(history, &LogViewHistory::new())],
            reasons,
            today,
            days,
        )
    }

    pub fn report_with_companions<'a>(
        shards: &[(&History, &LogViewHistory)],
        reasons: impl IntoIterator<Item = (&'a u64, &'a ReasonDay)>,
        today: u64,
        days: u64,
    ) -> Report {
        let mut counts = Self::default();
        let mut exact = ExactWindow::default();
        let mut views = LogViewAccumulator::default();
        let window = today.saturating_sub(days.saturating_sub(1))..=today;
        for &(history, _) in shards {
            for (date, day) in history {
                if !window.contains(date) {
                    continue;
                }
                counts.merge(day);
                exact.add_day(day);
            }
        }
        views.add_shards(shards, today, days);
        let (reason_counts, exact_reasons) = ReasonDay::window_with_exact(reasons, today, days);
        let (log_views, log_view_metrics) =
            views.finish(exact.volumes.logs_calls, exact.volumes.logs_output);
        Report::from_window(
            counts,
            reason_counts,
            log_views,
            log_view_metrics,
            &exact,
            &exact_reasons,
        )
    }

    pub(super) fn volumes_by_mode(&self) -> (Totals, Totals, Totals, Totals) {
        let mut pairs = Totals::default();
        let mut local = Totals::default();
        let mut raw = Totals::default();
        let mut logs = Totals::default();
        for (op, totals) in &self.operations {
            if op.is_log() {
                logs.merge(totals);
            } else if op.is_raw() {
                raw.merge(totals);
            } else if op.is_local() {
                local.merge(totals);
            } else {
                pairs.merge(totals);
            }
        }
        (pairs, raw, logs, local)
    }
}

// Keep the merge exhaustive. A new field must also participate in window sums.
macro_rules! sum_fields {
    ($ty:ty, $($field:ident),+ $(,)?) => {
        impl Merge for $ty {
            fn merge(&mut self, other: &Self) {
                let Self { $($field),+ } = other;
                $(Merge::merge(&mut self.$field, $field);)+
            }
        }
    };
}

sum_fields!(Streams, stdout, stderr);
sum_fields!(Volume, calls, output_bytes);
sum_fields!(
    Totals,
    calls,
    complete,
    input_bytes,
    output_bytes,
    expanded_bytes
);
sum_fields!(
    Day,
    operations,
    retry_reasons,
    drill_reasons,
    child,
    stage,
    delivery,
    measurement,
    purpose,
    reason,
    mode_switch,
    log_purpose,
    log_drill,
    steps,
    raw_input,
    raw_output,
    failed_before_spawn,
    failed_after_spawn,
    child_zero_and_output_failed,
    capture_abort_requested,
    late_flush_failed
);
