//! Sparse daily histograms. All keys are closed enums, all values are sums.
use super::metrics::Report;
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
    operations: BTreeMap<Operation, Totals>,
    #[serde(default, deserialize_with = "reasons")]
    retry_reasons: BTreeMap<Operation, BTreeMap<Reason, u64>>,
    #[serde(default, deserialize_with = "reasons")]
    drill_reasons: BTreeMap<Operation, BTreeMap<Reason, u64>>,
    #[serde(default, deserialize_with = "unique")]
    pub(super) failure_reasons: BTreeMap<FailureReason, u64>,
    #[serde(default, deserialize_with = "unique")]
    pub(super) child_zero_failure_reasons: BTreeMap<FailureReason, u64>,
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
    reason: BTreeMap<Reason, Volume>,
    #[serde(deserialize_with = "unique")]
    mode_switch: BTreeMap<Switch, Volume>,
    #[serde(deserialize_with = "unique")]
    log_purpose: BTreeMap<Purpose, Volume>,
    #[serde(deserialize_with = "unique")]
    pub(super) log_drill: BTreeMap<Drill, Volume>,
    #[serde(deserialize_with = "unique")]
    pub(super) steps: BTreeMap<Step, u64>,
    raw_input: Streams,
    raw_output: Streams,
    failed_before_spawn: u64,
    pub(super) failed_after_spawn: u64,
    child_zero_and_output_failed: u64,
    #[serde(default)]
    partial_redaction_omissions: u64,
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

pub(super) fn ratio(part: u64, total: u64) -> Option<f64> {
    if total == 0 {
        return None;
    }
    Some(serde_json::Number::from(part).as_f64()? / serde_json::Number::from(total).as_f64()?)
}

impl Day {
    pub fn record(&mut self, event: Event) {
        match event {
            Event::Finished(call, delivery, output, flush) => {
                self.observe(call, delivery, output, flush)
            }
            Event::Step(step) => self.steps.entry(step).or_default().merge(&1),
        }
    }

    fn observe(&mut self, call: Call, delivery: Delivery, output: Streams, flush: Flush) {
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
        self.partial_redaction_omissions
            .merge(&u64::from(call.partial_omissions > 0));
        if failed {
            let reason = if call.stage != Stage::Ok {
                call.failure_reason
            } else {
                match delivery {
                    Delivery::ReaderClosed => FailureReason::DeliveryReaderClosed,
                    Delivery::WriteFault => FailureReason::DeliveryWriteFault,
                    Delivery::Complete => FailureReason::Unknown,
                }
            };
            self.failure_reasons.entry(reason).or_default().merge(&1);
            match call.child {
                Child::NotStarted | Child::SpawnFailed => self.failed_before_spawn.merge(&1),
                Child::ExitZero | Child::ExitNonzero | Child::Signal | Child::Unknown => {
                    self.failed_after_spawn.merge(&1)
                }
                Child::NotApplicable => (),
            }
            if call.child == Child::ExitZero {
                self.child_zero_and_output_failed.merge(&1);
                self.child_zero_failure_reasons
                    .entry(reason)
                    .or_default()
                    .merge(&1);
            }
        }
        self.follow_up(&call);
        self.volumes(&call, measurement, output);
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

    pub fn report(history: &History, today: u64, days: u64) -> Report {
        let mut counts = Self::default();
        for (_, day) in history.range(today.saturating_sub(days.saturating_sub(1))..=today) {
            counts.merge(day);
        }
        Report::from_counts(counts)
    }

    pub(super) fn volumes_by_mode(&self) -> (Totals, Totals, Totals, Totals, Totals) {
        let mut pairs = Totals::default();
        let mut local = Totals::default();
        let mut raw = Totals::default();
        let mut logs = Totals::default();
        let mut all = Totals::default();
        for (op, totals) in &self.operations {
            all.merge(totals);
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
        (pairs, raw, logs, local, all)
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
    failure_reasons,
    child_zero_failure_reasons,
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
    partial_redaction_omissions,
    capture_abort_requested,
    late_flush_failed
);
