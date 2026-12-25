//! Sparse daily histograms. All keys are closed enums, all values are sums.
use super::*;
use crate::domain::counter_map::{reasons, unique};

#[derive(Default, Copy, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Volume {
    calls: u64,
    output_bytes: u64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Totals {
    calls: u64,
    complete: u64,
    input_bytes: u64,
    output_bytes: u64,
    expanded_bytes: u64,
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
    #[serde(deserialize_with = "unique")]
    child: BTreeMap<Child, u64>,
    #[serde(deserialize_with = "unique")]
    stage: BTreeMap<Stage, u64>,
    #[serde(deserialize_with = "unique")]
    delivery: BTreeMap<Delivery, u64>,
    #[serde(deserialize_with = "unique")]
    measurement: BTreeMap<Measurement, u64>,
    #[serde(deserialize_with = "unique")]
    purpose: BTreeMap<Purpose, Volume>,
    #[serde(deserialize_with = "unique")]
    reason: BTreeMap<Reason, Volume>,
    #[serde(deserialize_with = "unique")]
    mode_switch: BTreeMap<Switch, Volume>,
    #[serde(deserialize_with = "unique")]
    log_purpose: BTreeMap<Purpose, Volume>,
    #[serde(deserialize_with = "unique")]
    log_drill: BTreeMap<Drill, Volume>,
    #[serde(deserialize_with = "unique")]
    steps: BTreeMap<Step, u64>,
    raw_input: Streams,
    raw_output: Streams,
    failed_before_spawn: u64,
    failed_after_spawn: u64,
    child_zero_and_output_failed: u64,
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

fn ratio(part: u64, total: u64) -> Option<f64> {
    if total == 0 {
        return None;
    }
    Some(serde_json::Number::from(part).as_f64()? / serde_json::Number::from(total).as_f64()?)
}

#[derive(Serialize)]
pub struct Report {
    counts: Day,
    metrics: Metrics,
}

#[derive(Serialize)]
struct Metrics {
    pairs: Totals,
    local: Totals,
    raw: Totals,
    logs: Totals,
    call_coverage: Option<f64>,
    byte_coverage: Option<f64>,
    log_call_coverage: Option<f64>,
    log_byte_coverage: Option<f64>,
    log_read_share: Option<f64>,
    forced_lower: Option<f64>,
    forced_upper: Option<f64>,
    expansion_share: Option<f64>,
    retry_rate: Option<f64>,
    first_pass_rate: Option<f64>,
    nonzero_rate: Option<f64>,
    failure_after_spawn_rate: Option<f64>,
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
        if failed {
            match call.child {
                Child::NotStarted | Child::SpawnFailed => self.failed_before_spawn.merge(&1),
                Child::ExitZero | Child::ExitNonzero | Child::Signal | Child::Unknown => {
                    self.failed_after_spawn.merge(&1)
                }
                Child::NotApplicable => (),
            }
            self.child_zero_and_output_failed
                .merge(&u64::from(call.child == Child::ExitZero));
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
        Report {
            metrics: counts.metrics(),
            counts,
        }
    }

    fn volumes_by_mode(&self) -> (Totals, Totals, Totals, Totals, Totals) {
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

    fn metrics(&self) -> Metrics {
        let (pairs, raw, logs, local, all) = self.volumes_by_mode();
        let missing = self
            .purpose
            .get(&Purpose::Unknown)
            .copied()
            .unwrap_or_default();
        let retries = self.purpose.get(&Purpose::Retry).map_or(0, |v| v.calls);
        let unknown = self
            .log_drill
            .get(&Drill::Unknown)
            .copied()
            .unwrap_or_default();
        let forced = self
            .log_drill
            .get(&Drill::Forced)
            .map_or(0, |v| v.output_bytes);
        let step = |key| self.steps.get(&key).copied().unwrap_or(0);
        let first = step(Step::FirstPass);
        let closed = first
            .saturating_add(step(Step::Recovered))
            .saturating_add(step(Step::Unresolved));
        let child = |key| self.child.get(&key).copied().unwrap_or(0);
        let nonzero = child(Child::ExitNonzero);
        let exits = child(Child::ExitZero).saturating_add(nonzero);
        let started = exits
            .saturating_add(child(Child::Signal))
            .saturating_add(child(Child::Unknown));
        let known_calls = all.calls.saturating_sub(missing.calls);
        Metrics {
            call_coverage: ratio(known_calls, all.calls),
            byte_coverage: ratio(
                all.output_bytes.saturating_sub(missing.output_bytes),
                all.output_bytes,
            ),
            log_call_coverage: ratio(logs.calls.saturating_sub(unknown.calls), logs.calls),
            log_byte_coverage: ratio(
                logs.output_bytes.saturating_sub(unknown.output_bytes),
                logs.output_bytes,
            ),
            log_read_share: ratio(logs.output_bytes, pairs.input_bytes),
            forced_lower: ratio(forced, pairs.input_bytes),
            forced_upper: ratio(
                forced.saturating_add(unknown.output_bytes),
                pairs.input_bytes,
            ),
            expansion_share: ratio(pairs.expanded_bytes, pairs.input_bytes),
            retry_rate: ratio(retries, known_calls),
            first_pass_rate: ratio(first, closed),
            nonzero_rate: ratio(nonzero, exits),
            failure_after_spawn_rate: ratio(self.failed_after_spawn, started),
            pairs,
            local,
            raw,
            logs,
        }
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
