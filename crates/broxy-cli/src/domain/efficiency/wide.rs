//! Exact wide (`u128`) arithmetic for derived efficiency sums, rates, and uncertainty bounds.
//!
//! Avoids silent `u64::saturating_add` distortion when combining multiple `u64` counters
//! (for example, `first_pass = recovered = u64::MAX`), while projecting unrepresentable
//! derived totals (`> u64::MAX`) to explicit `None` (`null` in JSON) without panicking in
//! `serde_json::Value` or fabricating float-approximated integers.

use std::collections::BTreeMap;

use serde::Serialize;

use super::{
    Child, Day, Drill, Operation, Purpose, Reason, attribution::ReasonClass,
    metrics::actions::ExactActionWindow, steps::ExactSteps, totals::Volume,
};

const TWO_POW_32: f64 = 4_294_967_296.0;
const F64_EXP_BIAS: u64 = 1023;
const F64_MANTISSA_BITS: u32 = 53;

/// Inclusive `[lower, upper]` uncertainty bounds for a rate in `[0, 1]`.
/// Both endpoints are `None` if and only if the denominator is zero.
#[derive(Default, Clone, Copy, Debug, PartialEq, Serialize)]
pub struct RatioBounds {
    pub lower: Option<f64>,
    pub upper: Option<f64>,
}

/// Inclusive `[lower, upper]` bounds for a derived call count (`None` when unverified or > `u64::MAX`).
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct CountBounds {
    pub lower: Option<u64>,
    pub upper: Option<u64>,
}

impl CountBounds {
    #[must_use]
    pub(super) fn from_u128(lower: u128, upper: u128) -> Self {
        Self {
            lower: fit_u64(lower),
            upper: fit_u64(upper),
        }
    }
}

/// Per-day accounting closure state combined monotonically across a window.
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum DayAccounting {
    #[default]
    Exact,
    Incomplete,
    Contradictory,
}

/// Per-day integrity of `retry_reasons`/`drill_reasons` relative to `operations`/`purpose`.
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum FollowupIntegrity {
    #[default]
    Consistent,
    Inconsistent,
}

impl DayAccounting {
    pub(super) fn compare(observed: u128, expected: u128) -> Self {
        match observed.cmp(&expected) {
            std::cmp::Ordering::Equal => Self::Exact,
            std::cmp::Ordering::Less => Self::Incomplete,
            std::cmp::Ordering::Greater => Self::Contradictory,
        }
    }
}

/// Exact `u128` volume totals summed across `Day::operations` without `u64` saturation.
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ExactVolumes {
    pub(super) pairs_input: u128,
    pub(super) pairs_expanded: u128,
    pub(super) logs_calls: u128,
    pub(super) logs_output: u128,
    pub(super) all_calls: u128,
    pub(super) all_output: u128,
}

fn low_u64(value: u128) -> u64 {
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = value.to_le_bytes();
    u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7])
}

fn u53_to_f64(sig: u64) -> f64 {
    let [b0, b1, b2, b3, b4, b5, b6, b7] = sig.to_le_bytes();
    let lo = u32::from_le_bytes([b0, b1, b2, b3]);
    let hi = u32::from_le_bytes([b4, b5, b6, b7]);
    f64::from(hi) * TWO_POW_32 + f64::from(lo)
}

/// Projects an exact `u128` sum to `u64`, returning `None` if it exceeds `u64::MAX`.
#[must_use]
pub(super) fn fit_u64(value: u128) -> Option<u64> {
    u64::try_from(value).ok()
}

/// Exact IEEE-754 round-to-nearest-even conversion from `u128` to `f64` without `as` casts.
#[must_use]
pub(super) fn u128_to_f64(value: u128) -> f64 {
    if value == 0 {
        return 0.0;
    }
    let bits = 128 - value.leading_zeros();
    if bits <= F64_MANTISSA_BITS {
        return u53_to_f64(low_u64(value));
    }
    let mut shift = bits - F64_MANTISSA_BITS;
    let mut sig = value >> shift;
    let half = 1u128 << (shift - 1);
    let mask = (1u128 << shift) - 1;
    let rem = value & mask;
    if rem > half || (rem == half && (sig & 1) == 1) {
        sig += 1;
        if sig == (1u128 << F64_MANTISSA_BITS) {
            sig >>= 1;
            shift += 1;
        }
    }
    let scale = f64::from_bits((F64_EXP_BIAS + u64::from(shift)) << 52);
    u53_to_f64(low_u64(sig)) * scale
}

/// Exact wide ratio `part / total`; returns `None` when `total == 0`.
#[must_use]
pub(super) fn ratio_u128(part: u128, total: u128) -> Option<f64> {
    if total == 0 {
        return None;
    }
    Some(u128_to_f64(part) / u128_to_f64(total))
}

impl RatioBounds {
    /// Builds conservative `[lower, upper]` bounds in exact `u128` arithmetic.
    #[must_use]
    pub fn from_u128(guaranteed: u128, uncertain: u128, total: u128) -> Self {
        if total == 0 {
            return Self {
                lower: None,
                upper: None,
            };
        }
        let low = guaranteed.min(total);
        let high = guaranteed.saturating_add(uncertain).min(total);
        Self {
            lower: ratio_u128(low, total),
            upper: ratio_u128(high, total),
        }
    }
}

impl ExactVolumes {
    pub(super) fn add_day(&mut self, day: &Day) {
        for (&op, totals) in &day.operations {
            let calls = u128::from(totals.calls);
            let output = u128::from(totals.output_bytes);
            self.all_calls += calls;
            self.all_output += output;
            if op.is_log() {
                self.logs_calls += calls;
                self.logs_output += output;
            } else if !op.is_raw() && !op.is_local() {
                self.pairs_input += u128::from(totals.input_bytes);
                self.pairs_expanded += u128::from(totals.expanded_bytes);
            }
        }
    }
}

/// Exact `u128` call counts (plus unknown output bytes) by `Purpose` across a reporting window.
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ExactPurposes {
    pub(super) initial: u128,
    pub(super) verify: u128,
    pub(super) drill: u128,
    pub(super) retry: u128,
    pub(super) unknown: u128,
    pub(super) unknown_output_bytes: u128,
}

impl ExactPurposes {
    pub(super) fn from_map(map: &BTreeMap<Purpose, Volume>) -> Self {
        let mut out = Self::default();
        out.add_map(map);
        out
    }

    pub(super) const fn known(self) -> u128 {
        self.initial + self.verify + self.drill + self.retry
    }

    pub(super) const fn total(self) -> u128 {
        self.known() + self.unknown
    }

    pub(super) const fn contains(self, sub: Self) -> bool {
        sub.initial <= self.initial
            && sub.verify <= self.verify
            && sub.drill <= self.drill
            && sub.retry <= self.retry
            && sub.unknown <= self.unknown
    }

    fn add_map(&mut self, map: &BTreeMap<Purpose, Volume>) {
        for (&purpose, volume) in map {
            let calls = u128::from(volume.calls);
            match purpose {
                Purpose::Initial => self.initial += calls,
                Purpose::Verify => self.verify += calls,
                Purpose::Drill => self.drill += calls,
                Purpose::Retry => self.retry += calls,
                Purpose::Unknown => {
                    self.unknown += calls;
                    self.unknown_output_bytes += u128::from(volume.output_bytes);
                }
            }
        }
    }
}

/// Exact `u128` rework reason-class sums across a reporting window before `u64` saturation.
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ExactReasonBuckets {
    pub(super) forced: u128,
    pub(super) planned: u128,
    pub(super) task_fix: u128,
    pub(super) unknown_reason: u128,
}

impl ExactReasonBuckets {
    fn add(&mut self, reason: Reason, count: u128) {
        match ReasonClass::of(reason) {
            ReasonClass::Forced => self.forced += count,
            ReasonClass::Planned => self.planned += count,
            ReasonClass::TaskFix => self.task_fix += count,
            ReasonClass::Unknown => self.unknown_reason += count,
        }
    }

    pub(super) fn attributed(self) -> u128 {
        self.forced + self.planned + self.task_fix + self.unknown_reason
    }
}

fn add_reason_table(
    all: &mut ExactReasonBuckets,
    logs: &mut ExactReasonBuckets,
    table: &BTreeMap<Operation, BTreeMap<Reason, u64>>,
) {
    for (&op, reasons) in table {
        let is_log = op.is_log();
        for (&reason, &count) in reasons {
            let n = u128::from(count);
            all.add(reason, n);
            if is_log {
                logs.add(reason, n);
            }
        }
    }
}

/// Pre-saturation `u128` window aggregate across raw daily histograms.
///
/// Accumulated directly from per-day entries alongside the legacy saturated `u64` `Day` so
/// derived ratios, bounds, attribution, steps, and coverage statuses never read saturated sums.
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ExactWindow {
    pub(super) volumes: ExactVolumes,
    pub(super) purpose: ExactPurposes,
    pub(super) log_purpose: ExactPurposes,
    pub(super) log_drill_forced_bytes: u128,
    pub(super) log_drill_unknown_calls: u128,
    pub(super) log_drill_unknown_bytes: u128,
    pub(super) all_retry: ExactReasonBuckets,
    pub(super) all_drill: ExactReasonBuckets,
    pub(super) log_retry: ExactReasonBuckets,
    pub(super) log_drill: ExactReasonBuckets,
    pub(super) child_exit_zero: u128,
    pub(super) child_exit_nonzero: u128,
    pub(super) child_signal: u128,
    pub(super) child_unknown: u128,
    pub(super) failed_total: u128,
    pub(super) failed_after_spawn: u128,
    pub(super) child_zero_and_output_failed: u128,
    pub(super) steps: ExactSteps,
    pub(super) actions: ExactActionWindow,
}

impl ExactWindow {
    pub(super) fn add_day(&mut self, day: &Day) {
        self.volumes.add_day(day);
        self.purpose.add_map(&day.purpose);
        self.log_purpose.add_map(&day.log_purpose);
        self.add_log_drill(&day.log_drill);
        add_reason_table(&mut self.all_retry, &mut self.log_retry, &day.retry_reasons);
        add_reason_table(&mut self.all_drill, &mut self.log_drill, &day.drill_reasons);
        self.add_child(&day.child);
        self.failed_total += day.failed_total_u128();
        self.failed_after_spawn += u128::from(day.failed_after_spawn);
        self.child_zero_and_output_failed += u128::from(day.child_zero_and_output_failed);
        self.steps.add_day(&day.steps);
        self.actions.add_day(day);
    }

    fn add_log_drill(&mut self, map: &BTreeMap<Drill, Volume>) {
        for (&drill, volume) in map {
            match drill {
                Drill::Forced => self.log_drill_forced_bytes += u128::from(volume.output_bytes),
                Drill::Unknown => {
                    self.log_drill_unknown_calls += u128::from(volume.calls);
                    self.log_drill_unknown_bytes += u128::from(volume.output_bytes);
                }
                Drill::Other => (),
            }
        }
    }

    fn add_child(&mut self, map: &BTreeMap<Child, u64>) {
        for (&child, &count) in map {
            let n = u128::from(count);
            match child {
                Child::ExitZero => self.child_exit_zero += n,
                Child::ExitNonzero => self.child_exit_nonzero += n,
                Child::Signal => self.child_signal += n,
                Child::Unknown => self.child_unknown += n,
                Child::NotStarted | Child::SpawnFailed | Child::NotApplicable => (),
            }
        }
    }
}
