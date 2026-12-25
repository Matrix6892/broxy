//! Exact wide (`u128`) arithmetic for derived efficiency sums, rates, and uncertainty bounds.
//!
//! Avoids silent `u64::saturating_add` distortion when combining multiple `u64` counters
//! (for example, `first_pass = recovered = u64::MAX`), while projecting unrepresentable
//! derived totals (`> u64::MAX`) to explicit `None` (`null` in JSON) without panicking in
//! `serde_json::Value` or fabricating float-approximated integers.

use serde::Serialize;

use super::Day;

const TWO_POW_32: f64 = 4_294_967_296.0;
const F64_EXP_BIAS: u64 = 1023;
const F64_MANTISSA_BITS: u32 = 53;

/// Inclusive `[lower, upper]` uncertainty bounds for a rate in `[0, 1]`.
/// Both endpoints are `None` if and only if the denominator is zero.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct RatioBounds {
    pub lower: Option<f64>,
    pub upper: Option<f64>,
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
    #[must_use]
    pub(super) fn from_day(day: &Day) -> Self {
        let mut exact = Self::default();
        for (&op, totals) in &day.operations {
            let calls = u128::from(totals.calls);
            let output = u128::from(totals.output_bytes);
            exact.all_calls += calls;
            exact.all_output += output;
            if op.is_log() {
                exact.logs_calls += calls;
                exact.logs_output += output;
            } else if !op.is_raw() && !op.is_local() {
                exact.pairs_input += u128::from(totals.input_bytes);
                exact.pairs_expanded += u128::from(totals.expanded_bytes);
            }
        }
        exact
    }
}
