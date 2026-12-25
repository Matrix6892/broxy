//! Pure Sans-I/O Conformal Risk-Controlled (CRC) early-exit cascade logic.
//!
//! Decides whether `Small` encoder evidence plus deterministic structural guards
//! justify a fast-safe exit (skipping `Base`) without introducing extra leaks.

mod guards;

pub use guards::{
    has_suspicious_code_text_token, has_unmasked_digit_sequence, has_unvetted_initial_cap,
};

use super::{
    adjudicate::{Anchor, Context},
    audit::upper_bound,
};
use serde::{Deserialize, Serialize};

const MAX_SAFE_LOW: f32 = 0.05;
const MAX_CRC_ALPHA: f64 = 0.05;
const MIN_CONFIDENCE: f64 = 0.90;
const MIN_CAL_POSITIVES: u32 = 30;
const MIN_CAL_CLEAN: u32 = 30;

/// Validated configuration for conformal early-exit cascade (`Stage::Cascade`).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "UncheckedCascadeConfig")]
pub struct CascadeConfig {
    pub t_safe_low: f32,
    pub confidence: f64,
    pub crc_alpha_upper: f64,
    pub crc_expected_risk: f64,
    pub cal_positives: u32,
    pub cal_clean: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UncheckedCascadeConfig {
    t_safe_low: f32,
    confidence: f64,
    crc_alpha_upper: f64,
    crc_expected_risk: f64,
    cal_positives: u32,
    cal_clean: u32,
}

impl TryFrom<UncheckedCascadeConfig> for CascadeConfig {
    type Error = &'static str;

    fn try_from(value: UncheckedCascadeConfig) -> Result<Self, Self::Error> {
        let cfg = Self {
            t_safe_low: value.t_safe_low,
            confidence: value.confidence,
            crc_alpha_upper: value.crc_alpha_upper,
            crc_expected_risk: value.crc_expected_risk,
            cal_positives: value.cal_positives,
            cal_clean: value.cal_clean,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

impl CascadeConfig {
    /// Validates finite bounds and mandatory calibration certificates at startup,
    /// including exact one-sided Clopper-Pearson consistency for the implied calibration leak count.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.t_safe_low.is_finite() || self.t_safe_low <= 0.0 || self.t_safe_low > MAX_SAFE_LOW
        {
            return Err("invalid cascade threshold");
        }
        if self.cal_positives < MIN_CAL_POSITIVES || self.cal_clean < MIN_CAL_CLEAN {
            return Err("insufficient cascade calibration certificate");
        }
        let min_expected = 1.0 / f64::from(self.cal_positives.saturating_add(1));
        if !self.confidence.is_finite()
            || self.confidence < MIN_CONFIDENCE
            || self.confidence >= 1.0
            || !self.crc_alpha_upper.is_finite()
            || self.crc_alpha_upper <= 0.0
            || self.crc_alpha_upper > MAX_CRC_ALPHA
            || !self.crc_expected_risk.is_finite()
            || self.crc_expected_risk + 1e-12 < min_expected
            || self.crc_expected_risk > MAX_CRC_ALPHA
        {
            return Err("invalid cascade risk bound");
        }
        let implied_losses =
            self.crc_expected_risk * f64::from(self.cal_positives.saturating_add(1)) - 1.0;
        let mut k_min = 0u32;
        while k_min < self.cal_positives
            && f64::from(k_min.saturating_add(1)) <= implied_losses + 1e-9
        {
            k_min = k_min.saturating_add(1);
        }
        let tail = binomial_cdf(k_min, self.cal_positives, self.crc_alpha_upper);
        let max_tail = 1.0 - self.confidence;
        if !tail.is_finite() || tail > max_tail + 1e-9 {
            return Err("invalid cascade risk bound");
        }
        Ok(())
    }
}

/// Evaluates `P(Bin(n, p) <= k)` in log-space for exact Clopper-Pearson upper-bound verification.
fn binomial_cdf(k: u32, n: u32, p: f64) -> f64 {
    if k >= n {
        return 1.0;
    }
    let q = 1.0 - p;
    let mut log_term = f64::from(n) * q.ln();
    let mut sum = log_term.exp();
    let log_odds = (p / q).ln();
    for i in 1..=k {
        let num = f64::from(n.saturating_sub(i).saturating_add(1));
        let den = f64::from(i);
        log_term += (num / den).ln() + log_odds;
        sum += log_term.exp();
    }
    sum
}

/// Owned `Small`-model summary passed into the pure early-exit gate (zero borrowed lifetimes).
#[derive(Clone, Copy)]
pub struct SmallSummary {
    pub ctx: Context,
    pub peak_small: f32,
    pub small_hits_empty: bool,
    pub session_escalate: bool,
}

/// Explicit reason why the early-exit cascade escalated to `Base`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalateReason {
    SessionLinkageRisk,
    NonFinitePeak,
    SmallHitsPresent,
    PeakAboveThreshold,
    AnchorPresent,
    PersonNamePresent,
    UnvettedInitialCap,
    UnmaskedDigitSequence,
    SuspiciousCodeToken,
}

/// Outcome of the early-exit cascade gate after `Small` inference.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CascadeDecision {
    FastSafe,
    Escalate(EscalateReason),
}

/// Single calibration observation measured on `Small` only.
#[derive(Clone, Copy, Debug)]
pub struct CascadeCalRow {
    pub positive: bool,
    pub peak_small: f32,
    pub small_hits_empty: bool,
    pub structural_clear: bool,
}

/// Deterministic summary emitted when fitting `CascadeConfig` on sealed calibration sets.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct CascadeFitReport {
    pub config: CascadeConfig,
    pub cal_pos_fast_exit_leaks: u32,
    pub cal_clean_fast_exit_count: u32,
    pub cal_clean_fast_exit_rate: f64,
    pub min_pos_peak_all: f32,
    pub min_pos_peak_unguarded: Option<f32>,
}

/// Evaluates whether deterministic structural invariants (independent of `Small` scores)
/// permit considering a fast-safe exit.
#[must_use]
pub fn structural_guard_clear(text: &str, ctx: Context) -> bool {
    ctx.anchor == Anchor::Absent
        && !ctx.has_person_name
        && !ctx.has_multi_word_name
        && !has_unvetted_initial_cap(text, ctx.genre)
        && !has_unmasked_digit_sequence(text)
        && !has_suspicious_code_text_token(text, ctx.genre)
}

/// Strict CRC fast-exit invariant: skips `Base` ONLY when every safety guard passes.
#[must_use]
pub fn evaluate_fast_exit(
    text: &str,
    summary: SmallSummary,
    cfg: &CascadeConfig,
) -> CascadeDecision {
    if summary.session_escalate {
        return CascadeDecision::Escalate(EscalateReason::SessionLinkageRisk);
    }
    if !summary.peak_small.is_finite() || !(0.0..=1.0).contains(&summary.peak_small) {
        return CascadeDecision::Escalate(EscalateReason::NonFinitePeak);
    }
    if !summary.small_hits_empty {
        return CascadeDecision::Escalate(EscalateReason::SmallHitsPresent);
    }
    if summary.peak_small >= cfg.t_safe_low {
        return CascadeDecision::Escalate(EscalateReason::PeakAboveThreshold);
    }
    if summary.ctx.anchor != Anchor::Absent {
        return CascadeDecision::Escalate(EscalateReason::AnchorPresent);
    }
    if summary.ctx.has_person_name || summary.ctx.has_multi_word_name {
        return CascadeDecision::Escalate(EscalateReason::PersonNamePresent);
    }
    if has_unmasked_digit_sequence(text) {
        return CascadeDecision::Escalate(EscalateReason::UnmaskedDigitSequence);
    }
    if has_suspicious_code_text_token(text, summary.ctx.genre) {
        return CascadeDecision::Escalate(EscalateReason::SuspiciousCodeToken);
    }
    if has_unvetted_initial_cap(text, summary.ctx.genre) {
        return CascadeDecision::Escalate(EscalateReason::UnvettedInitialCap);
    }
    CascadeDecision::FastSafe
}

/// Fits `t_safe_low` with zero empirical fast-exit leaks on the provided calibration rows
/// and computes both the exact one-sided Clopper-Pearson upper bound at `confidence` and
/// the finite-sample Angelopoulos et al. CRC expected-risk upper bound `(k + 1) / (n + 1)`.
pub fn fit_cascade(
    rows: &[CascadeCalRow],
    confidence: f64,
    cap: f32,
) -> Result<CascadeFitReport, &'static str> {
    if !confidence.is_finite()
        || confidence <= 0.0
        || confidence >= 1.0
        || !cap.is_finite()
        || cap <= 0.0
        || cap > MAX_SAFE_LOW
    {
        return Err("invalid cascade fit parameters");
    }
    let mut cal_positives = 0u32;
    let mut cal_clean = 0u32;
    let mut min_pos_peak_all = 1.0_f32;
    let mut min_pos_peak_unguarded: Option<f32> = None;
    for row in rows {
        if !row.peak_small.is_finite() || !(0.0..=1.0).contains(&row.peak_small) {
            return Err("nonfinite calibration peak");
        }
        if row.positive {
            cal_positives = cal_positives.checked_add(1).ok_or("calibration overflow")?;
            min_pos_peak_all = min_pos_peak_all.min(row.peak_small);
            if row.small_hits_empty && row.structural_clear {
                min_pos_peak_unguarded = Some(
                    min_pos_peak_unguarded.map_or(row.peak_small, |cur| cur.min(row.peak_small)),
                );
            }
        } else {
            cal_clean = cal_clean.checked_add(1).ok_or("calibration overflow")?;
        }
    }
    if cal_positives < MIN_CAL_POSITIVES || cal_clean < MIN_CAL_CLEAN {
        return Err("insufficient cascade calibration rows");
    }
    // Conformal zero-leak threshold: strictly below the lowest unguarded positive peak
    // (halved for safety margin when an unguarded positive exists), and bounded by `cap`.
    let t_safe_low = match min_pos_peak_unguarded {
        Some(min_u) => (min_u * 0.5).min(cap),
        None => min_pos_peak_all.min(cap),
    };
    let mut cal_pos_fast_exit_leaks = 0u32;
    let mut cal_clean_fast_exit_count = 0u32;
    for row in rows {
        let fast = row.small_hits_empty && row.structural_clear && row.peak_small < t_safe_low;
        if row.positive && fast {
            cal_pos_fast_exit_leaks = cal_pos_fast_exit_leaks
                .checked_add(1)
                .ok_or("leak overflow")?;
        } else if !row.positive && fast {
            cal_clean_fast_exit_count = cal_clean_fast_exit_count
                .checked_add(1)
                .ok_or("clean overflow")?;
        }
    }
    let crc_alpha_upper = upper_bound(cal_pos_fast_exit_leaks, cal_positives, 1.0 - confidence)?;
    let crc_expected_risk = f64::from(cal_pos_fast_exit_leaks + 1) / f64::from(cal_positives + 1);
    let config = CascadeConfig {
        t_safe_low,
        confidence,
        crc_alpha_upper,
        crc_expected_risk,
        cal_positives,
        cal_clean,
    };
    config.validate()?;
    let cal_clean_fast_exit_rate = f64::from(cal_clean_fast_exit_count) / f64::from(cal_clean);
    Ok(CascadeFitReport {
        config,
        cal_pos_fast_exit_leaks,
        cal_clean_fast_exit_count,
        cal_clean_fast_exit_rate,
        min_pos_peak_all,
        min_pos_peak_unguarded,
    })
}
