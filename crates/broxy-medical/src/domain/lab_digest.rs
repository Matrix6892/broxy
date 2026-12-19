//! Compact high-signal laboratory trajectory formatter.
//!
//! Converts structured laboratory observations into dense relative-timeline trajectories such as:
//! `CRP (mg/L): T+0d 12 -> T+2d 84↑↑ -> T+5d 31↑`

use std::collections::BTreeMap;

use super::error::MedicalError;
use super::timeline::{ClinicalDate, RelativeDay, TimelineAnchor};

type TrajectoryPoint = (RelativeDay, f64, TrendFlag);
type GroupedSeries = BTreeMap<(String, String), Vec<TrajectoryPoint>>;

/// Reference bounds for classifying a numeric laboratory value.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ReferenceRange {
    pub low: Option<f64>,
    pub high: Option<f64>,
    pub critical_low: Option<f64>,
    pub critical_high: Option<f64>,
}

impl ReferenceRange {
    /// Classifies `value` against the configured reference and optional critical bounds.
    #[must_use]
    pub fn classify(self, value: f64) -> TrendFlag {
        if let Some(ch) = self.critical_high
            && value >= ch
        {
            return TrendFlag::CriticalHigh;
        }
        if let Some(cl) = self.critical_low
            && value <= cl
        {
            return TrendFlag::CriticalLow;
        }
        if let Some(high) = self.high
            && value > high
        {
            if self.critical_high.is_none() && high > 0.0 && value >= high * 2.0 {
                return TrendFlag::CriticalHigh;
            }
            return TrendFlag::High;
        }
        if let Some(low) = self.low
            && value < low
        {
            if self.critical_low.is_none() && low > 0.0 && value <= low * 0.7 {
                return TrendFlag::CriticalLow;
            }
            return TrendFlag::Low;
        }
        if self.low.is_some() || self.high.is_some() {
            TrendFlag::Normal
        } else {
            TrendFlag::Unknown
        }
    }
}

/// Direction and severity flag relative to a test's reference range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrendFlag {
    CriticalLow,
    Low,
    Normal,
    High,
    CriticalHigh,
    Unknown,
}

impl TrendFlag {
    /// Compact clinical arrow glyph (`↓↓`, `↓`, `N`, `↑`, `↑↑`, or empty).
    #[must_use]
    pub const fn glyph(self) -> &'static str {
        match self {
            Self::CriticalLow => "↓↓",
            Self::Low => "↓",
            Self::Normal => "N",
            Self::High => "↑",
            Self::CriticalHigh => "↑↑",
            Self::Unknown => "",
        }
    }
}

/// Single parsed laboratory measurement ready for timeline grouping.
#[derive(Debug, Clone, PartialEq)]
pub struct LabObservation {
    pub code: String,
    pub unit: String,
    pub date: ClinicalDate,
    pub value: f64,
    pub reference: ReferenceRange,
}

/// Chronological relative-day trajectory for one analyte.
#[derive(Debug, Clone, PartialEq)]
pub struct LabSeries {
    pub code: String,
    pub unit: String,
    pub points: Vec<TrajectoryPoint>,
}

/// Compact formatted lab digest plus byte-reduction telemetry.
#[derive(Debug, Clone, PartialEq)]
pub struct LabDigest {
    pub text: String,
    pub series: Vec<LabSeries>,
    pub raw_bytes: usize,
    pub digest_bytes: usize,
    pub reduction_percent: f64,
}

/// Groups observations by analyte code, shifts dates to `T±Nd`, sorts chronologically,
/// and renders compact clinical trajectory lines.
pub fn format_lab_digest(
    observations: &[LabObservation],
    anchor: TimelineAnchor,
    raw_bytes: usize,
) -> Result<LabDigest, MedicalError> {
    let mut grouped: GroupedSeries = BTreeMap::new();

    for obs in observations {
        if !obs.value.is_finite() {
            return Err(MedicalError::InvalidLabValue(obs.code.clone()));
        }
        let rel = anchor.shift(obs.date)?;
        let flag = obs.reference.classify(obs.value);
        grouped
            .entry((obs.code.clone(), obs.unit.clone()))
            .or_default()
            .push((rel, obs.value, flag));
    }

    let mut series_vec = Vec::with_capacity(grouped.len());
    let mut lines = Vec::with_capacity(grouped.len());

    for ((code, unit), mut points) in grouped {
        points.sort_by_key(|(rel, _, _)| *rel);
        let formatted_points: Vec<String> = points
            .iter()
            .map(|(rel, value, flag)| {
                format!("{} {}{}", rel.format_marker(), format_number(*value), flag.glyph())
            })
            .collect();
        let header = if unit.is_empty() {
            code.clone()
        } else {
            format!("{code} ({unit})")
        };
        lines.push(format!("{header}: {}", formatted_points.join(" -> ")));
        series_vec.push(LabSeries { code, unit, points });
    }

    let text = lines.join("\n");
    let digest_bytes = text.len();
    let reduction_percent = compute_reduction_percent(raw_bytes, digest_bytes);

    Ok(LabDigest {
        text,
        series: series_vec,
        raw_bytes,
        digest_bytes,
        reduction_percent,
    })
}

fn format_number(value: f64) -> String {
    if value.fract().abs() < 1e-9 {
        format!("{value:.0}")
    } else {
        let s = format!("{value:.2}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

fn compute_reduction_percent(raw_bytes: usize, digest_bytes: usize) -> f64 {
    if raw_bytes == 0 || digest_bytes >= raw_bytes {
        return 0.0;
    }
    let saved = raw_bytes.saturating_sub(digest_bytes);
    let ratio = f64::from(u32::try_from(saved).unwrap_or(u32::MAX))
        / f64::from(u32::try_from(raw_bytes).unwrap_or(u32::MAX));
    (ratio * 1000.0).round() / 10.0
}
