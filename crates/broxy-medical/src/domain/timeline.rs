//! Deterministic calendar-to-relative clinical timeline shifting (`T+0d`, `T+2d`, `T-14d`)
//! and DOB-to-age bucketing (`42y`, `>=90y`) with reversible local session anchor.

use std::fmt;

use super::error::MedicalError;

/// Validated Gregorian calendar date (proleptic, private fields enforce calendar invariants).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClinicalDate {
    year: i32,
    month: u8,
    day: u8,
}

impl ClinicalDate {
    /// Constructs a validated calendar date, rejecting invalid months or days (including leap years).
    pub fn new(year: i32, month: u8, day: u8) -> Result<Self, MedicalError> {
        if !(1900..=2200).contains(&year) || !(1..=12).contains(&month) {
            return Err(MedicalError::CalendarOutOfRange { year, month, day });
        }
        let max_day = days_in_month(year, month);
        if day < 1 || day > max_day {
            return Err(MedicalError::CalendarOutOfRange { year, month, day });
        }
        Ok(Self { year, month, day })
    }

    #[must_use]
    pub const fn year(self) -> i32 {
        self.year
    }

    #[must_use]
    pub const fn month(self) -> u8 {
        self.month
    }

    #[must_use]
    pub const fn day(self) -> u8 {
        self.day
    }

    /// Formats as ISO-8601 date (`YYYY-MM-DD`).
    #[must_use]
    pub fn to_iso(self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    /// Formats as Russian clinical date (`DD.MM.YYYY`).
    #[must_use]
    pub fn to_ru(self) -> String {
        format!("{:02}.{:02}.{:04}", self.day, self.month, self.year)
    }

    /// Converts to days since Unix epoch (`1970-01-01`) via Howard Hinnant's civil formula.
    #[must_use]
    pub fn to_epoch_days(self) -> i64 {
        let adj_year = i64::from(self.year) - i64::from(self.month <= 2);
        let era = if adj_year >= 0 { adj_year } else { adj_year - 399 } / 400;
        let yoe = adj_year - era * 400;
        let m = i64::from(self.month);
        let d = i64::from(self.day);
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    /// Reconstructs a validated calendar date from days since Unix epoch (`1970-01-01`).
    pub fn from_epoch_days(days: i64) -> Result<Self, MedicalError> {
        let z = days.checked_add(719_468).ok_or(MedicalError::DateOverflow)?;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = i32::try_from(y + i64::from(m <= 2)).map_err(|_| MedicalError::DateOverflow)?;
        let month = u8::try_from(m).map_err(|_| MedicalError::DateOverflow)?;
        let day = u8::try_from(d).map_err(|_| MedicalError::DateOverflow)?;
        Self::new(year, month, day)
    }
}

/// Signed day offset relative to a patient session's anchor date (`T+0d`, `T+2d`, `T-14d`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelativeDay(i32);

impl RelativeDay {
    #[must_use]
    pub const fn new(days: i32) -> Self {
        Self(days)
    }

    #[must_use]
    pub const fn days(self) -> i32 {
        self.0
    }

    /// Renders as canonical marker (`T+0d`, `T+2d`, `T-14d`).
    #[must_use]
    pub fn format_marker(self) -> String {
        if self.0 >= 0 {
            format!("T+{}d", self.0)
        } else {
            format!("T{}d", self.0)
        }
    }

    /// Parses a canonical marker (`T+0d`, `T+2d`, `T-14d`).
    pub fn parse_marker(raw: &str) -> Result<Self, MedicalError> {
        let inner = raw
            .strip_prefix('T')
            .and_then(|s| s.strip_suffix('d'))
            .ok_or_else(|| MedicalError::InvalidRelativeMarker(raw.to_string()))?;
        let has_sign = inner.starts_with('+') || inner.starts_with('-');
        if !has_sign || inner.len() < 2 {
            return Err(MedicalError::InvalidRelativeMarker(raw.to_string()));
        }
        let value = inner
            .parse::<i32>()
            .map_err(|_| MedicalError::InvalidRelativeMarker(raw.to_string()))?;
        Ok(Self(value))
    }
}

impl fmt::Display for RelativeDay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_marker())
    }
}

/// Coarsened patient age representation protecting the `>= 90` longevity cohort.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AgeBucket {
    /// Exact age in completed years for patients strictly under 90.
    Years(u8),
    /// Coarsened bucket for patients aged 90 years or older.
    NinetyPlus,
}

impl AgeBucket {
    /// Computes the safe age bucket from birth date and reference episode date.
    #[must_use]
    pub fn from_birth_date(dob: ClinicalDate, reference: ClinicalDate) -> Self {
        let mut years = reference.year().saturating_sub(dob.year());
        let before_birthday = reference.month() < dob.month()
            || (reference.month() == dob.month() && reference.day() < dob.day());
        if before_birthday {
            years = years.saturating_sub(1);
        }
        if years < 0 {
            return Self::Years(0);
        }
        if years >= 90 {
            Self::NinetyPlus
        } else {
            Self::Years(u8::try_from(years).unwrap_or(89))
        }
    }

    /// True when the patient falls into the high-uniqueness `>=90` cohort.
    #[must_use]
    pub const fn is_elderly_coarsened(self) -> bool {
        matches!(self, Self::NinetyPlus)
    }

    /// Renders compact clinical token (`42y` or `>=90y`).
    #[must_use]
    pub fn format_token(self) -> String {
        match self {
            Self::Years(y) => format!("{y}y"),
            Self::NinetyPlus => ">=90y".to_string(),
        }
    }
}

/// Local-only session anchor converting calendar dates into `T±Nd` markers and back.
///
/// The anchor date is intentionally redacted in `Debug` output so it cannot leak to logs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TimelineAnchor {
    anchor_date: ClinicalDate,
    reference_date: ClinicalDate,
}

impl TimelineAnchor {
    /// Creates a new local timeline anchor from the episode reference date (typically admission `T+0d`).
    #[must_use]
    pub const fn new(anchor_date: ClinicalDate) -> Self {
        Self {
            anchor_date,
            reference_date: anchor_date,
        }
    }

    /// Derives an unguessable per-episode anchor shifted by a secret offset (`±1825` days) while
    /// preserving `reference_date` for exact `AgeBucket` calculation.
    pub fn from_secret_episode(
        reference_date: ClinicalDate,
        secret_seed: [u8; 32],
        episode_index: u64,
    ) -> Result<Self, MedicalError> {
        let mut mix = 0xcbf2_9ce4_8422_2325_u64;
        for byte in secret_seed.into_iter().chain(episode_index.to_le_bytes()) {
            mix = (mix ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
        }
        let offset = i64::try_from(mix % 3651).map_err(|_| MedicalError::DateOverflow)? - 1825;
        let shifted = reference_date.to_epoch_days().checked_add(offset).ok_or(MedicalError::DateOverflow)?;
        Ok(Self {
            anchor_date: ClinicalDate::from_epoch_days(shifted)?,
            reference_date,
        })
    }

    /// Derives a distinct child episode anchor from this anchor using a deterministic sub-index.
    #[must_use]
    pub fn derive_sub_episode(self, sub_index: u64) -> Self {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&self.anchor_date.to_epoch_days().to_le_bytes());
        seed[8..16].copy_from_slice(&self.reference_date.to_epoch_days().to_le_bytes());
        seed[16..24].copy_from_slice(&sub_index.to_le_bytes());
        Self::from_secret_episode(self.reference_date, seed, sub_index).unwrap_or(self)
    }

    /// Shifts a calendar date into a relative day marker (`T+0d`, `T+2d`, `T-14d`).
    pub fn shift(self, date: ClinicalDate) -> Result<RelativeDay, MedicalError> {
        let delta = date
            .to_epoch_days()
            .checked_sub(self.anchor_date.to_epoch_days())
            .ok_or(MedicalError::DateOverflow)?;
        let days = i32::try_from(delta).map_err(|_| MedicalError::DateOverflow)?;
        Ok(RelativeDay::new(days))
    }

    /// Restores a relative day marker back to its exact calendar date for the doctor's local draft.
    pub fn unshift(self, relative: RelativeDay) -> Result<ClinicalDate, MedicalError> {
        let epoch = self
            .anchor_date
            .to_epoch_days()
            .checked_add(i64::from(relative.days()))
            .ok_or(MedicalError::DateOverflow)?;
        ClinicalDate::from_epoch_days(epoch)
    }

    /// Computes a safe age bucket relative to this episode's true clinical reference date.
    #[must_use]
    pub fn age_bucket(self, dob: ClinicalDate) -> AgeBucket {
        AgeBucket::from_birth_date(dob, self.reference_date)
    }
}

impl fmt::Debug for TimelineAnchor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TimelineAnchor([REDACTED])")
    }
}

/// Parses ISO-8601 date (`YYYY-MM-DD`, ignoring an optional `T...` timestamp suffix).
pub fn parse_iso_date(raw: &str) -> Result<ClinicalDate, MedicalError> {
    let trimmed = raw.trim();
    let date_part = trimmed.get(..10).ok_or_else(|| MedicalError::InvalidDate(raw.to_string()))?;
    let bytes = date_part.as_bytes();
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return Err(MedicalError::InvalidDate(raw.to_string()));
    }
    let year = parse_ascii_digits(date_part.get(..4))?;
    let month = u8::try_from(parse_ascii_digits(date_part.get(5..7))?)
        .map_err(|_| MedicalError::InvalidDate(raw.to_string()))?;
    let day = u8::try_from(parse_ascii_digits(date_part.get(8..10))?)
        .map_err(|_| MedicalError::InvalidDate(raw.to_string()))?;
    ClinicalDate::new(year, month, day)
}

/// Parses Russian calendar date (`DD.MM.YYYY`).
pub fn parse_ru_date(raw: &str) -> Result<ClinicalDate, MedicalError> {
    let trimmed = raw.trim();
    if trimmed.len() < 10 {
        return Err(MedicalError::InvalidDate(raw.to_string()));
    }
    let bytes = trimmed.as_bytes();
    if bytes.get(2) != Some(&b'.') || bytes.get(5) != Some(&b'.') {
        return Err(MedicalError::InvalidDate(raw.to_string()));
    }
    let day = u8::try_from(parse_ascii_digits(trimmed.get(..2))?)
        .map_err(|_| MedicalError::InvalidDate(raw.to_string()))?;
    let month = u8::try_from(parse_ascii_digits(trimmed.get(3..5))?)
        .map_err(|_| MedicalError::InvalidDate(raw.to_string()))?;
    let year = parse_ascii_digits(trimmed.get(6..10))?;
    ClinicalDate::new(year, month, day)
}

/// Parses ISO (`YYYY-MM-DD[T...]`), Russian (`DD.MM.YYYY`), or compact CDA (`YYYYMMDD`) date.
pub fn parse_any_date(raw: &str) -> Result<ClinicalDate, MedicalError> {
    let trimmed = raw.trim();
    if trimmed.len() >= 10 && trimmed.as_bytes().get(4) == Some(&b'-') {
        return parse_iso_date(trimmed);
    }
    if trimmed.len() >= 10 && trimmed.as_bytes().get(2) == Some(&b'.') {
        return parse_ru_date(trimmed);
    }
    if trimmed.len() >= 8 && trimmed.bytes().take(8).all(|b| b.is_ascii_digit()) {
        let year = parse_ascii_digits(trimmed.get(..4))?;
        let month = u8::try_from(parse_ascii_digits(trimmed.get(4..6))?)
            .map_err(|_| MedicalError::InvalidDate(raw.to_string()))?;
        let day = u8::try_from(parse_ascii_digits(trimmed.get(6..8))?)
            .map_err(|_| MedicalError::InvalidDate(raw.to_string()))?;
        return ClinicalDate::new(year, month, day);
    }
    Err(MedicalError::InvalidDate(raw.to_string()))
}

fn parse_ascii_digits(segment: Option<&str>) -> Result<i32, MedicalError> {
    let s = segment.ok_or_else(|| MedicalError::InvalidDate(String::new()))?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(MedicalError::InvalidDate(s.to_string()));
    }
    s.parse::<i32>().map_err(|_| MedicalError::InvalidDate(s.to_string()))
}

const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

const fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}
