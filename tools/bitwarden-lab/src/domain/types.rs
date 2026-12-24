//! Validated allowlist metadata types, handles, buckets, and pure date arithmetic.

use broxy_vault::{RefHandle, RefKind};
use serde::{Deserialize, Serialize};
use std::fmt;

use crate::domain::hibp::HibpStatus;

/// Validated opaque local item identifier (`item-0001`, `item-0002`, ...) generated strictly by
/// the importer so untrusted raw Bitwarden `item.id` strings can never leak into metadata.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LocalItemId(u32);

impl LocalItemId {
    /// Constructs a local opaque ID from a 1-based sequence number (`1..=999_999`).
    pub fn from_seq(seq: u32) -> Result<Self, TypeError> {
        if seq == 0 || seq > 999_999 {
            return Err(TypeError::InvalidLocalItemId);
        }
        Ok(Self(seq))
    }

    /// Parses and validates an opaque `item-DDDD` identifier (rejects arbitrary external IDs).
    pub fn parse(raw: &str) -> Result<Self, TypeError> {
        let digits = raw
            .strip_prefix("item-")
            .ok_or(TypeError::InvalidLocalItemId)?;
        if !(4..=6).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(TypeError::InvalidLocalItemId);
        }
        let seq = digits
            .parse::<u32>()
            .map_err(|_| TypeError::InvalidLocalItemId)?;
        Self::from_seq(seq)
    }

    /// Formats as canonical `item-0001` string.
    #[must_use]
    pub fn to_id_string(&self) -> String {
        format!("item-{:04}", self.0)
    }
}

impl TryFrom<String> for LocalItemId {
    type Error = TypeError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<LocalItemId> for String {
    fn from(value: LocalItemId) -> Self {
        value.to_id_string()
    }
}

impl fmt::Display for LocalItemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "item-{:04}", self.0)
    }
}

impl fmt::Debug for LocalItemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LocalItemId(item-{:04})", self.0)
    }
}

/// Validated opaque secret handle (`{{ref:sec_*}}`, strictly `Tainted`).
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SecretHandle(RefHandle);

impl SecretHandle {
    /// Wraps a `RefHandle` only if it is strictly `RefKind::Secret` (`Tainted`).
    pub fn from_ref_handle(handle: RefHandle) -> Result<Self, TypeError> {
        if handle.kind() != RefKind::Secret || !handle.is_strictly_tainted() {
            return Err(TypeError::ExpectedSecretHandle);
        }
        Ok(Self(handle))
    }

    /// Parses and validates a wire handle string as `RefKind::Secret`.
    pub fn parse(raw: &str) -> Result<Self, TypeError> {
        let handle = RefHandle::parse(raw).map_err(|_| TypeError::InvalidHandle)?;
        Self::from_ref_handle(handle)
    }

    /// Returns the wire token (`{{ref:sec_*}}`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Borrows the underlying `RefHandle`.
    #[must_use]
    pub const fn inner(&self) -> &RefHandle {
        &self.0
    }
}

impl TryFrom<String> for SecretHandle {
    type Error = TypeError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<SecretHandle> for String {
    fn from(value: SecretHandle) -> Self {
        value.0.as_str().to_owned()
    }
}

impl fmt::Debug for SecretHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SecretHandle").field(&self.0).finish()
    }
}

/// Validated scoped origin handle (`{{ref:pii_*}}`, `ScopedPii`) used for `Pending::bind`.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct OriginHandle(RefHandle);

impl OriginHandle {
    /// Wraps a `RefHandle` only if it is `RefKind::Pii` (`ScopedPii`).
    pub fn from_ref_handle(handle: RefHandle) -> Result<Self, TypeError> {
        if handle.kind() != RefKind::Pii || !handle.is_scoped_pii() {
            return Err(TypeError::ExpectedOriginHandle);
        }
        Ok(Self(handle))
    }

    /// Parses and validates a wire handle string as `RefKind::Pii`.
    pub fn parse(raw: &str) -> Result<Self, TypeError> {
        let handle = RefHandle::parse(raw).map_err(|_| TypeError::InvalidHandle)?;
        Self::from_ref_handle(handle)
    }

    /// Returns the wire token (`{{ref:pii_*}}`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Borrows the underlying `RefHandle`.
    #[must_use]
    pub const fn inner(&self) -> &RefHandle {
        &self.0
    }
}

impl TryFrom<String> for OriginHandle {
    type Error = TypeError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<OriginHandle> for String {
    fn from(value: OriginHandle) -> Self {
        value.0.as_str().to_owned()
    }
}

impl fmt::Debug for OriginHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OriginHandle").field(&self.0).finish()
    }
}

/// Coarse password strength bucket computed strictly inside the Vault boundary via `zxcvbn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrengthBucket {
    VeryWeak,
    Weak,
    Fair,
    Strong,
}

impl StrengthBucket {
    /// Maps a `zxcvbn::Score` into a coarse bucket without retaining guesses or feedback strings.
    #[must_use]
    pub fn from_zxcvbn(score: zxcvbn::Score) -> Self {
        match u8::from(score) {
            0..=1 => Self::VeryWeak,
            2 => Self::Weak,
            3 => Self::Fair,
            4..=u8::MAX => Self::Strong,
        }
    }
}

/// Coarse password age bucket derived from `passwordRevisionDate` or `revisionDate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgeBucket {
    Fresh,
    Aging,
    Old,
    Unknown,
}

/// Account sensitivity classification for the organizer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountClass {
    Standard,
    Bank,
    Government,
    SecondFactor,
}

/// Site reachability / redirect classification (offline mock probe or explicit fixture).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteStatus {
    Live,
    Redirect,
    Dead,
    Unknown,
}

/// Strict allowlist metadata record emitted out of the Vault import boundary.
/// Contains zero raw secrets, usernames, notes, TOTP seeds, URL queries, or SHA-1 digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultItemMeta {
    pub item_id: LocalItemId,
    pub handle: SecretHandle,
    pub etld_plus_one: Option<String>,
    pub exact_origin_handle: Option<OriginHandle>,
    pub reuse_group: u64,
    pub strength_bucket: StrengthBucket,
    pub age_bucket: AgeBucket,
    pub has_totp: bool,
    pub account_class: AccountClass,
    pub site_status: SiteStatus,
    pub hibp_status: HibpStatus,
}

/// Errors returned when validating domain metadata types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeError {
    InvalidHandle,
    ExpectedSecretHandle,
    ExpectedOriginHandle,
    InvalidLocalItemId,
}

impl fmt::Display for TypeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHandle => f.write_str("invalid broxy reference handle"),
            Self::ExpectedSecretHandle => f.write_str("expected strictly tainted sec handle"),
            Self::ExpectedOriginHandle => f.write_str("expected scoped pii origin handle"),
            Self::InvalidLocalItemId => f.write_str("invalid opaque local item_id"),
        }
    }
}

impl std::error::Error for TypeError {}

/// Computes `AgeBucket` from optional ISO-8601 `YYYY-MM-DD...` timestamp and current epoch day.
#[must_use]
pub fn classify_age(
    password_revision_date: Option<&str>,
    item_revision_date: Option<&str>,
    now_epoch_days: i64,
) -> AgeBucket {
    let raw = password_revision_date.or(item_revision_date);
    let Some(rev_days) = raw.and_then(parse_iso_date_to_epoch_days) else {
        return AgeBucket::Unknown;
    };
    let Some(delta) = now_epoch_days.checked_sub(rev_days) else {
        return AgeBucket::Unknown;
    };
    if delta < 0 {
        AgeBucket::Unknown
    } else if delta <= 90 {
        AgeBucket::Fresh
    } else if delta <= 365 {
        AgeBucket::Aging
    } else {
        AgeBucket::Old
    }
}

/// Converts a Gregorian `YYYY-MM-DD` date prefix into days since 1970-01-01 (Howard Hinnant),
/// strictly validating calendar month lengths and Gregorian leap years.
#[must_use]
pub fn parse_iso_date_to_epoch_days(iso: &str) -> Option<i64> {
    let prefix = iso.get(..10)?;
    let bytes = prefix.as_bytes();
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return None;
    }
    let y_str = prefix.get(0..4)?;
    let m_str = prefix.get(5..7)?;
    let d_str = prefix.get(8..10)?;
    if !y_str.bytes().all(|b| b.is_ascii_digit())
        || !m_str.bytes().all(|b| b.is_ascii_digit())
        || !d_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let year = y_str.parse::<i64>().ok()?;
    let month = m_str.parse::<u32>().ok()?;
    let day = d_str.parse::<u32>().ok()?;
    if !(1970..=2200).contains(&year) {
        return None;
    }
    let max_day = days_in_month(year, month)?;
    if day == 0 || day > max_day {
        return None;
    }
    let adj_year = if month <= 2 { year - 1 } else { year };
    let era = adj_year.div_euclid(400);
    let yoe = adj_year.rem_euclid(400);
    let adj_month = i64::from(month) + if month > 2 { -3 } else { 9 };
    let doy = (153 * adj_month + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i64, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}
