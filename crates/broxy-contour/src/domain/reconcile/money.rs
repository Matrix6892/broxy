//! Exact integer-kopeck (`i64`) monetary representation and Russian VAT rate arithmetic.
use crate::domain::error::ContourError;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Exact integer monetary value in kopecks (`1 RUB = 100 Kopecks`). Zero floating-point drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
pub struct Kopecks(i64);

impl Kopecks {
    pub const ZERO: Self = Self(0);

    pub const fn new(raw: i64) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> i64 {
        self.0
    }

    /// Parses an exact decimal ruble string such as `"1234.56"` or `"-42.5"` into kopecks.
    pub fn from_rubles_str(input: &str) -> Result<Self, ContourError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(ContourError::InvalidReconcileInput("empty amount".into()));
        }
        let (negative, unsigned) = match trimmed.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
        };
        let (whole_str, frac_str) = match unsigned.split_once('.') {
            Some((w, f)) => (w, f),
            None => (unsigned, ""),
        };
        if whole_str.is_empty()
            || !whole_str.bytes().all(|b| b.is_ascii_digit())
            || frac_str.len() > 2
            || !frac_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(ContourError::InvalidReconcileInput(format!(
                "invalid decimal ruble amount `{trimmed}`"
            )));
        }
        let whole: i64 = whole_str.parse().map_err(|_| {
            ContourError::InvalidReconcileInput(format!("amount out of range `{trimmed}`"))
        })?;
        let frac: i64 = match frac_str.len() {
            0 => 0,
            1 => {
                let digit: i64 = frac_str.parse().map_err(|_| {
                    ContourError::InvalidReconcileInput("invalid fraction digit".into())
                })?;
                digit * 10
            }
            _ => frac_str.parse().map_err(|_| {
                ContourError::InvalidReconcileInput("invalid fraction digits".into())
            })?,
        };
        let abs_kopecks = whole
            .checked_mul(100)
            .and_then(|v| v.checked_add(frac))
            .ok_or(ContourError::ArithmeticOverflow("kopeck parse"))?;
        let signed = if negative {
            abs_kopecks
                .checked_neg()
                .ok_or(ContourError::ArithmeticOverflow("kopeck negate"))?
        } else {
            abs_kopecks
        };
        Ok(Self(signed))
    }

    pub fn checked_add(self, rhs: Self) -> Result<Self, ContourError> {
        self.0
            .checked_add(rhs.0)
            .map(Self)
            .ok_or(ContourError::ArithmeticOverflow("kopeck add"))
    }

    pub fn checked_sub(self, rhs: Self) -> Result<Self, ContourError> {
        self.0
            .checked_sub(rhs.0)
            .map(Self)
            .ok_or(ContourError::ArithmeticOverflow("kopeck sub"))
    }

    pub fn checked_abs(self) -> Result<i64, ContourError> {
        self.0
            .checked_abs()
            .ok_or(ContourError::ArithmeticOverflow("kopeck abs"))
    }
}

impl fmt::Display for Kopecks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.0 < 0 { "-" } else { "" };
        let abs = self.0.unsigned_abs();
        write!(f, "{sign}{}.{:02}", abs / 100, abs % 100)
    }
}

/// Structural Russian VAT rate (including 2025/2026 USN 5%/7% tiers and 2026 22% standard rate).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VatRate {
    NoVat,
    Vat0,
    Vat5,
    Vat7,
    Vat10,
    Vat20,
    Vat22,
}

impl VatRate {
    /// Computes expected inclusive VAT in integer kopecks (`gross * r / (100 + r)` half-up).
    pub fn expected_inclusive_vat(self, gross: Kopecks) -> Result<Kopecks, ContourError> {
        let rate: i128 = match self {
            Self::NoVat | Self::Vat0 => return Ok(Kopecks::ZERO),
            Self::Vat5 => 5,
            Self::Vat7 => 7,
            Self::Vat10 => 10,
            Self::Vat20 => 20,
            Self::Vat22 => 22,
        };
        let gross_wide = i128::from(gross.raw());
        let denom = 100 + rate;
        let numer = gross_wide
            .checked_mul(rate)
            .ok_or(ContourError::ArithmeticOverflow("vat numerator"))?;
        let half = denom / 2;
        let rounded = if numer >= 0 {
            (numer + half) / denom
        } else {
            (numer - half) / denom
        };
        let kopecks =
            i64::try_from(rounded).map_err(|_| ContourError::ArithmeticOverflow("vat narrow"))?;
        Ok(Kopecks::new(kopecks))
    }
}
