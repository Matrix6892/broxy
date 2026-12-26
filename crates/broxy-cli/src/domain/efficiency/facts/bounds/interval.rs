//! Saturated `Bound` and `[min, max]` `Interval` arithmetic for cross-axis closure bounds.

use super::super::closure::AxisGap;

/// Possibly-saturated upper bound where `u64::MAX` loses the finite ceiling.
/// Variant order guarantees `Exact(a) < Unbounded` for descending capacity sorts.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum Bound {
    Exact(u128),
    Unbounded,
}

impl Bound {
    pub(super) fn from_u64(value: u64) -> Self {
        if value == u64::MAX {
            Self::Unbounded
        } else {
            Self::Exact(u128::from(value))
        }
    }

    pub(super) const fn add(self, other: Self) -> Self {
        match (self, other) {
            (Self::Exact(a), Self::Exact(b)) => Self::Exact(a + b),
            (Self::Unbounded, Self::Exact(_) | Self::Unbounded)
            | (Self::Exact(_), Self::Unbounded) => Self::Unbounded,
        }
    }

    pub(super) fn checked_sub(self, rhs: u128) -> Option<Self> {
        match self {
            Self::Exact(cap) => cap.checked_sub(rhs).map(Self::Exact),
            Self::Unbounded => Some(Self::Unbounded),
        }
    }

    pub(super) fn min_with(self, limit: Self) -> Self {
        match (self, limit) {
            (Self::Exact(a), Self::Exact(b)) => Self::Exact(a.min(b)),
            (Self::Exact(a), Self::Unbounded) | (Self::Unbounded, Self::Exact(a)) => Self::Exact(a),
            (Self::Unbounded, Self::Unbounded) => Self::Unbounded,
        }
    }

    pub(super) const fn is_zero(self) -> bool {
        matches!(self, Self::Exact(0))
    }

    pub(super) const fn covers(self, demand: u128) -> bool {
        match self {
            Self::Exact(cap) => demand <= cap,
            Self::Unbounded => true,
        }
    }
}

/// Non-negative integer range `[min, max]` preserving saturation honesty.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct Interval {
    pub(super) min: u128,
    pub(super) max: Bound,
}

impl Interval {
    pub(super) const fn exact(n: u128) -> Self {
        Self { min: n, max: Bound::Exact(n) }
    }

    pub(super) const fn unbounded() -> Self {
        Self { min: 0, max: Bound::Unbounded }
    }

    pub(super) const fn from_gap(gap: AxisGap) -> Self {
        match gap {
            AxisGap::Exact(n) => Self::exact(n),
            AxisGap::Saturated => Self::unbounded(),
        }
    }

    pub(super) fn from_u64(value: u64) -> Self {
        Self { min: u128::from(value), max: Bound::from_u64(value) }
    }

    pub(super) const fn add(self, other: Self) -> Self {
        Self { min: self.min + other.min, max: self.max.add(other.max) }
    }

    pub(super) const fn is_exact(self) -> bool {
        match self.max {
            Bound::Exact(hi) => hi == self.min,
            Bound::Unbounded => false,
        }
    }
}
