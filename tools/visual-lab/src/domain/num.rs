//! Checked, zero-`as`, zero-`unsafe` numeric conversions for image and tensor math (P4).

use crate::{Failure, Result};

/// Exact floor of a finite non-negative `f32` clamped to `0..=max`, without `as` casts.
#[must_use]
pub fn f32_floor_clamped(val: f32, max: u32) -> u32 {
    if !val.is_finite() || val <= 0.0 {
        return 0;
    }
    let bits = val.to_bits();
    let raw_exp = (bits >> 23) & 0xFF;
    if raw_exp < 127 {
        return 0;
    }
    let exp = raw_exp - 127;
    let mantissa = (bits & 0x007F_FFFF) | 0x0080_0000;
    if exp >= 23 {
        let shift = exp - 23;
        if shift >= 9 {
            return max;
        }
        return mantissa.checked_shl(shift).map_or(max, |n| n.min(max));
    }
    let shift = 23 - exp;
    (mantissa >> shift).min(max)
}

/// Rounds a finite non-negative `f32` to the nearest `u32` clamped to `0..=max`.
#[must_use]
pub fn f32_round_clamped(val: f32, max: u32) -> u32 {
    if !val.is_finite() || val <= 0.0 {
        return 0;
    }
    f32_floor_clamped(val + 0.5, max)
}

/// Ceiling of a finite non-negative `f32` clamped to `0..=max`.
#[must_use]
pub fn f32_ceil_clamped(val: f32, max: u32) -> u32 {
    if !val.is_finite() || val <= 0.0 {
        return 0;
    }
    f32_floor_clamped(val.ceil(), max)
}

/// Converts a bounded `u32` (up to `u32::MAX`) to `f32` without `as` casts.
#[must_use]
pub fn u32_to_f32(val: u32) -> f32 {
    let hi = u16::try_from(val >> 16).unwrap_or(u16::MAX);
    let lo = u16::try_from(val & 0xFFFF).unwrap_or(u16::MAX);
    f32::from(hi) * 65_536.0 + f32::from(lo)
}

/// Converts a `usize` fitting in `u32` to `f32` without `as` casts.
pub fn usize_to_f32(val: usize) -> Result<f32> {
    let bounded = u32::try_from(val).map_err(|_| Failure::Ocr)?;
    Ok(u32_to_f32(bounded))
}

/// Converts a bounded `u32` coordinate to `usize`.
pub fn u32_to_usize(val: u32) -> Result<usize> {
    usize::try_from(val).map_err(|_| Failure::Ocr)
}

/// Clamps an `f32` brightness value in `[0.0, 255.0]` to `u8`.
#[must_use]
pub fn f32_to_u8_clamped(val: f32) -> u8 {
    let rounded = f32_round_clamped(val, 255);
    u8::try_from(rounded).unwrap_or(u8::MAX)
}

/// Converts any `i32` to `f32` without `as` casts.
#[must_use]
pub fn i32_to_f32(val: i32) -> f32 {
    let mag = u32_to_f32(val.unsigned_abs());
    if val < 0 { -mag } else { mag }
}

/// Exact floor of a finite `f32` clamped to `[min, max]` without `as` casts.
#[must_use]
pub fn f32_floor_i32_clamped(val: f32, min: i32, max: i32) -> i32 {
    if !val.is_finite() {
        return min;
    }
    let floored = val.floor();
    let min_f = i32_to_f32(min);
    if floored <= min_f {
        return min;
    }
    let max_f = i32_to_f32(max);
    if floored >= max_f {
        return max;
    }
    if floored >= 0.0 {
        let pos_max = u32::try_from(max.max(0)).unwrap_or(0);
        let u = f32_floor_clamped(floored, pos_max);
        i32::try_from(u).unwrap_or(max)
    } else {
        let neg_lim = min.unsigned_abs();
        let u = f32_floor_clamped(-floored, neg_lim);
        i32::try_from(u).map_or(min, |v| -v)
    }
}
