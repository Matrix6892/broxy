//! Official Russian Federation mathematical checksum validators (FNS, PFR/SFR, CBR, Luhn).

pub mod banking;
pub mod personal;
pub mod tax;

pub use banking::{
    CardNetwork, is_valid_bik, is_valid_cbr_account, is_valid_correspondent_account,
    is_valid_settlement_account, validate_card_number,
};
pub use personal::{SnilsCheck, is_valid_oms_enp, is_valid_snils, validate_snils};
pub use tax::{
    is_valid_inn, is_valid_inn_10, is_valid_inn_12, is_valid_kpp, is_valid_ogrn, is_valid_ogrnip,
};

/// Parses an exact fixed-length ASCII digit string into an array of decimal digits `0..=9`.
pub(crate) fn parse_exact_digits<const N: usize>(input: &str) -> Option<[u8; N]> {
    let bytes = input.as_bytes();
    if bytes.len() != N {
        return None;
    }
    let mut digits = [0u8; N];
    for (slot, &b) in digits.iter_mut().zip(bytes.iter()) {
        if !b.is_ascii_digit() {
            return None;
        }
        *slot = b - b'0';
    }
    Some(digits)
}

/// Extracts decimal digits while allowing only `allowed_sep` separators (rejecting any other byte).
pub(crate) fn extract_digits_allowing(input: &str, allowed_sep: &[u8]) -> Option<Vec<u8>> {
    let mut digits = Vec::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_digit() {
            digits.push(b - b'0');
        } else if !allowed_sep.contains(&b) {
            return None;
        }
    }
    Some(digits)
}

/// Computes `sum(digits[i] * weights[i])` without overflow or `as` casts.
pub(crate) fn weighted_sum(digits: &[u8], weights: &[u8]) -> u32 {
    digits
        .iter()
        .zip(weights.iter())
        .map(|(&d, &w)| u32::from(d) * u32::from(w))
        .sum()
}

/// Checks whether a two-digit Russian region code (`d0`, `d1`) is in `01..=99`.
pub(crate) const fn is_nonzero_pair(d0: u8, d1: u8) -> bool {
    d0 != 0 || d1 != 0
}

/// Standard ISO/IEC 7812-1 Luhn check over decimal digits `0..=9`.
pub(crate) fn luhn_valid(digits: &[u8]) -> bool {
    if digits.len() < 2 {
        return false;
    }
    let mut sum = 0u32;
    for (idx_from_right, &d) in digits.iter().rev().enumerate() {
        if d > 9 {
            return false;
        }
        let term = if idx_from_right % 2 == 1 {
            let doubled = u32::from(d) * 2;
            if doubled > 9 { doubled - 9 } else { doubled }
        } else {
            u32::from(d)
        };
        sum += term;
    }
    sum.is_multiple_of(10)
}

/// Returns true when every digit in the slice is identical (rejects trivial `0000...`, `1111...`).
pub(crate) fn all_same_digit(digits: &[u8]) -> bool {
    let Some(&first) = digits.first() else {
        return true;
    };
    digits.iter().all(|&d| d == first)
}
