//! FNS tax & corporate registration validators: INN-10, INN-12, OGRN-13, OGRNIP-15, KPP-9.

use super::{all_same_digit, is_nonzero_pair, parse_exact_digits, weighted_sum};

const INN10_WEIGHTS: [u8; 9] = [2, 4, 10, 3, 5, 9, 4, 6, 8];
const INN12_WEIGHTS_1: [u8; 10] = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8];
const INN12_WEIGHTS_2: [u8; 11] = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8];

/// Validates a 10-digit legal-entity INN (ИНН юридического лица) per FNS checksum rules.
#[must_use]
pub fn is_valid_inn_10(input: &str) -> bool {
    let Some(d) = parse_exact_digits::<10>(input) else {
        return false;
    };
    if !is_nonzero_pair(d[0], d[1]) || all_same_digit(&d) {
        return false;
    }
    let check = (weighted_sum(&d[..9], &INN10_WEIGHTS) % 11) % 10;
    u32::from(d[9]) == check
}

/// Validates a 12-digit individual / IP INN (ИНН физлица/ИП) per FNS dual-checksum rules.
#[must_use]
pub fn is_valid_inn_12(input: &str) -> bool {
    let Some(d) = parse_exact_digits::<12>(input) else {
        return false;
    };
    if !is_nonzero_pair(d[0], d[1]) || all_same_digit(&d) {
        return false;
    }
    let check_11 = (weighted_sum(&d[..10], &INN12_WEIGHTS_1) % 11) % 10;
    let check_12 = (weighted_sum(&d[..11], &INN12_WEIGHTS_2) % 11) % 10;
    u32::from(d[10]) == check_11 && u32::from(d[11]) == check_12
}

/// Validates either a 10-digit legal-entity INN or a 12-digit individual/IP INN.
#[must_use]
pub fn is_valid_inn(input: &str) -> bool {
    match input.len() {
        10 => is_valid_inn_10(input),
        12 => is_valid_inn_12(input),
        _ => false,
    }
}

/// Validates a 13-digit OGRN (ОГРН юрлица) per RF Government Decree 438 (`mod 11` check digit).
#[must_use]
pub fn is_valid_ogrn(input: &str) -> bool {
    let Some(d) = parse_exact_digits::<13>(input) else {
        return false;
    };
    // Primary legal entity OGRN starts with 1 or 5; digits 3..5 encode non-zero RF subject.
    if !matches!(d[0], 1 | 5) || !is_nonzero_pair(d[3], d[4]) {
        return false;
    }
    let prefix = digits_to_u64(&d[..12]);
    let check = (prefix % 11) % 10;
    u64::from(d[12]) == check
}

/// Validates a 15-digit OGRNIP (ОГРНИП) per RF Government Decree 630 (`mod 13` check digit).
#[must_use]
pub fn is_valid_ogrnip(input: &str) -> bool {
    let Some(d) = parse_exact_digits::<15>(input) else {
        return false;
    };
    // Primary IP registration number starts with 3; digits 3..5 encode non-zero RF subject.
    if d[0] != 3 || !is_nonzero_pair(d[3], d[4]) {
        return false;
    }
    let prefix = digits_to_u64(&d[..14]);
    let check = (prefix % 13) % 10;
    u64::from(d[14]) == check
}

/// Validates a 9-character KPP (КПП): `NNNN(PP)NNN` (non-zero region, valid reason code, non-zero seq).
/// Note: KPP has no mathematical checksum; callers should pair with domain context.
#[must_use]
pub fn is_valid_kpp(input: &str) -> bool {
    let Ok([b0, b1, b2, b3, b4, b5, b6, b7, b8]) = <[u8; 9]>::try_from(input.as_bytes()) else {
        return false;
    };
    let head_digits = [b0, b1, b2, b3].iter().all(u8::is_ascii_digit);
    let reason_ok = [b4, b5]
        .iter()
        .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase());
    let tail_digits = [b6, b7, b8].iter().all(u8::is_ascii_digit);
    if !head_digits || !reason_ok || !tail_digits {
        return false;
    }
    let region_nonzero = b0 != b'0' || b1 != b'0';
    let reason_nonzero = b4 != b'0' || b5 != b'0';
    let seq_nonzero = b6 != b'0' || b7 != b'0' || b8 != b'0';
    region_nonzero && reason_nonzero && seq_nonzero
}

/// Computes the FNS check digit for an INN-10 from its first 9 digits (pure helper for generators/tests).
#[must_use]
pub fn compute_inn_10_check(prefix: &[u8; 9]) -> u8 {
    let check = (weighted_sum(prefix, &INN10_WEIGHTS) % 11) % 10;
    u8::try_from(check).unwrap_or(0)
}

/// Computes the dual FNS check digits `(d11, d12)` for an INN-12 from its first 10 digits.
#[must_use]
pub fn compute_inn_12_checks(prefix: &[u8; 10]) -> (u8, u8) {
    let c11 = u8::try_from((weighted_sum(prefix, &INN12_WEIGHTS_1) % 11) % 10).unwrap_or(0);
    let mut with_11 = [0u8; 11];
    with_11[..10].copy_from_slice(prefix);
    with_11[10] = c11;
    let c12 = u8::try_from((weighted_sum(&with_11, &INN12_WEIGHTS_2) % 11) % 10).unwrap_or(0);
    (c11, c12)
}

fn digits_to_u64(digits: &[u8]) -> u64 {
    let mut acc = 0u64;
    for &d in digits {
        acc = acc * 10 + u64::from(d);
    }
    acc
}
