//! Russian banking & payment validators: CBR BIK (9 digits), 20-digit r/s & k/s accounts,
//! and MIR / Visa / Mastercard payment cards (ISO/IEC 7812-1 Luhn).

use super::{
    all_same_digit, extract_digits_allowing, is_nonzero_pair, luhn_valid, parse_exact_digits,
};

const CBR_WEIGHTS_CYCLE: [u8; 3] = [7, 1, 3];

/// Supported payment card networks for deterministic Luhn-verified detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CardNetwork {
    /// Russian National Payment Card System (НСПК МИР: `2200`..=`2204`, 16..=19 digits).
    Mir,
    /// Visa (`4...`, 16 or 19 digits; 13-digit legacy excluded to avoid OGRN-13 collision).
    Visa,
    /// Mastercard (`51`..=`55` or `2221`..=`2720`, 16 digits).
    Mastercard,
}

/// Validates a 9-digit Russian Bank Identifier Code (БИК РФ): `04` + non-zero region + branch.
#[must_use]
pub fn is_valid_bik(input: &str) -> bool {
    let Some(d) = parse_exact_digits::<9>(input) else {
        return false;
    };
    if d[0] != 0 || d[1] != 4 || !is_nonzero_pair(d[2], d[3]) {
        return false;
    }
    let participant = u16::from(d[6]) * 100 + u16::from(d[7]) * 10 + u16::from(d[8]);
    // CBR subdivisions use 000..=002; commercial banks & branches use 050..=999.
    participant <= 2 || participant >= 50
}

/// Validates a 20-digit Russian settlement account (`р/с`) paired with its 9-digit BIK
/// using the CBR `[7, 1, 3, ...]` weight algorithm over `bik[6..9] || account[0..20]`.
#[must_use]
pub fn is_valid_settlement_account(bik: &str, account: &str) -> bool {
    let (Some(b), Some(a)) = (parse_exact_digits::<9>(bik), parse_exact_digits::<20>(account))
    else {
        return false;
    };
    if !is_valid_bik(bik) || all_same_digit(&a) {
        return false;
    }
    cbr_23_checksum_zero([b[6], b[7], b[8]], &a)
}

/// Validates a 20-digit Russian correspondent account (`к/с`, prefix `30101`) paired with its
/// 9-digit BIK using the CBR `[7, 1, 3, ...]` weight algorithm over `0 || bik[4..6] || account`.
#[must_use]
pub fn is_valid_correspondent_account(bik: &str, account: &str) -> bool {
    let (Some(b), Some(a)) = (parse_exact_digits::<9>(bik), parse_exact_digits::<20>(account))
    else {
        return false;
    };
    if !is_valid_bik(bik) || !account.starts_with("30101") || all_same_digit(&a) {
        return false;
    }
    cbr_23_checksum_zero([0, b[4], b[5]], &a)
}

/// Validates either a correspondent (`30101...`) or settlement 20-digit Russian bank account
/// against a 9-digit BIK via the official CBR algorithm.
#[must_use]
pub fn is_valid_cbr_account(bik: &str, account: &str) -> bool {
    if account.starts_with("30101") {
        is_valid_correspondent_account(bik, account)
    } else {
        is_valid_settlement_account(bik, account)
    }
}

/// Validates a MIR, Visa, or Mastercard payment card number with Luhn checksum.
/// Accepts optional spaces or hyphens between digit groups.
#[must_use]
pub fn validate_card_number(input: &str) -> Option<CardNetwork> {
    let digits = extract_digits_allowing(input, b" -")?;
    if all_same_digit(&digits) {
        return None;
    }
    let network = classify_card_bin(&digits)?;
    luhn_valid(&digits).then_some(network)
}

/// Returns true when a 20-digit string begins with a standard CBR balance account prefix
/// (used only when a bank account appears with explicit banking context and no paired BIK).
#[must_use]
pub fn has_cbr_account_prefix(account: &str) -> bool {
    if parse_exact_digits::<20>(account).is_none() {
        return false;
    }
    const PREFIXES: &[&str] = &[
        "40702", "40703", "40701", "40802", "40817", "40820", "40501", "40502", "40503", "40601",
        "40602", "40603", "30101", "30232", "40102", "40201", "40302", "42301", "03100", "03211",
    ];
    PREFIXES.iter().any(|prefix| account.starts_with(prefix))
}

fn cbr_23_checksum_zero(prefix: [u8; 3], account: &[u8; 20]) -> bool {
    let mut sum = 0u32;
    for (&digit, &weight) in prefix
        .iter()
        .chain(account.iter())
        .zip(CBR_WEIGHTS_CYCLE.iter().cycle())
    {
        sum += (u32::from(digit) * u32::from(weight)) % 10;
    }
    sum.is_multiple_of(10)
}

fn classify_card_bin(digits: &[u8]) -> Option<CardNetwork> {
    let len = digits.len();
    let (Some(&d0), Some(&d1), Some(&d2), Some(&d3)) =
        (digits.first(), digits.get(1), digits.get(2), digits.get(3))
    else {
        return None;
    };
    let bin4 = u16::from(d0) * 1000 + u16::from(d1) * 100 + u16::from(d2) * 10 + u16::from(d3);
    let bin2 = u16::from(d0) * 10 + u16::from(d1);

    if (2200..=2204).contains(&bin4) && (16..=19).contains(&len) {
        return Some(CardNetwork::Mir);
    }
    if d0 == 4 && (len == 16 || len == 19) {
        return Some(CardNetwork::Visa);
    }
    if len == 16 && ((51..=55).contains(&bin2) || (2221..=2720).contains(&bin4)) {
        return Some(CardNetwork::Mastercard);
    }
    None
}
