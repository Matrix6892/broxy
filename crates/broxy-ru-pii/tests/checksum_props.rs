//! Unit & property-based tests (100% synthetic data) for official RF checksum algorithms:
//! INN-10, INN-12, SNILS (including <= 001-001-998 & mod 101 == 100 -> 00), OGRN-13,
//! OGRNIP-15, BIK + CBR 20-digit r/s & k/s, MIR/Visa/Mastercard Luhn, OMS ENP, KPP.

use broxy_ru_pii::domain::checksum::personal::compute_snils_check;
use broxy_ru_pii::domain::checksum::tax::{compute_inn_10_check, compute_inn_12_checks};
use broxy_ru_pii::{
    CardNetwork, SnilsCheck, is_valid_bik, is_valid_cbr_account, is_valid_correspondent_account,
    is_valid_inn, is_valid_inn_10, is_valid_inn_12, is_valid_kpp, is_valid_ogrn, is_valid_ogrnip,
    is_valid_oms_enp, is_valid_settlement_account, is_valid_snils, validate_card_number,
    validate_snils,
};
use proptest::prelude::*;
use proptest::test_runner::TestCaseResult;

fn digits_to_string(digits: &[u8]) -> String {
    digits.iter().map(|&d| char::from(b'0' + d)).collect()
}

fn flip_digit(s: &str, idx: usize, delta: u8) -> Result<String, TestCaseError> {
    let mut bytes = s.as_bytes().to_vec();
    let digit = bytes
        .get_mut(idx)
        .filter(|n| n.is_ascii_digit())
        .ok_or_else(|| TestCaseError::fail("expected a decimal digit"))?;
    *digit = b'0' + ((*digit - b'0' + delta % 10) % 10);
    Ok(String::from_utf8(bytes)?)
}

fn make_luhn_digit(prefix: &[u8]) -> Result<u8, TestCaseError> {
    let mut sum = 0u32;
    for (i, &d) in prefix.iter().rev().enumerate() {
        let term = if i % 2 == 0 {
            let doubled = u32::from(d) * 2;
            if doubled > 9 { doubled - 9 } else { doubled }
        } else {
            u32::from(d)
        };
        sum += term;
    }
    Ok(u8::try_from((10 - (sum % 10)) % 10)?)
}

fn make_cbr_valid_account(
    bik: [u8; 9],
    mut acc: [u8; 20],
    is_correspondent: bool,
) -> Result<[u8; 20], TestCaseError> {
    if is_correspondent {
        acc[0] = 3;
        acc[1] = 0;
        acc[2] = 1;
        acc[3] = 0;
        acc[4] = 1;
    } else if acc[0..5] == [3, 0, 1, 0, 1] {
        acc[0] = 4;
    }
    // Control key sits at account index 8 (overall index 11 in 23-digit sequence, weight = 3).
    // Since 3 * 7 = 21 == 1 (mod 10), setting acc[8] = (7 * (10 - sum_without_key % 10)) % 10
    // guarantees sum % 10 == 0!
    acc[8] = 0;
    let prefix = if is_correspondent {
        [0, bik[4], bik[5]]
    } else {
        [bik[6], bik[7], bik[8]]
    };
    let weights = [7u32, 1, 3];
    let mut sum = 0u32;
    for (&d, weight) in prefix
        .iter()
        .chain(acc.iter())
        .zip(weights.into_iter().cycle())
    {
        sum += (u32::from(d) * weight) % 10;
    }
    // Check digit weight at idx = 3 + 8 = 11 -> 11 % 3 = 2 -> weight = 3.
    // We need (sum + 3 * k) % 10 == 0 => k = ((10 - sum % 10) * 7) % 10 (mod inverse of 3 mod 10 is 7).
    let needed = (10 - (sum % 10)) % 10;
    acc[8] = u8::try_from((needed * 7) % 10)?;
    Ok(acc)
}

#[test]
fn digit_fixture_requires_an_ascii_digit_at_the_offset() -> TestCaseResult {
    assert_eq!(flip_digit("190", 1, 1)?, "100");
    assert!(flip_digit("190", 3, 1).is_err());
    assert!(flip_digit("1-", 1, 1).is_err());
    Ok(())
}

#[test]
fn snils_edge_cases_legacy_range_and_mod_101_equals_100() {
    // Legacy threshold boundary: 001-001-998 -> LegacyRangeUnchecked; 001-001-999 -> checked!
    assert_eq!(
        validate_snils("001-001-998 00"),
        SnilsCheck::LegacyRangeUnchecked
    );
    assert_eq!(
        validate_snils("001-001-998 99"),
        SnilsCheck::LegacyRangeUnchecked
    );
    assert!(!is_valid_snils("001-001-998 99", false));
    assert!(is_valid_snils("001-001-998 99", true));

    // All-zero SNILS is always invalid even though <= 001-001-998.
    assert_eq!(validate_snils("000-000-000 00"), SnilsCheck::Invalid);

    // 001-001-999: weighted sum = 1*7 + 1*4 + 9*3 + 9*2 + 9*1 = 7+4+27+18+9 = 65 -> check 65.
    assert_eq!(validate_snils("001-001-999 65"), SnilsCheck::ValidChecksum);
    assert_eq!(validate_snils("001-001-999 64"), SnilsCheck::Invalid);

    // Exact sum == 100 -> check must be 00!
    // Body [5, 5, 0, 1, 1, 0, 1, 0, 1]: 5*9+5*8+0+1*6+1*5+0+1*3+0+1*1 = 45+40+6+5+3+1 = 100!
    assert_eq!(compute_snils_check(&[5, 5, 0, 1, 1, 0, 1, 0, 1]), 0);
    assert_eq!(validate_snils("550-110-101 00"), SnilsCheck::ValidChecksum);
    assert_eq!(validate_snils("550-110-101 99"), SnilsCheck::Invalid);

    // Exact sum == 101 -> check must be 00!
    // Body [5, 5, 0, 1, 1, 0, 1, 0, 2]: sum = 101!
    assert_eq!(compute_snils_check(&[5, 5, 0, 1, 1, 0, 1, 0, 2]), 0);
    assert_eq!(validate_snils("550-110-102 00"), SnilsCheck::ValidChecksum);

    // Exact sum == 201 (201 % 101 == 100 -> must fold to 00)!
    // 9*9 + 9*8 + 5*7 + 1*6 + 1*5 + 0*4 + 0*3 + 1*2 + 0*1 = 81+72+35+6+5+2 = 201!
    assert_eq!(compute_snils_check(&[9, 9, 5, 1, 1, 0, 0, 1, 0]), 0);
    assert_eq!(validate_snils("995-110-010 00"), SnilsCheck::ValidChecksum);
    assert_eq!(validate_snils("995-110-010 01"), SnilsCheck::Invalid);
}

#[test]
fn synthetic_tax_and_kpp_boundary_cases() -> TestCaseResult {
    // Synthetic valid INN-10: 7712345671
    assert!(is_valid_inn_10("7712345671"));
    assert!(is_valid_inn("7712345671"));
    assert!(!is_valid_inn_10("7712345672"));
    assert!(!is_valid_inn_10("0012345675")); // region 00 rejected
    assert!(!is_valid_inn_10("0000000000"));

    // Synthetic valid INN-12: prefix 7701234567 -> compute check digits
    let (c11, c12) = compute_inn_12_checks(&[7, 7, 0, 1, 2, 3, 4, 5, 6, 7]);
    let inn12 = format!("7701234567{c11}{c12}");
    assert!(is_valid_inn_12(&inn12));
    assert!(is_valid_inn(&inn12));
    assert!(!is_valid_inn_12(&flip_digit(&inn12, 11, 1)?));
    assert!(!is_valid_inn_12(&flip_digit(&inn12, 10, 1)?));

    // Synthetic KPP: Russian & foreign reason codes
    assert!(is_valid_kpp("770701001"));
    assert!(is_valid_kpp("7707AZ001"));
    assert!(!is_valid_kpp("000701001")); // region 00
    assert!(!is_valid_kpp("770700001")); // reason 00
    assert!(!is_valid_kpp("770701000")); // seq 000
    assert!(!is_valid_kpp("77070100")); // too short
    Ok(())
}

#[test]
fn synthetic_bik_cbr_accounts_and_cards() -> TestCaseResult {
    // Synthetic BIK: 044525999 (04 + region 45 + bank 999)
    let bik = [0, 4, 4, 5, 2, 5, 9, 9, 9];
    let bik_str = digits_to_string(&bik);
    assert!(is_valid_bik(&bik_str));
    assert!(!is_valid_bik("054525999")); // not 04
    assert!(!is_valid_bik("040025999")); // region 00
    assert!(!is_valid_bik("044525010")); // invalid participant 003..=049

    let rs_digits = make_cbr_valid_account(
        bik,
        [4, 0, 7, 0, 2, 8, 1, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7],
        false,
    )?;
    let rs = digits_to_string(&rs_digits);
    assert!(is_valid_settlement_account(&bik_str, &rs));
    assert!(is_valid_cbr_account(&bik_str, &rs));
    assert!(!is_valid_settlement_account(
        &bik_str,
        &flip_digit(&rs, 19, 1)?
    ));

    let ks_digits = make_cbr_valid_account(
        bik,
        [3, 0, 1, 0, 1, 8, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 9, 9],
        true,
    )?;
    let ks = digits_to_string(&ks_digits);
    assert!(is_valid_correspondent_account(&bik_str, &ks));
    assert!(is_valid_cbr_account(&bik_str, &ks));
    assert!(!is_valid_correspondent_account(
        &bik_str,
        &flip_digit(&ks, 19, 1)?
    ));

    // Synthetic MIR card (2200...), Visa (4...), Mastercard (52... & 2221...)
    let mir_prefix = [2, 2, 0, 0, 7, 0, 0, 1, 1, 2, 3, 4, 5, 6, 7];
    let mir = format!(
        "{} {} {} {}{}",
        digits_to_string(&mir_prefix[..4]),
        digits_to_string(&mir_prefix[4..8]),
        digits_to_string(&mir_prefix[8..12]),
        digits_to_string(&mir_prefix[12..15]),
        make_luhn_digit(&mir_prefix)?
    );
    assert_eq!(validate_card_number(&mir), Some(CardNetwork::Mir));
    assert_eq!(
        validate_card_number(&flip_digit(&mir, mir.len() - 1, 1)?),
        None
    );

    let visa_prefix = [4, 2, 7, 6, 3, 8, 0, 0, 1, 1, 2, 2, 3, 3, 4];
    let visa = format!(
        "{}{}",
        digits_to_string(&visa_prefix),
        make_luhn_digit(&visa_prefix)?
    );
    assert_eq!(validate_card_number(&visa), Some(CardNetwork::Visa));

    let mc_prefix = [5, 2, 1, 3, 2, 4, 0, 0, 5, 5, 6, 6, 7, 7, 8];
    let mc = format!(
        "{}{}",
        digits_to_string(&mc_prefix),
        make_luhn_digit(&mc_prefix)?
    );
    assert_eq!(validate_card_number(&mc), Some(CardNetwork::Mastercard));

    // Synthetic OMS ENP (16-digit Luhn)
    let oms_prefix = [7, 7, 5, 4, 3, 2, 1, 0, 9, 8, 7, 6, 5, 4, 3];
    let oms = format!(
        "{}{}",
        digits_to_string(&oms_prefix),
        make_luhn_digit(&oms_prefix)?
    );
    assert!(is_valid_oms_enp(&oms));
    assert!(!is_valid_oms_enp(&flip_digit(&oms, 15, 1)?));
    Ok(())
}

proptest! {
    #[test]
    fn prop_inn_10_valid_and_single_check_flip_rejected(
        region in 1u8..=99,
        rest in proptest::array::uniform7(0u8..=9),
        delta in 1u8..=9,
    ) {
        let prefix = [
            region / 10, region % 10,
            rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6],
        ];
        let check = compute_inn_10_check(&prefix);
        let mut full = [0u8; 10];
        full[..9].copy_from_slice(&prefix);
        full[9] = check;
        prop_assume!(!full.iter().all(|&d| d == full[0]));
        let s = digits_to_string(&full);
        prop_assert!(is_valid_inn_10(&s));
        prop_assert!(!is_valid_inn_10(&flip_digit(&s, 9, delta)?));
    }

    #[test]
    fn prop_inn_12_valid_and_check_flips_rejected(
        region in 1u8..=99,
        rest in proptest::array::uniform8(0u8..=9),
        delta in 1u8..=9,
    ) {
        let prefix = [
            region / 10, region % 10,
            rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7],
        ];
        let (c11, c12) = compute_inn_12_checks(&prefix);
        let mut full = [0u8; 12];
        full[..10].copy_from_slice(&prefix);
        full[10] = c11;
        full[11] = c12;
        prop_assume!(!full.iter().all(|&d| d == full[0]));
        let s = digits_to_string(&full);
        prop_assert!(is_valid_inn_12(&s));
        prop_assert!(!is_valid_inn_12(&flip_digit(&s, 10, delta)?));
        prop_assert!(!is_valid_inn_12(&flip_digit(&s, 11, delta)?));
    }

    #[test]
    fn prop_snils_above_legacy_threshold_detects_any_checksum_corruption(
        num in 1_001_999u32..=999_999_999u32,
        bad_offset in 1u32..=99u32,
    ) {
        let body_str = format!("{num:09}");
        let body: Vec<u8> = body_str.bytes().map(|b| b - b'0').collect();
        let check = compute_snils_check(&body);
        let formatted = format!(
            "{}-{}-{} {:02}",
            &body_str[0..3], &body_str[3..6], &body_str[6..9], check
        );
        prop_assert_eq!(validate_snils(&formatted), SnilsCheck::ValidChecksum);

        let wrong_check = (check + bad_offset) % 100;
        let bad_formatted = format!(
            "{}-{}-{} {:02}",
            &body_str[0..3], &body_str[3..6], &body_str[6..9], wrong_check
        );
        prop_assert_eq!(validate_snils(&bad_formatted), SnilsCheck::Invalid);
    }

    #[test]
    fn prop_ogrn_and_ogrnip_detect_check_digit_corruption(
        lead_org in prop_oneof![Just(1u8), Just(5u8)],
        year in 0u8..=99,
        region in 1u8..=99,
        tail7 in 0u64..10_000_000,
        tail9 in 0u64..1_000_000_000,
        delta in 1u8..=9,
    ) {
        let n12 = u64::from(lead_org) * 100_000_000_000
            + u64::from(year) * 1_000_000_000
            + u64::from(region) * 10_000_000
            + tail7;
        let c_org = (n12 % 11) % 10;
        let ogrn = format!("{n12:012}{c_org}");
        prop_assert!(is_valid_ogrn(&ogrn));
        prop_assert!(!is_valid_ogrn(&flip_digit(&ogrn, 12, delta)?));

        let n14 = 3u64 * 10_000_000_000_000
            + u64::from(year) * 100_000_000_000
            + u64::from(region) * 1_000_000_000
            + tail9;
        let c_ip = (n14 % 13) % 10;
        let ogrnip = format!("{n14:014}{c_ip}");
        prop_assert!(is_valid_ogrnip(&ogrnip));
        prop_assert!(!is_valid_ogrnip(&flip_digit(&ogrnip, 14, delta)?));
    }

    #[test]
    fn prop_cbr_settlement_and_correspondent_accounts_detect_single_digit_error(
        region in 1u8..=99,
        rkts in 0u8..=99,
        participant in 50u16..=999,
        acc_raw in proptest::array::uniform20(0u8..=9),
        corrupt_pos in 0usize..20,
        delta in 1u8..=9,
    ) {
        let bik = [
            0, 4,
            region / 10, region % 10,
            rkts / 10, rkts % 10,
            u8::try_from(participant / 100)?,
            u8::try_from((participant / 10) % 10)?,
            u8::try_from(participant % 10)?,
        ];
        let bik_str = digits_to_string(&bik);

        let rs_digits = make_cbr_valid_account(bik, acc_raw, false)?;
        prop_assume!(!rs_digits.iter().all(|&d| d == rs_digits[0]));
        let rs = digits_to_string(&rs_digits);
        prop_assert!(is_valid_settlement_account(&bik_str, &rs));
        prop_assert!(!is_valid_settlement_account(&bik_str, &flip_digit(&rs, corrupt_pos, delta)?));

        let ks_digits = make_cbr_valid_account(bik, acc_raw, true)?;
        let ks = digits_to_string(&ks_digits);
        prop_assert!(is_valid_correspondent_account(&bik_str, &ks));
        prop_assert!(!is_valid_correspondent_account(&bik_str, &flip_digit(&ks, corrupt_pos, delta)?));
    }

    #[test]
    fn prop_mir_cards_always_validate_and_reject_any_single_digit_flip(
        bin_suffix in 0u8..=4,
        middle in proptest::array::uniform11(0u8..=9),
        corrupt_pos in 0usize..16,
        delta in 1u8..=9,
    ) {
        let mut prefix = [0u8; 15];
        prefix[0] = 2;
        prefix[1] = 2;
        prefix[2] = 0;
        prefix[3] = bin_suffix;
        prefix[4..15].copy_from_slice(&middle);
        let check = make_luhn_digit(&prefix)?;
        let card = format!("{}{check}", digits_to_string(&prefix));
        prop_assert_eq!(validate_card_number(&card), Some(CardNetwork::Mir));
        prop_assert_eq!(validate_card_number(&flip_digit(&card, corrupt_pos, delta)?), None);
    }
}
