//! Complete RFC 5280 Appendix A.1 `ORAddress` (X.400) validator including all 23 typed extension attributes.

use super::der::{
    crypto_error, expect_tag, is_numeric_byte, is_printable_byte, read_der_tlv,
    validate_non_negative_integer, validate_set_ordering,
};
use super::t61::validate_t61_range;
use crate::ProxyError;

fn validate_printable_range(bytes: &[u8], min: usize, max: usize) -> Result<(), ProxyError> {
    if !(min..=max).contains(&bytes.len()) || !bytes.iter().all(|&b| is_printable_byte(b)) {
        return Err(crypto_error());
    }
    Ok(())
}

fn validate_numeric_range(bytes: &[u8], min: usize, max: usize) -> Result<(), ProxyError> {
    if !(min..=max).contains(&bytes.len()) || !bytes.iter().all(|&b| is_numeric_byte(b)) {
        return Err(crypto_error());
    }
    Ok(())
}

fn decode_u32_non_neg(bytes: &[u8]) -> Result<u32, ProxyError> {
    validate_non_negative_integer(bytes)?;
    bytes
        .iter()
        .try_fold(0u32, |acc, &b| acc.checked_mul(256)?.checked_add(u32::from(b)))
        .ok_or_else(crypto_error)
}

fn validate_x400_domain_choice(
    input: &[u8],
    num_min: usize,
    num_max: usize,
    prn_min: usize,
    prn_max: usize,
) -> Result<(), ProxyError> {
    let (tag, val, tail) = read_der_tlv(input).ok_or_else(crypto_error)?;
    if !tail.is_empty() || tag.high.is_some() {
        return Err(crypto_error());
    }
    match tag.first {
        0x12 => validate_numeric_range(val, num_min, num_max),
        0x13 => validate_printable_range(val, prn_min, prn_max),
        _ => Err(crypto_error()),
    }
}

fn validate_personal_name(mut bytes: &[u8], teletex: bool) -> Result<(), ProxyError> {
    let check = |v: &[u8], max: usize| {
        if teletex {
            validate_t61_range(v, 1, max)
        } else {
            validate_printable_range(v, 1, max)
        }
    };
    let (surname, rest) = expect_tag(bytes, 0x80).ok_or_else(crypto_error)?;
    check(surname, 40)?;
    bytes = rest;
    for (tag, max_len) in [(0x81u8, 16usize), (0x82, 5), (0x83, 3)] {
        if let Some((val, next)) = expect_tag(bytes, tag) {
            check(val, max_len)?;
            bytes = next;
        }
    }
    bytes.is_empty().then_some(()).ok_or_else(crypto_error)
}

fn validate_string_seq(mut seq: &[u8], expected_tag: u8, max_items: usize, max_len: usize) -> Result<(), ProxyError> {
    let mut count: usize = 0;
    while !seq.is_empty() {
        let (item, rest) = expect_tag(seq, expected_tag).ok_or_else(crypto_error)?;
        if expected_tag == 0x13 {
            validate_printable_range(item, 1, max_len)?;
        } else {
            validate_t61_range(item, 1, max_len)?;
        }
        count += 1;
        seq = rest;
    }
    (1..=max_items).contains(&count).then_some(()).ok_or_else(crypto_error)
}

fn validate_dda_seq(mut dda: &[u8], str_tag: u8) -> Result<(), ProxyError> {
    let mut count: usize = 0;
    while !dda.is_empty() {
        let (attr, tail_dda) = expect_tag(dda, 0x30).ok_or_else(crypto_error)?;
        let (attr_type, after_type) = expect_tag(attr, str_tag).ok_or_else(crypto_error)?;
        let (attr_val, attr_tail) = expect_tag(after_type, str_tag).ok_or_else(crypto_error)?;
        if !attr_tail.is_empty() {
            return Err(crypto_error());
        }
        if str_tag == 0x13 {
            validate_printable_range(attr_type, 1, 8)?;
            validate_printable_range(attr_val, 1, 128)?;
        } else {
            validate_t61_range(attr_type, 1, 8)?;
            validate_t61_range(attr_val, 1, 128)?;
        }
        count += 1;
        dda = tail_dda;
    }
    (1..=4).contains(&count).then_some(()).ok_or_else(crypto_error)
}

fn validate_pds_parameter(mut set_bytes: &[u8]) -> Result<(), ProxyError> {
    if let Some((prn, next)) = expect_tag(set_bytes, 0x13) {
        validate_printable_range(prn, 1, 30)?;
        set_bytes = next;
    }
    if let Some((t61, next)) = expect_tag(set_bytes, 0x14) {
        validate_t61_range(t61, 1, 30)?;
        set_bytes = next;
    }
    set_bytes.is_empty().then_some(()).ok_or_else(crypto_error)
}

fn validate_unformatted_postal(mut set_bytes: &[u8]) -> Result<(), ProxyError> {
    // DER SET canonical tag order: Universal 16 (SEQUENCE 0x30) precedes Universal 20 (TeletexString 0x14).
    if let Some((lines, next)) = expect_tag(set_bytes, 0x30) {
        validate_string_seq(lines, 0x13, 6, 30)?;
        set_bytes = next;
    }
    if let Some((t61, next)) = expect_tag(set_bytes, 0x14) {
        validate_t61_range(t61, 1, 180)?;
        set_bytes = next;
    }
    set_bytes.is_empty().then_some(()).ok_or_else(crypto_error)
}

fn validate_extended_network_address(val: &[u8]) -> Result<(), ProxyError> {
    if let Some((e163, tail)) = expect_tag(val, 0x30) {
        if !tail.is_empty() {
            return Err(crypto_error());
        }
        let (num, mut rest) = expect_tag(e163, 0x80).ok_or_else(crypto_error)?;
        validate_numeric_range(num, 1, 15)?;
        if let Some((sub, next)) = expect_tag(rest, 0x81) {
            validate_numeric_range(sub, 1, 40)?;
            rest = next;
        }
        return rest.is_empty().then_some(()).ok_or_else(crypto_error);
    }
    let (mut psap, tail) = expect_tag(val, 0xa0).ok_or_else(crypto_error)?;
    if !tail.is_empty() {
        return Err(crypto_error());
    }
    for opt_tag in [0xa0u8, 0xa1, 0xa2] {
        if let Some((wrap, next)) = expect_tag(psap, opt_tag) {
            let (_, w_tail) = expect_tag(wrap, 0x04).ok_or_else(crypto_error)?;
            if !w_tail.is_empty() {
                return Err(crypto_error());
            }
            psap = next;
        }
    }
    let (naddrs_wrap, psap_tail) = expect_tag(psap, 0xa3).ok_or_else(crypto_error)?;
    let (naddrs, wrap_tail) = expect_tag(naddrs_wrap, 0x31).ok_or_else(crypto_error)?;
    if !psap_tail.is_empty() || !wrap_tail.is_empty() || naddrs.is_empty() {
        return Err(crypto_error());
    }
    validate_set_ordering(naddrs)?;
    let mut cur = naddrs;
    while !cur.is_empty() {
        let (_, rest) = expect_tag(cur, 0x04).ok_or_else(crypto_error)?;
        cur = rest;
    }
    Ok(())
}

fn validate_extension_attribute_value(attr_type: u32, ext_val: &[u8]) -> Result<(), ProxyError> {
    let (_, _, inner_tail) = read_der_tlv(ext_val).ok_or_else(crypto_error)?;
    if !inner_tail.is_empty() {
        return Err(crypto_error());
    }
    match attr_type {
        1 => {
            let (s, _) = expect_tag(ext_val, 0x13).ok_or_else(crypto_error)?;
            validate_printable_range(s, 1, 64)
        }
        2 | 3 => {
            let (s, _) = expect_tag(ext_val, 0x14).ok_or_else(crypto_error)?;
            validate_t61_range(s, 1, 64)
        }
        4 => {
            let (s, _) = expect_tag(ext_val, 0x31).ok_or_else(crypto_error)?;
            validate_personal_name(s, true)
        }
        5 => {
            let (s, _) = expect_tag(ext_val, 0x30).ok_or_else(crypto_error)?;
            validate_string_seq(s, 0x14, 4, 32)
        }
        6 => {
            let (s, _) = expect_tag(ext_val, 0x30).ok_or_else(crypto_error)?;
            validate_dda_seq(s, 0x14)
        }
        7 => {
            let (s, _) = expect_tag(ext_val, 0x13).ok_or_else(crypto_error)?;
            validate_printable_range(s, 1, 16)
        }
        8 => validate_x400_domain_choice(ext_val, 3, 3, 2, 2),
        9 => validate_x400_domain_choice(ext_val, 1, 16, 1, 16),
        10..=15 | 17..=21 => {
            let (s, _) = expect_tag(ext_val, 0x31).ok_or_else(crypto_error)?;
            validate_pds_parameter(s)
        }
        16 => {
            let (s, _) = expect_tag(ext_val, 0x31).ok_or_else(crypto_error)?;
            validate_unformatted_postal(s)
        }
        22 => validate_extended_network_address(ext_val),
        23 => {
            let (int_bytes, _) = expect_tag(ext_val, 0x02).ok_or_else(crypto_error)?;
            let term = decode_u32_non_neg(int_bytes)?;
            (term <= 256).then_some(()).ok_or_else(crypto_error)
        }
        _ => Ok(()),
    }
}

fn validate_builtin_standard_attrs(mut seq: &[u8]) -> Result<(), ProxyError> {
    if let Some((country, next)) = expect_tag(seq, 0x61) {
        validate_x400_domain_choice(country, 3, 3, 2, 2)?;
        seq = next;
    }
    if let Some((admd, next)) = expect_tag(seq, 0x62) {
        validate_x400_domain_choice(admd, 0, 16, 0, 16)?;
        seq = next;
    }
    if let Some((net, next)) = expect_tag(seq, 0x80) {
        validate_numeric_range(net, 1, 16)?;
        seq = next;
    }
    if let Some((term, next)) = expect_tag(seq, 0x81) {
        validate_printable_range(term, 1, 24)?;
        seq = next;
    }
    if let Some((prmd, next)) = expect_tag(seq, 0xa2) {
        validate_x400_domain_choice(prmd, 1, 16, 1, 16)?;
        seq = next;
    }
    if let Some((org, next)) = expect_tag(seq, 0x83) {
        validate_printable_range(org, 1, 64)?;
        seq = next;
    }
    if let Some((num_uid, next)) = expect_tag(seq, 0x84) {
        validate_numeric_range(num_uid, 1, 32)?;
        seq = next;
    }
    if let Some((personal, next)) = expect_tag(seq, 0xa5) {
        validate_personal_name(personal, false)?;
        seq = next;
    }
    if let Some((ous, next)) = expect_tag(seq, 0xa6) {
        validate_string_seq(ous, 0x13, 4, 32)?;
        seq = next;
    }
    seq.is_empty().then_some(()).ok_or_else(crypto_error)
}

/// Strictly validate an RFC 5280 Appendix A.1 X.400 `ORAddress` (`[3]` IMPLICIT `SEQUENCE`).
pub(crate) fn validate_or_address(input: &[u8]) -> Result<(), ProxyError> {
    let (std_attrs, mut rest) = expect_tag(input, 0x30).ok_or_else(crypto_error)?;
    validate_builtin_standard_attrs(std_attrs)?;
    if let Some((dda, next)) = expect_tag(rest, 0x30) {
        validate_dda_seq(dda, 0x13)?;
        rest = next;
    }
    if let Some((mut exts, next)) = expect_tag(rest, 0x31) {
        validate_set_ordering(exts)?;
        let mut count: usize = 0;
        while !exts.is_empty() {
            let (ext, tail_exts) = expect_tag(exts, 0x30).ok_or_else(crypto_error)?;
            let (ext_type, after_type) = expect_tag(ext, 0x80).ok_or_else(crypto_error)?;
            let attr_type = decode_u32_non_neg(ext_type)?;
            if attr_type > 256 {
                return Err(crypto_error());
            }
            let (ext_val, ext_tail) = expect_tag(after_type, 0xa1).ok_or_else(crypto_error)?;
            if !ext_tail.is_empty() {
                return Err(crypto_error());
            }
            validate_extension_attribute_value(attr_type, ext_val)?;
            count += 1;
            exts = tail_exts;
        }
        if count == 0 || count > 256 {
            return Err(crypto_error());
        }
        rest = next;
    }
    rest.is_empty().then_some(()).ok_or_else(crypto_error)
}
