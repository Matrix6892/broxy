//! Complete RFC 5280 §§4.2.1.6 & 4.2.1.10 `GeneralName` validation for `NameConstraints`.

use super::der::{crypto_error, expect_tag, is_printable_byte, read_der_tlv, validate_name, validate_oid};
use super::mitm::valid_dns;
use super::t61::decode_t61_string;
use super::x400::validate_or_address;
use crate::ProxyError;
use core::net::{Ipv4Addr, Ipv6Addr};

fn is_rfc5322_atext(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'/' | b'=' | b'?'
                | b'^' | b'_' | b'`' | b'{' | b'|' | b'}' | b'~'
        )
}

/// RFC 5321 §4.1.2 `Quoted-string = DQUOTE *QcontentSMTP DQUOTE` (empty `""` allowed).
fn is_quoted_local_part(local: &str) -> bool {
    let Some(inner) = local.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return false;
    };
    let mut escaped = false;
    for b in inner.bytes() {
        if escaped {
            if !(0x20..=0x7e).contains(&b) {
                return false;
            }
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' || !(0x20..=0x7e).contains(&b) {
            return false;
        }
    }
    !escaped
}

/// RFC 5321 §4.1.3 `IPv4-address-literal = Snum 3("." Snum); Snum = 1*3DIGIT` (0..=255, leading zeros allowed).
fn valid_smtp_ipv4(lit: &str) -> bool {
    let mut count: usize = 0;
    for part in lit.split('.') {
        if !(1..=3).contains(&part.len())
            || !part.bytes().all(|b| b.is_ascii_digit())
            || part.parse::<u8>().is_err()
        {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn valid_mailbox_domain(domain: &str) -> bool {
    if let Some(lit) = domain.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if valid_smtp_ipv4(lit) {
            return true;
        }
        if let Some((tag, addr)) = lit.split_once(':') {
            return tag.eq_ignore_ascii_case("IPv6") && addr.parse::<Ipv6Addr>().is_ok();
        }
        return false;
    }
    !domain.starts_with('.') && valid_dns(domain)
}

fn validate_rfc822_constraint(val: &[u8]) -> Result<(), ProxyError> {
    let text = core::str::from_utf8(val).map_err(|_| crypto_error())?;
    if text.is_empty() || !text.is_ascii() {
        return Err(crypto_error());
    }
    if let Some((local, domain)) = text.rsplit_once('@') {
        let dot_atom = !local.is_empty()
            && local
                .split('.')
                .all(|atom| !atom.is_empty() && atom.bytes().all(is_rfc5322_atext));
        let local_ok = local.len() <= 64 && (dot_atom || is_quoted_local_part(local));
        if !local_ok || !valid_mailbox_domain(domain) {
            return Err(crypto_error());
        }
    } else if !valid_dns(text.strip_prefix('.').unwrap_or(text)) {
        return Err(crypto_error());
    }
    Ok(())
}

/// RFC 5280 §4.2.1.10 URI constraint: FQDN host or `.domain` (rejects IPv4 literals & numeric TLDs).
fn validate_uri_constraint(val: &[u8]) -> Result<(), ProxyError> {
    let text = core::str::from_utf8(val).map_err(|_| crypto_error())?;
    let host = text.strip_prefix('.').unwrap_or(text);
    let numeric_tld = host
        .rsplit('.')
        .next()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()));
    if text.is_empty()
        || !text.is_ascii()
        || !valid_dns(host)
        || host.parse::<Ipv4Addr>().is_ok()
        || numeric_tld
    {
        return Err(crypto_error());
    }
    Ok(())
}

fn validate_ip_constraint(val: &[u8]) -> Result<(), ProxyError> {
    if val.len() != 8 && val.len() != 32 {
        return Err(crypto_error());
    }
    let (_, mask) = val.split_at_checked(val.len() / 2).ok_or_else(crypto_error)?;
    let mut seen_zero = false;
    for &b in mask {
        if seen_zero {
            if b != 0 {
                return Err(crypto_error());
            }
        } else if b.leading_ones() + b.trailing_zeros() != 8 {
            return Err(crypto_error());
        } else if b != 0xff {
            seen_zero = true;
        }
    }
    Ok(())
}

/// OpenSSL `ASN1_STRING_canon` canonicalization (ASCII whitespace collapse + ASCII case-fold; non-ASCII verbatim).
pub(crate) fn prepare_openssl_canon(s: &str) -> String {
    let mut mapped = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r') {
            mapped.push(' ');
        } else {
            mapped.push(ch.to_ascii_lowercase());
        }
    }
    mapped.split(' ').filter(|p| !p.is_empty()).collect::<Vec<_>>().join(" ")
}

const CN_OID: &[u8] = &[85, 4, 3];

/// Three-valued RFC 4518 §2 / X.501 matching outcome so `Undefined` preparation failures
/// never collapse into `NoMatch` and clear an `excludedSubtrees` constraint.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DnMatch {
    Match,
    NoMatch,
    Undefined,
}

impl DnMatch {
    pub(crate) fn is_match(self) -> bool {
        match self {
            Self::Match => true,
            Self::NoMatch | Self::Undefined => false,
        }
    }

    pub(crate) fn is_clear(self) -> bool {
        match self {
            Self::NoMatch => true,
            Self::Match | Self::Undefined => false,
        }
    }
}

/// Extract `(asn1_tag, raw_value_bytes)` if `subtree_name` is a 1-RDN, 1-AVA `CN=...` name.
/// A high-tag CN value is mapped to `(0x00, &[])` so decoders yield `DnMatch::Undefined`.
pub(crate) fn single_rdn_cn_parts(subtree_name: &[u8]) -> Option<(u8, &[u8])> {
    let (rdn, rest_name) = expect_tag(subtree_name, 0x31)?;
    let (ava, rest_rdn) = expect_tag(rdn, 0x30)?;
    let (oid, val_tlv) = expect_tag(ava, 0x06)?;
    let (tag, val, tail) = read_der_tlv(val_tlv)?;
    if !rest_name.is_empty() || !rest_rdn.is_empty() || oid != CN_OID || !tail.is_empty() {
        return None;
    }
    Some(if tag.high.is_some() { (0x00, &[]) } else { (tag.first, val) })
}

/// Decode a CN attribute value using OpenSSL 3.5.3 `ASN1_STRING_to_UTF8` semantics:
/// `TeletexString` (0x14) bytes are mapped verbatim as Latin-1 (preserving CSI/ESC octets)
/// after validating T.61 syntax; other string types match `decode_dn_string`.
pub(crate) fn decode_openssl_cn(tag: u8, val: &[u8]) -> Option<String> {
    if tag == 0x14 {
        decode_t61_string(val)?;
        Some(val.iter().map(|&b| char::from(b)).collect())
    } else {
        decode_dn_string(tag, val)
    }
}

fn eval_dn_cn(subtree_name: &[u8], leaf_cn: &str, require_both: bool) -> DnMatch {
    if subtree_name.is_empty() {
        return DnMatch::Match;
    }
    let Some((tag, val)) = single_rdn_cn_parts(subtree_name) else {
        return DnMatch::NoMatch;
    };
    let (Some(ossl), Some(rfc_raw), Some(leaf_rfc)) = (
        decode_openssl_cn(tag, val),
        decode_dn_string(tag, val),
        super::rfc4518::prepare_rfc4518(leaf_cn),
    ) else {
        return DnMatch::Undefined;
    };
    let Some(sub_rfc) = super::rfc4518::prepare_rfc4518(&rfc_raw) else {
        return DnMatch::Undefined;
    };
    let ossl_eq = prepare_openssl_canon(&ossl) == prepare_openssl_canon(leaf_cn);
    let rfc_eq = sub_rfc == leaf_rfc;
    let matched = if require_both { ossl_eq && rfc_eq } else { ossl_eq || rfc_eq };
    if matched { DnMatch::Match } else { DnMatch::NoMatch }
}

/// Two-sided `permittedSubtrees` evaluation: `Match` requires BOTH OpenSSL `ASN1_STRING_canon`
/// AND scoped RFC 4518 agreement; prohibited/undecodable CNs yield `Undefined`.
pub(crate) fn dn_permitted_match(subtree_name: &[u8], leaf_cn: &str) -> DnMatch {
    eval_dn_cn(subtree_name, leaf_cn, true)
}

/// Two-sided `excludedSubtrees` evaluation: `Match` if EITHER OpenSSL or RFC 4518 matches,
/// `Undefined` if preparation/decoding fails (fail-closed in caller), `NoMatch` only when both clear.
pub(crate) fn dn_excluded_match(subtree_name: &[u8], leaf_cn: &str) -> DnMatch {
    eval_dn_cn(subtree_name, leaf_cn, false)
}

/// Decode an X.500 `DirectoryString` (or `IA5String`) attribute value into a Rust `String`.
pub(crate) fn decode_dn_string(tag: u8, val: &[u8]) -> Option<String> {
    match tag {
        0x0c | 0x13 | 0x16 => core::str::from_utf8(val).ok().map(str::to_owned),
        0x14 => decode_t61_string(val),
        0x1e if val.len().is_multiple_of(2) => val
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| {
                let code = u16::from_be_bytes(c);
                (!(0xd800..=0xdfff).contains(&code)).then(|| char::from_u32(u32::from(code)))?
            })
            .collect(),
        0x1c if val.len().is_multiple_of(4) => val
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&c| char::from_u32(u32::from_be_bytes(c)))
            .collect(),
        _ => None,
    }
}

/// Validate a single RFC 5280 §4.1.2.4 `DirectoryString` CHOICE TLV with no trailing bytes.
pub(crate) fn validate_directory_string(input: &[u8]) -> Result<(), ProxyError> {
    let (tag, val, tail) = read_der_tlv(input).ok_or_else(crypto_error)?;
    if !tail.is_empty() || tag.high.is_some() || val.is_empty() {
        return Err(crypto_error());
    }
    let ok = match tag.first {
        0x13 => val.iter().all(|&b| is_printable_byte(b)),
        0x14 => decode_t61_string(val).is_some_and(|s| !s.is_empty()),
        0x0c | 0x1c | 0x1e => decode_dn_string(tag.first, val).is_some(),
        _ => false,
    };
    ok.then_some(()).ok_or_else(crypto_error)
}

fn validate_edi_party_name(val: &[u8]) -> Result<(), ProxyError> {
    let rest = if let Some((assigner, next)) = expect_tag(val, 0xa0) {
        validate_directory_string(assigner)?;
        next
    } else {
        val
    };
    let (party, tail) = expect_tag(rest, 0xa1).ok_or_else(crypto_error)?;
    if !tail.is_empty() {
        return Err(crypto_error());
    }
    validate_directory_string(party)
}

/// Validate one RFC 5280 §4.2.1.6 / §4.2.1.10 `GeneralName` CHOICE TLV and return remaining bytes.
pub(crate) fn validate_general_name(input: &[u8]) -> Result<&[u8], ProxyError> {
    let (tag, val, after) = read_der_tlv(input).ok_or_else(crypto_error)?;
    if tag.high.is_some() {
        return Err(crypto_error());
    }
    match tag.first {
        0xa0 => {
            let (oid, rest) = expect_tag(val, 0x06).ok_or_else(crypto_error)?;
            validate_oid(oid)?;
            let (inner, tail) = expect_tag(rest, 0xa0).ok_or_else(crypto_error)?;
            let (_, _, inner_tail) = read_der_tlv(inner).ok_or_else(crypto_error)?;
            if !tail.is_empty() || !inner_tail.is_empty() {
                return Err(crypto_error());
            }
        }
        0x81 => validate_rfc822_constraint(val)?,
        0x82 => {
            let text = core::str::from_utf8(val).map_err(|_| crypto_error())?;
            if !text.is_empty() && !valid_dns(text.strip_prefix('.').unwrap_or(text)) {
                return Err(crypto_error());
            }
        }
        0xa3 => validate_or_address(val)?,
        0xa4 => {
            let (name, tail) = expect_tag(val, 0x30).ok_or_else(crypto_error)?;
            if !tail.is_empty() {
                return Err(crypto_error());
            }
            validate_name(name)?;
        }
        0xa5 => validate_edi_party_name(val)?,
        0x86 => validate_uri_constraint(val)?,
        0x87 => validate_ip_constraint(val)?,
        0x88 => validate_oid(val)?,
        _ => return Err(crypto_error()),
    }
    Ok(after)
}
