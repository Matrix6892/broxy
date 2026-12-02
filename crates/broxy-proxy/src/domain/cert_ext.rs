//! Typed X.509 extension validators (BasicConstraints, KeyUsage, SKI, NameConstraints) and DNS/DN probe selection.

use super::der::{
    crypto_error, expect_tag, read_der_tlv, validate_bit_string, validate_non_negative_integer,
};
use super::general_name::{
    decode_openssl_cn, dn_excluded_match, dn_permitted_match, prepare_openssl_canon,
    single_rdn_cn_parts, validate_general_name,
};
use super::mitm::valid_dns;
use crate::ProxyError;
use rustls_pki_types::DnsName;

pub(crate) const BASIC_CONSTRAINTS_OID: &[u8] = &[85, 29, 19];
pub(crate) const KEY_USAGE_OID: &[u8] = &[85, 29, 15];
pub(crate) const SKI_OID: &[u8] = &[85, 29, 14];
pub(crate) const NAME_CONSTRAINTS_OID: &[u8] = &[85, 29, 30];

const BASE36: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";

/// Parse and strictly validate `BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER OPTIONAL }`.
pub(crate) fn validate_basic_constraints(ext_val: &[u8]) -> Result<bool, ProxyError> {
    let (bc_seq, bc_tail) = expect_tag(ext_val, 0x30).ok_or_else(crypto_error)?;
    if !bc_tail.is_empty() {
        return Err(crypto_error());
    }
    let (is_ca, rest) = if let Some((ca_flag, after_ca)) = expect_tag(bc_seq, 0x01) {
        // ITU-T X.690 §11.5: DEFAULT FALSE must be omitted in DER; only TRUE (0xff) may appear.
        if ca_flag != [0xff] {
            return Err(crypto_error());
        }
        (true, after_ca)
    } else {
        (false, bc_seq)
    };
    if !rest.is_empty() {
        let (path_len, tail) = expect_tag(rest, 0x02).ok_or_else(crypto_error)?;
        if !is_ca || !tail.is_empty() {
            return Err(crypto_error());
        }
        validate_non_negative_integer(path_len)?;
    }
    Ok(is_ca)
}

/// Validate `GeneralSubtrees` per RFC 5280 §4.2.1.10 (`minimum` omitted per DER default 0; `maximum` absent).
fn validate_general_subtrees(mut seq: &[u8]) -> Result<(), ProxyError> {
    if seq.is_empty() {
        return Err(crypto_error());
    }
    while !seq.is_empty() {
        let (subtree, rest) = expect_tag(seq, 0x30).ok_or_else(crypto_error)?;
        seq = rest;
        let after = validate_general_name(subtree)?;
        if !after.is_empty() {
            return Err(crypto_error());
        }
    }
    Ok(())
}

/// Validate complete typed ASN.1 schemas for all supported X.509v3 extensions.
pub(crate) fn validate_known_extension(oid: &[u8], ext_val: &[u8]) -> Result<(), ProxyError> {
    if oid == BASIC_CONSTRAINTS_OID {
        let _is_ca = validate_basic_constraints(ext_val)?;
    } else if oid == KEY_USAGE_OID {
        let (bits, tail) = expect_tag(ext_val, 0x03).ok_or_else(crypto_error)?;
        if !tail.is_empty() || bits.len() < 2 {
            return Err(crypto_error());
        }
        validate_bit_string(bits)?;
        let (&unused, payload) = bits.split_first().ok_or_else(crypto_error)?;
        let last = payload.last().copied().unwrap_or(0);
        // RFC 5280 §4.2.1.3 (at least one bit set) + ITU-T X.690 §11.2.2 (DER named-bit-list minimality).
        if !payload.iter().any(|&b| b != 0) || last & (1u8 << unused) == 0 {
            return Err(crypto_error());
        }
    } else if oid == SKI_OID {
        let (ski, tail) = expect_tag(ext_val, 0x04).ok_or_else(crypto_error)?;
        if !tail.is_empty() || ski.is_empty() {
            return Err(crypto_error());
        }
    } else if oid == NAME_CONSTRAINTS_OID {
        let (mut nc_seq, tail) = expect_tag(ext_val, 0x30).ok_or_else(crypto_error)?;
        if !tail.is_empty() || nc_seq.is_empty() {
            return Err(crypto_error());
        }
        if let Some((perm, next)) = expect_tag(nc_seq, 0xa0) {
            validate_general_subtrees(perm)?;
            nc_seq = next;
        }
        if let Some((excl, next)) = expect_tag(nc_seq, 0xa1) {
            validate_general_subtrees(excl)?;
            nc_seq = next;
        }
        if !nc_seq.is_empty() {
            return Err(crypto_error());
        }
    }
    Ok(())
}

fn wrap_der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(tag);
    if let Ok(short) = u8::try_from(body.len())
        && short < 128
    {
        out.push(short);
    } else {
        let raw = body.len().to_be_bytes();
        let bytes: Vec<u8> = raw.into_iter().skip_while(|&b| b == 0).collect();
        out.push(0x80 | u8::try_from(bytes.len()).unwrap_or(0));
        out.extend(bytes);
    }
    out.extend_from_slice(body);
    out
}

fn filter_non_dn_subtrees(mut seq: &[u8]) -> Vec<u8> {
    let mut kept = Vec::new();
    while !seq.is_empty() {
        let Some((subtree, rest)) = expect_tag(seq, 0x30) else { break };
        let raw_len = seq.len().saturating_sub(rest.len());
        if let Some((base_tag, _, _)) = read_der_tlv(subtree)
            && !base_tag.is_short(0xa4)
            && let Some(raw) = seq.get(..raw_len)
        {
            kept.extend_from_slice(raw);
        }
        seq = rest;
    }
    kept
}

/// Remove already-validated `directoryName` (`0xa4`) subtrees from inner `NameConstraints` DER
/// for verifiers (such as `rustls-webpki`) that fail closed on `directoryName` constraints,
/// while preserving every other constraint (`dNSName`, `iPAddress`, etc.) verbatim.
pub(crate) fn strip_directory_name_constraints(mut nc_inner: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for tag in [0xa0u8, 0xa1] {
        if let Some((subtrees, next)) = expect_tag(nc_inner, tag) {
            nc_inner = next;
            let filtered = filter_non_dn_subtrees(subtrees);
            if !filtered.is_empty() {
                out.extend(wrap_der_tlv(tag, &filtered));
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

fn collect_subtrees(mut seq: &[u8]) -> (Vec<String>, Vec<&[u8]>) {
    let (mut dns, mut dn) = (Vec::new(), Vec::new());
    while !seq.is_empty() {
        let Some((subtree, rest)) = expect_tag(seq, 0x30) else { break };
        seq = rest;
        if let Some((dns_bytes, _)) = expect_tag(subtree, 0x82)
            && let Ok(text) = core::str::from_utf8(dns_bytes)
        {
            dns.push(text.to_ascii_lowercase());
        } else if let Some((dir_wrap, _)) = expect_tag(subtree, 0xa4)
            && let Some((name_inner, _)) = expect_tag(dir_wrap, 0x30)
        {
            dn.push(name_inner);
        }
    }
    (dns, dn)
}

fn usable_probe_dns(host: &str) -> bool {
    valid_dns(host) && DnsName::try_from(host).is_ok()
}

fn leaf_cn_for_host(host: &str) -> &str {
    if host.len() <= 64 { host } else { "Broxy TLS endpoint" }
}

fn dns_matches_constraint(host: &str, constraint: &str) -> bool {
    if constraint.is_empty() {
        return true;
    }
    let trimmed = constraint.trim_start_matches('.');
    if constraint.starts_with('.') {
        host.ends_with(constraint) && host.len() > constraint.len()
    } else {
        host == trimmed || host.ends_with(&format!(".{trimmed}"))
    }
}

fn encode_base36_label(mut idx: usize, len: usize) -> String {
    let mut out = vec![b'a'; len];
    for slot in out.iter_mut().rev() {
        *slot = BASE36.get(idx % 36).copied().unwrap_or(b'a');
        idx /= 36;
    }
    String::from_utf8(out).unwrap_or_else(|_| "a".into())
}

fn alpha_tld(mut n: usize) -> String {
    let mut out = Vec::new();
    for _ in 0..2 {
        out.push(b'a' + u8::try_from(n % 26).unwrap_or(0));
        n /= 26;
    }
    while n > 0 {
        out.push(b'a' + u8::try_from(n % 26).unwrap_or(0));
        n /= 26;
    }
    String::from_utf8(out).unwrap_or_else(|_| "aa".into())
}

fn probe_in_permitted(
    permitted: &[String],
    excluded: &[String],
    extra_budget: usize,
    require_long: bool,
    dn_ok: &impl Fn(&str) -> bool,
) -> Option<String> {
    let allowed = |h: &str| {
        usable_probe_dns(h)
            && (!require_long || h.len() > 64)
            && !excluded.iter().any(|ex| dns_matches_constraint(h, ex))
            && dn_ok(h)
    };
    for pat in permitted {
        let suffix = pat.trim_start_matches('.');
        if !pat.starts_with('.') && !suffix.is_empty() && allowed(suffix) {
            return Some(suffix.to_owned());
        }
        if suffix.is_empty() {
            if let Some(host) = probe_without_permitted(excluded, extra_budget, require_long, dn_ok) {
                return Some(host);
            }
            continue;
        }
        let max_label = 253usize.saturating_sub(suffix.len() + 1).min(63);
        let min_label = if require_long { 65usize.saturating_sub(suffix.len() + 1).max(1) } else { 1 };
        let mut budget = excluded.len() + extra_budget + 1;
        for len in min_label..=max_label {
            let space = 36usize
                .checked_pow(u32::try_from(len).unwrap_or(u32::MAX))
                .unwrap_or(usize::MAX);
            let count = space.min(budget);
            for idx in 0..count {
                let candidate = format!("{}.{suffix}", encode_base36_label(idx, len));
                if allowed(&candidate) {
                    return Some(candidate);
                }
            }
            budget = budget.saturating_sub(count);
            if budget == 0 {
                break;
            }
        }
    }
    None
}

fn probe_without_permitted(
    excluded: &[String],
    extra_budget: usize,
    require_long: bool,
    dn_ok: &impl Fn(&str) -> bool,
) -> Option<String> {
    let allowed = |h: &str| {
        usable_probe_dns(h)
            && (!require_long || h.len() > 64)
            && !excluded.iter().any(|ex| dns_matches_constraint(h, ex))
            && dn_ok(h)
    };
    let prefix = if require_long { format!("{}.", "a".repeat(60)) } else { String::new() };
    for tld in ["invalid", "test", "org", "net", "com", "local", "example"] {
        for base in [format!("{prefix}broxy.{tld}"), format!("{prefix}a.{tld}")] {
            if allowed(&base) {
                return Some(base);
            }
        }
    }
    for n in 0..=(excluded.len() + extra_budget) {
        let c = format!("{prefix}a.{}", alpha_tld(n));
        if allowed(&c) {
            return Some(c);
        }
    }
    None
}

/// Select a verified allowed DNS probe hostname compatible with both `dNSName` and `directoryName`
/// subtrees in `NameConstraints` (OID 2.5.29.30) for Broxy's `CN=<leaf_cn>` leaf profile.
pub(crate) fn probe_dns_from_name_constraints(nc_val: &[u8]) -> Option<String> {
    let (mut nc_seq, _) = expect_tag(nc_val, 0x30)?;
    let (mut perm_dns, mut excl_dns, mut perm_dn, mut excl_dn) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    while !nc_seq.is_empty() {
        let (tag, val, rest) = read_der_tlv(nc_seq)?;
        nc_seq = rest;
        if tag.is_short(0xa0) {
            (perm_dns, perm_dn) = collect_subtrees(val);
        } else if tag.is_short(0xa1) {
            (excl_dns, excl_dn) = collect_subtrees(val);
        }
    }
    let dn_ok = |host: &str| {
        let cn = leaf_cn_for_host(host);
        (perm_dn.is_empty() || perm_dn.iter().any(|dn| dn_permitted_match(dn, cn).is_match()))
            && excl_dn.iter().all(|dn| dn_excluded_match(dn, cn).is_clear())
    };
    for dn in &perm_dn {
        if let Some((tag, val)) = single_rdn_cn_parts(dn)
            && let Some(cn) = decode_openssl_cn(tag, val).map(|s| prepare_openssl_canon(&s))
            && usable_probe_dns(&cn)
            && (perm_dns.is_empty() || perm_dns.iter().any(|p| dns_matches_constraint(&cn, p)))
            && !excl_dns.iter().any(|ex| dns_matches_constraint(&cn, ex))
            && dn_ok(&cn)
        {
            return Some(cn);
        }
    }
    let short = if !perm_dns.is_empty() {
        probe_in_permitted(&perm_dns, &excl_dns, excl_dn.len(), false, &dn_ok)
    } else {
        probe_without_permitted(&excl_dns, excl_dn.len(), false, &dn_ok)
    };
    if short.is_some() {
        return short;
    }
    if !perm_dn.iter().any(|dn| dn_permitted_match(dn, "Broxy TLS endpoint").is_match()) {
        return None;
    }
    if !perm_dns.is_empty() {
        probe_in_permitted(&perm_dns, &excl_dns, excl_dn.len(), true, &dn_ok)
    } else {
        probe_without_permitted(&excl_dns, excl_dn.len(), true, &dn_ok)
    }
}
