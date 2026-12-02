//! Complete RFC 5280 X.509 DER schema validation, SPKI parameter checks, CA constraints, SKI & NameConstraints.

use super::cert_ext::{
    BASIC_CONSTRAINTS_OID, KEY_USAGE_OID, NAME_CONSTRAINTS_OID, SKI_OID,
    probe_dns_from_name_constraints, strip_directory_name_constraints, validate_basic_constraints,
    validate_known_extension,
};
use super::der::{
    crypto_error, expect_tag, parse_x509_time, read_der_tlv, validate_algorithm_id,
    validate_bit_string, validate_der_tree, validate_integer, validate_name,
    validate_non_negative_integer, validate_oid,
};
use super::ec_point::{decompress_p256_point, validate_ec_public_key};
use crate::ProxyError;
use std::collections::BTreeSet;

const EC_PUBLIC_KEY_OID: &[u8] = &[42, 134, 72, 206, 61, 2, 1];
const P256_OID: &[u8] = &[42, 134, 72, 206, 61, 3, 1, 7];
const RSA_ENCRYPTION_OID: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 1, 1];
const ED25519_OID: &[u8] = &[43, 101, 112];
const ED448_OID: &[u8] = &[43, 101, 113];

struct TbsSummary {
    version: u8,
    not_before: i64,
    not_after: i64,
}

fn parse_and_validate_tbs<'a>(
    tbs_input: &'a [u8],
    outer_sig_alg: &[u8],
) -> Result<(TbsSummary, Option<&'a [u8]>), ProxyError> {
    let mut tbs = tbs_input;
    let version = if let Some((ver_wrap, next)) = expect_tag(tbs, 0xa0) {
        tbs = next;
        let (ver, tail) = expect_tag(ver_wrap, 0x02).ok_or_else(crypto_error)?;
        let [v] = ver else { return Err(crypto_error()); };
        if !tail.is_empty() || *v > 2 {
            return Err(crypto_error());
        }
        *v
    } else {
        0
    };
    let (serial, next) = expect_tag(tbs, 0x02).ok_or_else(crypto_error)?;
    validate_integer(serial)?;
    let (tbs_sig_alg, next) = expect_tag(next, 0x30).ok_or_else(crypto_error)?;
    let _ = validate_algorithm_id(tbs_sig_alg)?;
    if tbs_sig_alg != outer_sig_alg {
        return Err(crypto_error());
    }
    let (issuer, next) = expect_tag(next, 0x30).ok_or_else(crypto_error)?;
    if issuer.is_empty() {
        return Err(crypto_error());
    }
    validate_name(issuer)?;
    let (validity, next) = expect_tag(next, 0x30).ok_or_else(crypto_error)?;
    let (not_before, val_rest) = parse_x509_time(validity).ok_or_else(crypto_error)?;
    let (not_after, val_tail) = parse_x509_time(val_rest).ok_or_else(crypto_error)?;
    if !val_tail.is_empty() || not_before > not_after {
        return Err(crypto_error());
    }
    let (subject, next) = expect_tag(next, 0x30).ok_or_else(crypto_error)?;
    validate_name(subject)?;
    let (spki, rest) = expect_tag(next, 0x30).ok_or_else(crypto_error)?;
    validate_spki(spki)?;
    let extensions = parse_tbs_optional_fields(rest, version)?;
    Ok((TbsSummary { version, not_before, not_after }, extensions))
}

fn validate_spki(spki: &[u8]) -> Result<(), ProxyError> {
    let (alg, rest) = expect_tag(spki, 0x30).ok_or_else(crypto_error)?;
    let (oid, params) = validate_algorithm_id(alg)?;
    let (pubkey, tail) = expect_tag(rest, 0x03).ok_or_else(crypto_error)?;
    if !tail.is_empty() || pubkey.len() < 2 {
        return Err(crypto_error());
    }
    validate_bit_string(pubkey)?;
    let (&unused, key_bytes) = pubkey.split_first().ok_or_else(crypto_error)?;
    if oid == EC_PUBLIC_KEY_OID {
        let params = params.ok_or_else(crypto_error)?;
        let (curve_oid, curve_tail) = expect_tag(params, 0x06).ok_or_else(crypto_error)?;
        validate_oid(curve_oid)?;
        if !curve_tail.is_empty() || unused != 0 {
            return Err(crypto_error());
        }
        validate_ec_public_key(curve_oid, key_bytes)?;
    } else if oid == RSA_ENCRYPTION_OID {
        if params != Some(&[0x05, 0x00]) || unused != 0 {
            return Err(crypto_error());
        }
        let (rsa_seq, rsa_tail) = expect_tag(key_bytes, 0x30).ok_or_else(crypto_error)?;
        let (modulus, exp_rest) = expect_tag(rsa_seq, 0x02).ok_or_else(crypto_error)?;
        let (exp, exp_tail) = expect_tag(exp_rest, 0x02).ok_or_else(crypto_error)?;
        if !rsa_tail.is_empty() || !exp_tail.is_empty() {
            return Err(crypto_error());
        }
        validate_non_negative_integer(modulus)?;
        validate_non_negative_integer(exp)?;
        if modulus == [0x00] || exp == [0x00] {
            return Err(crypto_error());
        }
    } else if oid == ED25519_OID || oid == ED448_OID {
        let expected_len = if oid == ED25519_OID { 32 } else { 57 };
        if params.is_some() || unused != 0 || key_bytes.len() != expected_len {
            return Err(crypto_error());
        }
    }
    Ok(())
}

fn parse_tbs_optional_fields(mut rest: &[u8], version: u8) -> Result<Option<&[u8]>, ProxyError> {
    if let Some((uid, next)) = expect_tag(rest, 0x81) {
        if version < 1 {
            return Err(crypto_error());
        }
        validate_bit_string(uid)?;
        rest = next;
    }
    if let Some((uid, next)) = expect_tag(rest, 0x82) {
        if version < 1 {
            return Err(crypto_error());
        }
        validate_bit_string(uid)?;
        rest = next;
    }
    let extensions = if let Some((ext_wrap, next)) = expect_tag(rest, 0xa3) {
        if version < 2 {
            return Err(crypto_error());
        }
        let (exts, ext_tail) = expect_tag(ext_wrap, 0x30).ok_or_else(crypto_error)?;
        if !ext_tail.is_empty() || exts.is_empty() {
            return Err(crypto_error());
        }
        validate_extensions_schema(exts)?;
        rest = next;
        Some(exts)
    } else {
        None
    };
    if !rest.is_empty() {
        return Err(crypto_error());
    }
    Ok(extensions)
}

fn validate_extensions_schema(mut exts: &[u8]) -> Result<(), ProxyError> {
    let mut seen = BTreeSet::new();
    while !exts.is_empty() {
        let (ext_seq, rest_exts) = expect_tag(exts, 0x30).ok_or_else(crypto_error)?;
        exts = rest_exts;
        let (oid, mut ext_rest) = expect_tag(ext_seq, 0x06).ok_or_else(crypto_error)?;
        validate_oid(oid)?;
        if !seen.insert(oid) {
            return Err(crypto_error());
        }
        if let Some((crit, after_crit)) = expect_tag(ext_rest, 0x01) {
            // ITU-T X.690 §11.5: DEFAULT FALSE must be omitted in DER; only TRUE (0xff) may appear.
            if crit != [0xff] {
                return Err(crypto_error());
            }
            ext_rest = after_crit;
        }
        let (ext_val, ext_tail) = expect_tag(ext_rest, 0x04).ok_or_else(crypto_error)?;
        if !ext_tail.is_empty() || ext_val.is_empty() {
            return Err(crypto_error());
        }
        let (_tag, _val, inner_tail) = read_der_tlv(ext_val).ok_or_else(crypto_error)?;
        if !inner_tail.is_empty() {
            return Err(crypto_error());
        }
        validate_der_tree(ext_val, 0)?;
        validate_known_extension(oid, ext_val)?;
    }
    Ok(())
}

fn parse_certificate(cert_der: &[u8]) -> Result<(TbsSummary, Option<&[u8]>), ProxyError> {
    let (cert_seq, outer_tail) = expect_tag(cert_der, 0x30).ok_or_else(crypto_error)?;
    if !outer_tail.is_empty() {
        return Err(crypto_error());
    }
    let (tbs, rest) = expect_tag(cert_seq, 0x30).ok_or_else(crypto_error)?;
    let (sig_alg, rest) = expect_tag(rest, 0x30).ok_or_else(crypto_error)?;
    let _ = validate_algorithm_id(sig_alg)?;
    let (sig_val, tail) = expect_tag(rest, 0x03).ok_or_else(crypto_error)?;
    if !tail.is_empty() || sig_val.len() < 2 {
        return Err(crypto_error());
    }
    validate_bit_string(sig_val)?;
    parse_and_validate_tbs(tbs, sig_alg)
}

/// Complete strict RFC 5280 X.509 DER schema check for any certificate in a trust bundle or CA file.
pub(crate) fn validate_x509_der(cert_der: &[u8]) -> Result<(), ProxyError> {
    let _parsed = parse_certificate(cert_der)?;
    Ok(())
}

fn iter_extension<'a>(mut exts: &'a [u8], target_oid: &[u8]) -> Option<&'a [u8]> {
    while !exts.is_empty() {
        let (ext_seq, rest_exts) = expect_tag(exts, 0x30)?;
        exts = rest_exts;
        let (oid, mut ext_rest) = expect_tag(ext_seq, 0x06)?;
        if oid != target_oid {
            continue;
        }
        if let Some((_, after_crit)) = expect_tag(ext_rest, 0x01) {
            ext_rest = after_crit;
        }
        let (ext_val, _) = expect_tag(ext_rest, 0x04)?;
        return Some(ext_val);
    }
    None
}

/// Extract SubjectKeyIdentifier keyIdentifier octet string (OID 2.5.29.14) from X.509 DER.
pub(crate) fn extract_subject_key_id(cert_der: &[u8]) -> Option<Vec<u8>> {
    let (_summary, exts) = parse_certificate(cert_der).ok()?;
    let ext_val = iter_extension(exts?, SKI_OID)?;
    let (ski, trailing) = expect_tag(ext_val, 0x04)?;
    (trailing.is_empty() && !ski.is_empty()).then(|| ski.to_vec())
}

/// Validate root CA full X.509 DER schema, validity window (`notBefore <= now_secs <= notAfter`),
/// and RFC 5280 §6.1.4(n) X.509v3 CA constraints (`BasicConstraints CA:TRUE` with validated optional
/// `pathLenConstraint`, and `KeyUsage keyCertSign` whenever `KeyUsage` is present).
pub(crate) fn validate_ca_root_der(cert_der: &[u8], now_secs: i64) -> Result<(), ProxyError> {
    let (summary, exts) = parse_certificate(cert_der)?;
    if now_secs < summary.not_before || now_secs > summary.not_after {
        return Err(crypto_error());
    }
    if summary.version < 2 {
        return Ok(());
    }
    let exts = exts.ok_or_else(crypto_error)?;
    let bc_val = iter_extension(exts, BASIC_CONSTRAINTS_OID).ok_or_else(crypto_error)?;
    if !validate_basic_constraints(bc_val)? {
        return Err(crypto_error());
    }
    if let Some(ku_val) = iter_extension(exts, KEY_USAGE_OID) {
        let (bits, ku_tail) = expect_tag(ku_val, 0x03).ok_or_else(crypto_error)?;
        let (&unused, payload) = bits.split_first().ok_or_else(crypto_error)?;
        let first = payload.first().copied().unwrap_or(0);
        let bit5_usable = payload.len() > 1 || unused <= 2;
        if !ku_tail.is_empty() || unused > 7 || !bit5_usable || first & 0x04 == 0 {
            return Err(crypto_error());
        }
    }
    Ok(())
}

/// Select a DNS probe hostname compatible with any `NameConstraints` (OID 2.5.29.30) on the root CA.
pub(crate) fn probe_dns_name_for_ca(cert_der: &[u8]) -> Option<String> {
    let (_, exts) = parse_certificate(cert_der).ok()?;
    match exts.and_then(|e| iter_extension(e, NAME_CONSTRAINTS_OID)) {
        Some(nc_val) => probe_dns_from_name_constraints(nc_val),
        None => Some("broxy.invalid".into()),
    }
}

/// Extract a P-256 certificate's public key in canonical 65-byte uncompressed SEC 1 encoding
/// (transparently decompressing `0x02`/`0x03` compressed points via SEC 1 §2.3.4).
pub(crate) fn extract_p256_public_key_uncompressed(cert_der: &[u8]) -> Result<[u8; 65], ProxyError> {
    let (cert_seq, _) = expect_tag(cert_der, 0x30).ok_or_else(crypto_error)?;
    let (mut tbs, _) = expect_tag(cert_seq, 0x30).ok_or_else(crypto_error)?;
    if let Some((_, next)) = expect_tag(tbs, 0xa0) {
        tbs = next;
    }
    for tag in [0x02u8, 0x30, 0x30, 0x30, 0x30] {
        let (_, next) = expect_tag(tbs, tag).ok_or_else(crypto_error)?;
        tbs = next;
    }
    let (spki, _) = expect_tag(tbs, 0x30).ok_or_else(crypto_error)?;
    let (alg, rest) = expect_tag(spki, 0x30).ok_or_else(crypto_error)?;
    let (oid, params) = validate_algorithm_id(alg)?;
    let (curve_oid, curve_tail) = params
        .and_then(|p| expect_tag(p, 0x06))
        .ok_or_else(crypto_error)?;
    if oid != EC_PUBLIC_KEY_OID || curve_oid != P256_OID || !curve_tail.is_empty() {
        return Err(crypto_error());
    }
    let (pubkey, tail) = expect_tag(rest, 0x03).ok_or_else(crypto_error)?;
    let (&unused, key_bytes) = pubkey.split_first().ok_or_else(crypto_error)?;
    if !tail.is_empty() || unused != 0 {
        return Err(crypto_error());
    }
    decompress_p256_point(key_bytes)
}

/// Encode inner `SubjectPublicKeyInfo` bytes (outer `SEQUENCE` stripped, matching `TrustAnchor`)
/// for a canonical 65-byte uncompressed NIST P-256 public key.
pub(crate) fn uncompressed_p256_spki_inner(point: &[u8; 65]) -> Vec<u8> {
    let mut out = Vec::with_capacity(87);
    out.extend_from_slice(&[
        0x30, 0x13, 0x06, 0x07, 42, 134, 72, 206, 61, 2, 1, 0x06, 0x08, 42, 134, 72, 206, 61, 3,
        1, 7, 0x03, 0x42, 0x00,
    ]);
    out.extend_from_slice(point);
    out
}

/// Strip already-verified `directoryName` subtrees from inner `NameConstraints` DER.
pub(crate) fn strip_directory_name_constraints_inner(nc_inner: &[u8]) -> Option<Vec<u8>> {
    strip_directory_name_constraints(nc_inner)
}
