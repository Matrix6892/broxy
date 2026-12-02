//! Streaming single-pass RFC 7468 PEM encoder/parser with constant-time Base64 and full X.509 checks.

use super::{cert_der::validate_x509_der, der::crypto_error};
use crate::ProxyError;
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use zeroize::Zeroizing;

const MAX_PEM_BODY_BYTES: usize = 256 * 1024;

/// Constant-time branchless RFC 4648 Base64 sextet-to-ASCII encoder (no secret-indexed lookup table).
fn b64_char_ct(sextet: u8) -> u8 {
    let m_up = ct_range_mask(sextet, 0, 25);
    let m_lo = ct_range_mask(sextet, 26, 51);
    let m_dg = ct_range_mask(sextet, 52, 61);
    let m_pl = ct_range_mask(sextet, 62, 62);
    let m_sl = ct_range_mask(sextet, 63, 63);
    (m_up & sextet.wrapping_add(b'A'))
        | (m_lo & sextet.wrapping_sub(26).wrapping_add(b'a'))
        | (m_dg & sextet.wrapping_sub(52).wrapping_add(b'0'))
        | (m_pl & b'+')
        | (m_sl & b'/')
}

/// Encode DER bytes into canonical RFC 7468 LF PEM with constant-time 64-character base64 lines.
pub(crate) fn encode_pem(label: &str, der: &[u8]) -> Result<Vec<u8>, ProxyError> {
    let mut out = Vec::with_capacity(der.len() * 4 / 3 + label.len() * 2 + 64);
    out.extend_from_slice(b"-----BEGIN ");
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(b"-----\n");
    for row in der.chunks(48) {
        for triplet in row.chunks(3) {
            let Some(&a) = triplet.first() else { continue };
            let b = triplet.get(1).copied().unwrap_or(0);
            let c = triplet.get(2).copied().unwrap_or(0);
            out.push(b64_char_ct(a >> 2));
            out.push(b64_char_ct(((a & 3) << 4) | (b >> 4)));
            out.push(if triplet.len() > 1 { b64_char_ct(((b & 15) << 2) | (c >> 6)) } else { b'=' });
            out.push(if triplet.len() > 2 { b64_char_ct(c & 63) } else { b'=' });
        }
        out.push(b'\n');
    }
    out.extend_from_slice(b"-----END ");
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(b"-----\n");
    Ok(out)
}

/// Zero-allocation line cursor over RFC 7468 EOL forms: CRLF, LF, and bare CR.
fn next_pem_line<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    if input.is_empty() {
        return None;
    }
    match input.iter().position(|&b| b == b'\n' || b == b'\r') {
        Some(idx) => {
            let line = input.get(..idx).unwrap_or(&[]);
            let advance = if input.get(idx) == Some(&b'\r') && input.get(idx + 1) == Some(&b'\n') {
                idx + 2
            } else {
                idx + 1
            };
            *input = input.get(advance..).unwrap_or(&[]);
            Some(line)
        }
        None => {
            let line = *input;
            *input = &[];
            Some(line)
        }
    }
}

/// Trim trailing RFC 7468 boundary whitespace (`SP` / `HTAB`).
fn trim_trailing_wsp(line: &[u8]) -> &[u8] {
    let mut end = line.len();
    while let Some(&b) = end.checked_sub(1).and_then(|i| line.get(i)) {
        if b == b' ' || b == b'\t' {
            end -= 1;
        } else {
            break;
        }
    }
    line.get(..end).unwrap_or(&[])
}

fn is_ascii_blank(line: &[u8]) -> bool {
    line.iter().all(|b| b.is_ascii_whitespace())
}

fn ct_range_mask(byte: u8, lo: u8, hi: u8) -> u8 {
    let ge = i16::from(byte) - i16::from(lo);
    let le = i16::from(hi) - i16::from(byte);
    let non_neg = !((ge | le) >> 15);
    u8::try_from(non_neg & 0xff).unwrap_or(0)
}

/// Constant-time branchless RFC 4648 Base64 digit decoder (suitable for secret PKCS#8 keys).
fn b64_val_ct(byte: u8) -> Option<u8> {
    let m_up = ct_range_mask(byte, b'A', b'Z');
    let m_lo = ct_range_mask(byte, b'a', b'z');
    let m_dg = ct_range_mask(byte, b'0', b'9');
    let m_pl = ct_range_mask(byte, b'+', b'+');
    let m_sl = ct_range_mask(byte, b'/', b'/');
    let valid = m_up | m_lo | m_dg | m_pl | m_sl;
    let val = (m_up & byte.wrapping_sub(b'A'))
        | (m_lo & byte.wrapping_sub(b'a').wrapping_add(26))
        | (m_dg & byte.wrapping_sub(b'0').wrapping_add(52))
        | (m_pl & 62)
        | (m_sl & 63);
    (valid != 0).then_some(val)
}

/// Streaming zero-reallocation Base64 accumulator writing directly into a pre-sized `Zeroizing` buffer.
struct StreamingBase64 {
    out: Zeroizing<Vec<u8>>,
    quad: [u8; 4],
    quad_len: usize,
    raw_bytes: usize,
    saw_pad: bool,
}

impl StreamingBase64 {
    fn with_capacity(max_encoded_bytes: usize) -> Self {
        let cap = max_encoded_bytes.min(MAX_PEM_BODY_BYTES) / 4 * 3 + 3;
        Self {
            out: Zeroizing::new(Vec::with_capacity(cap)),
            quad: [0; 4],
            quad_len: 0,
            raw_bytes: 0,
            saw_pad: false,
        }
    }

    fn reset(&mut self) {
        self.out.clear();
        self.quad = [0; 4];
        self.quad_len = 0;
        self.raw_bytes = 0;
        self.saw_pad = false;
    }

    fn push_line(&mut self, line: &[u8]) -> Result<(), ProxyError> {
        self.raw_bytes = self.raw_bytes.saturating_add(line.len());
        if self.raw_bytes > MAX_PEM_BODY_BYTES {
            return Err(crypto_error());
        }
        for &b in line {
            if b == b' ' || b == b'\t' {
                continue;
            }
            if self.saw_pad {
                return Err(crypto_error());
            }
            if let Some(slot) = self.quad.get_mut(self.quad_len) {
                *slot = b;
            }
            self.quad_len += 1;
            if self.quad_len == 4 {
                self.flush_quad()?;
            }
        }
        Ok(())
    }

    fn flush_quad(&mut self) -> Result<(), ProxyError> {
        let [c0, c1, c2, c3] = self.quad;
        self.quad_len = 0;
        let v0 = b64_val_ct(c0).ok_or_else(crypto_error)?;
        let v1 = b64_val_ct(c1).ok_or_else(crypto_error)?;
        if c2 == b'=' {
            if c3 != b'=' || (v1 & 0x0f) != 0 {
                return Err(crypto_error());
            }
            self.out.push((v0 << 2) | (v1 >> 4));
            self.saw_pad = true;
        } else if c3 == b'=' {
            let v2 = b64_val_ct(c2).ok_or_else(crypto_error)?;
            if (v2 & 0x03) != 0 {
                return Err(crypto_error());
            }
            self.out.push((v0 << 2) | (v1 >> 4));
            self.out.push((v1 << 4) | (v2 >> 2));
            self.saw_pad = true;
        } else {
            let v2 = b64_val_ct(c2).ok_or_else(crypto_error)?;
            let v3 = b64_val_ct(c3).ok_or_else(crypto_error)?;
            self.out.push((v0 << 2) | (v1 >> 4));
            self.out.push((v1 << 4) | (v2 >> 2));
            self.out.push((v2 << 6) | v3);
        }
        Ok(())
    }

    fn finish_section(&self) -> Result<&[u8], ProxyError> {
        if self.quad_len != 0 || self.out.is_empty() {
            return Err(crypto_error());
        }
        Ok(&self.out)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PemMode {
    StrictSingle,
    Bundle,
}

/// Streaming single-pass RFC 7468 PEM parser: zero line-index allocation and zero section Vec buffering.
fn for_each_pem_section(
    mut input: &[u8],
    label: &str,
    mode: PemMode,
    mut on_der: impl FnMut(&[u8]) -> Result<(), ProxyError>,
) -> Result<usize, ProxyError> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut decoder = StreamingBase64::with_capacity(input.len());
    let mut count: usize = 0;
    let mut inside = false;
    while let Some(raw_line) = next_pem_line(&mut input) {
        let line = trim_trailing_wsp(raw_line);
        if !inside {
            if line == begin.as_bytes() {
                if mode == PemMode::StrictSingle && count > 0 {
                    return Err(crypto_error());
                }
                inside = true;
                decoder.reset();
            } else if line.starts_with(b"-----")
                || (mode == PemMode::StrictSingle && !is_ascii_blank(line))
            {
                return Err(crypto_error());
            }
        } else if line == end.as_bytes() {
            on_der(decoder.finish_section()?)?;
            decoder.reset();
            count += 1;
            inside = false;
        } else if line.starts_with(b"-----") {
            return Err(crypto_error());
        } else {
            decoder.push_line(line)?;
        }
    }
    if inside || count == 0 {
        return Err(crypto_error());
    }
    Ok(count)
}

/// Parse a PEM document containing strictly one section with `label` and only whitespace outside it.
pub(crate) fn parse_strict_single_pem(
    bytes: &[u8],
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, ProxyError> {
    let mut result = Zeroizing::new(Vec::with_capacity(bytes.len().min(MAX_PEM_BODY_BYTES) / 4 * 3 + 3));
    let count = for_each_pem_section(bytes, label, PemMode::StrictSingle, |der| {
        result.extend_from_slice(der);
        Ok(())
    })?;
    if count != 1 || result.is_empty() {
        return Err(crypto_error());
    }
    Ok(result)
}

/// Parse and validate a single `CERTIFICATE` PEM document (consistent across `ca init` and `ca info`).
pub fn parse_single_certificate_pem(bytes: &[u8]) -> Result<CertificateDer<'static>, ProxyError> {
    let der = parse_strict_single_pem(bytes, "CERTIFICATE")?;
    validate_x509_der(&der)?;
    let mut store = RootCertStore::empty();
    store
        .add(CertificateDer::from(der.as_slice()))
        .map_err(|_| crypto_error())?;
    Ok(CertificateDer::from(der.to_vec()))
}

/// Validate a multi-certificate `CERTIFICATE` PEM bundle and emit canonical LF PEM for every cert.
pub fn canonicalize_roots_pem(bytes: &[u8]) -> Result<Vec<u8>, ProxyError> {
    let mut store = RootCertStore::empty();
    let mut canonical = Vec::with_capacity(bytes.len());
    for_each_pem_section(bytes, "CERTIFICATE", PemMode::Bundle, |der| {
        validate_x509_der(der)?;
        store
            .add(CertificateDer::from(der))
            .map_err(|_| crypto_error())?;
        canonical.extend_from_slice(&encode_pem("CERTIFICATE", der)?);
        Ok(())
    })?;
    Ok(canonical)
}

/// Validate a multi-certificate `CERTIFICATE` PEM bundle (every section must be valid X.509 DER).
pub fn verify_roots_pem(bytes: &[u8]) -> Result<(), ProxyError> {
    let mut store = RootCertStore::empty();
    for_each_pem_section(bytes, "CERTIFICATE", PemMode::Bundle, |der| {
        validate_x509_der(der)?;
        store
            .add(CertificateDer::from(der))
            .map_err(|_| crypto_error())?;
        Ok(())
    })?;
    Ok(())
}

/// Validate installed trust material PEM and confirm exact DER inclusion of `active_der`.
///
/// Installed trust files must use LF or CRLF line endings (bare CR is rejected because OpenSSL
/// skips bare-CR PEM sections). Input ingestion (`parse_single_certificate_pem` and
/// `canonicalize_roots_pem`) accepts LF, CRLF, and bare CR and emits canonical LF PEM.
pub fn verify_trust_bundle_pem(
    bytes: &[u8],
    active_der: &[u8],
    single_cert: bool,
) -> Result<(), ProxyError> {
    if bytes
        .iter()
        .enumerate()
        .any(|(i, &b)| b == b'\r' && bytes.get(i + 1) != Some(&b'\n'))
    {
        return Err(crypto_error());
    }
    let mode = if single_cert { PemMode::StrictSingle } else { PemMode::Bundle };
    let mut matched = false;
    let mut store = RootCertStore::empty();
    let count = for_each_pem_section(bytes, "CERTIFICATE", mode, |der| {
        validate_x509_der(der)?;
        store
            .add(CertificateDer::from(der))
            .map_err(|_| crypto_error())?;
        if der == active_der {
            matched = true;
        }
        Ok(())
    })?;
    if !matched || (single_cert && count != 1) {
        return Err(crypto_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
