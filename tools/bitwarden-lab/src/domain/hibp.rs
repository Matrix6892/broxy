//! Offline-verifiable HIBP k-Anonymity domain contract:
//! validated 5-hex `Sha1Prefix`, `Add-Padding: true` request, constant-time suffix matching,
//! `:0` padding filter, and fail-closed `Unavailable` on any malformed/oversized response.

use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use serde::{Deserialize, Serialize};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Maximum accepted HIBP range response size (512 KiB).
pub const MAX_HIBP_RANGE_BYTES: usize = 512 * 1024;
/// Minimum required valid lines in an `Add-Padding: true` HIBP range response (`800–1000` by spec).
pub const MIN_PADDED_HIBP_LINES: usize = 800;
/// Threshold between `CountBucket::Low` (1..=100) and `CountBucket::High` (> 100).
pub const HIGH_BREACH_THRESHOLD: u64 = 100;

/// Errors returned by HIBP prefix parsing or range requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HibpError {
    InvalidPrefix,
    InvalidHexDigest,
}

impl fmt::Display for HibpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPrefix => f.write_str("Sha1Prefix must be exactly 5 uppercase ASCII hex"),
            Self::InvalidHexDigest => {
                f.write_str("SHA-1 hex digest must be 40 uppercase ASCII hex")
            }
        }
    }
}

impl std::error::Error for HibpError {}

/// Strictly validated 5-byte uppercase ASCII hex SHA-1 prefix (`[0-9A-F]{5}`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Sha1Prefix([u8; 5]);

impl Sha1Prefix {
    /// Parses a string into a strict 5-char uppercase ASCII hex prefix.
    pub fn parse(raw: &str) -> Result<Self, HibpError> {
        let bytes: [u8; 5] = raw
            .as_bytes()
            .try_into()
            .map_err(|_| HibpError::InvalidPrefix)?;
        if !bytes.iter().all(|b| is_upper_hex(*b)) {
            return Err(HibpError::InvalidPrefix);
        }
        Ok(Self(bytes))
    }

    /// Extracts the 5-byte prefix from a validated 40-byte uppercase ASCII hex SHA-1 digest.
    pub fn from_sha1_hex(hex: &[u8; 40]) -> Result<Self, HibpError> {
        let slice = hex.get(..5).ok_or(HibpError::InvalidPrefix)?;
        let bytes: [u8; 5] = slice.try_into().map_err(|_| HibpError::InvalidPrefix)?;
        if !bytes.iter().all(|b| is_upper_hex(*b)) {
            return Err(HibpError::InvalidPrefix);
        }
        Ok(Self(bytes))
    }

    /// Returns the raw 5 uppercase ASCII hex bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 5] {
        &self.0
    }

    /// Renders this prefix as a 5-char uppercase ASCII string.
    #[must_use]
    pub fn to_ascii_string(&self) -> String {
        self.0.iter().map(|b| char::from(*b)).collect()
    }
}

impl TryFrom<String> for Sha1Prefix {
    type Error = HibpError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<Sha1Prefix> for String {
    fn from(value: Sha1Prefix) -> Self {
        value.to_ascii_string()
    }
}

impl fmt::Display for Sha1Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_ascii_string())
    }
}

impl fmt::Debug for Sha1Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha1Prefix({})", self.to_ascii_string())
    }
}

/// Coarse breach prevalence bucket (never exposes exact counts or raw suffixes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CountBucket {
    Low,
    High,
}

/// Outcome of an offline/k-Anonymity HIBP check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HibpStatus {
    Unchecked,
    Clean,
    Breached { count_bucket: CountBucket },
    Unavailable,
}

/// Validated HIBP k-Anonymity range request enforcing `Add-Padding: true` and zero PII/cookies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HibpRangeRequest {
    prefix: Sha1Prefix,
    add_padding: bool,
}

impl HibpRangeRequest {
    /// Constructs a canonical range request with mandatory `Add-Padding: true`.
    #[must_use]
    pub const fn new(prefix: Sha1Prefix) -> Self {
        Self {
            prefix,
            add_padding: true,
        }
    }

    /// Returns the 5-hex k-Anonymity prefix.
    #[must_use]
    pub const fn prefix(&self) -> Sha1Prefix {
        self.prefix
    }

    /// Always returns `true` (`Add-Padding: true` header is mandatory).
    #[must_use]
    pub const fn add_padding(&self) -> bool {
        self.add_padding
    }

    /// Formats the canonical HIBP range endpoint URL (no query parameters or PII).
    #[must_use]
    pub fn endpoint_url(&self) -> String {
        format!("https://api.pwnedpasswords.com/range/{}", self.prefix)
    }

    /// Required header pair `(name, value)` for `Add-Padding`.
    #[must_use]
    pub const fn required_header(&self) -> (&'static str, &'static str) {
        ("Add-Padding", "true")
    }
}

/// Computes uppercase ASCII hex SHA-1 strictly inside `Zeroizing` buffers.
#[must_use]
pub fn sha1_hex_upper_zeroizing(secret: &[u8]) -> Zeroizing<[u8; 40]> {
    let raw_digest = digest(&SHA1_FOR_LEGACY_USE_ONLY, secret);
    let mut sha1_bytes = Zeroizing::new([0u8; 20]);
    sha1_bytes.copy_from_slice(raw_digest.as_ref());

    let mut hex = Zeroizing::new([0u8; 40]);
    for (idx, byte) in sha1_bytes.iter().enumerate() {
        let hi = upper_hex_nibble(byte >> 4);
        let lo = upper_hex_nibble(byte & 0x0f);
        if let Some(slot) = hex.get_mut(idx * 2) {
            *slot = hi;
        }
        if let Some(slot) = hex.get_mut(idx * 2 + 1) {
            *slot = lo;
        }
    }
    hex
}

/// Splits a 40-byte uppercase SHA-1 hex digest into `(Sha1Prefix, Zeroizing<[u8; 35]>)`.
pub fn split_sha1_prefix_suffix(
    hex: &[u8; 40],
) -> Result<(Sha1Prefix, Zeroizing<[u8; 35]>), HibpError> {
    let prefix = Sha1Prefix::from_sha1_hex(hex)?;
    let suffix_slice = hex.get(5..40).ok_or(HibpError::InvalidHexDigest)?;
    let mut suffix = Zeroizing::new([0u8; 35]);
    suffix.copy_from_slice(suffix_slice);
    if !suffix.iter().all(|b| is_upper_hex(*b)) {
        return Err(HibpError::InvalidHexDigest);
    }
    Ok((prefix, suffix))
}

/// Strictly parses an HIBP range response ONCE for an entire group of `target_suffixes` sharing
/// one 5-hex prefix, checking optional exact `expected_len`, validating EVERY line to EOF
/// (including any invalid tail), discarding `:0` padding, and matching in constant time.
/// Fails closed to `HibpStatus::Unavailable` for every target on any error or truncation.
#[must_use]
pub fn evaluate_hibp_range_group(
    body: &[u8],
    expected_len: Option<usize>,
    target_suffixes: &[&[u8; 35]],
) -> Vec<HibpStatus> {
    if target_suffixes.is_empty() {
        return Vec::new();
    }
    let unavailable = || vec![HibpStatus::Unavailable; target_suffixes.len()];
    if body.is_empty()
        || body.len() > MAX_HIBP_RANGE_BYTES
        || expected_len.is_some_and(|n| body.len() != n)
    {
        return unavailable();
    }
    let Ok(text) = std::str::from_utf8(body) else {
        return unavailable();
    };
    let trimmed = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if trimmed.is_empty() {
        return unavailable();
    }

    let mut matched_counts = vec![0u64; target_suffixes.len()];
    let mut valid_lines: usize = 0;
    for raw_line in trimmed.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let Some((suffix_str, count_str)) = line.split_once(':') else {
            return unavailable();
        };
        if count_str.contains(':') || !is_valid_suffix_35(suffix_str.as_bytes()) {
            return unavailable();
        }
        let Some(count) = parse_strict_u64(count_str) else {
            return unavailable();
        };
        valid_lines += 1;
        // Discard synthetic `:0` padding entries emitted for `Add-Padding: true`.
        if count == 0 {
            continue;
        }
        let suf_bytes = suffix_str.as_bytes();
        for (idx, target) in target_suffixes.iter().enumerate() {
            if bool::from(suf_bytes.ct_eq(*target))
                && let Some(slot) = matched_counts.get_mut(idx)
            {
                *slot = slot.saturating_add(count);
            }
        }
    }

    if valid_lines < MIN_PADDED_HIBP_LINES {
        return unavailable();
    }
    matched_counts
        .into_iter()
        .map(|matched_count| {
            if matched_count == 0 {
                HibpStatus::Clean
            } else if matched_count <= HIGH_BREACH_THRESHOLD {
                HibpStatus::Breached {
                    count_bucket: CountBucket::Low,
                }
            } else {
                HibpStatus::Breached {
                    count_bucket: CountBucket::High,
                }
            }
        })
        .collect()
}

/// Strictly parses an HIBP range response and checks `target_suffix` in constant time.
/// - Drops all `:0` padding lines (`Add-Padding: true`).
/// - Rejects empty, oversized (`> 512 KiB`), non-UTF8, truncated, or non-hex lines strictly as
///   `HibpStatus::Unavailable` (NEVER `Clean`!).
#[must_use]
pub fn evaluate_hibp_range_response(body: &[u8], target_suffix: &[u8; 35]) -> HibpStatus {
    evaluate_hibp_range_group(body, None, &[target_suffix])
        .into_iter()
        .next()
        .unwrap_or(HibpStatus::Unavailable)
}

fn is_valid_suffix_35(bytes: &[u8]) -> bool {
    bytes.len() == 35 && bytes.iter().all(|b| is_upper_hex(*b))
}

fn parse_strict_u64(raw: &str) -> Option<u64> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u64>().ok()
}

fn is_upper_hex(b: u8) -> bool {
    b.is_ascii_digit() || matches!(b, b'A'..=b'F')
}

const fn upper_hex_nibble(n: u8) -> u8 {
    match n {
        0..=9 => b'0' + n,
        10..=15 => b'A' + (n - 10),
        _ => b'0',
    }
}
