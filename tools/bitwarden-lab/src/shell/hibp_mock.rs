//! Offline HIBP k-Anonymity client trait and deterministic mock client (zero network I/O).

use crate::domain::hibp::{
    HibpRangeRequest, MIN_PADDED_HIBP_LINES, Sha1Prefix, sha1_hex_upper_zeroizing,
    split_sha1_prefix_suffix,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Realistic padded response line count emitted by `MockHibpClient` (`800..=1000` per HIBP spec).
pub const MOCK_PADDED_LINES: usize = MIN_PADDED_HIBP_LINES + 20;

/// Error returned by an `HibpRangeClient` implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HibpClientError {
    TransportUnavailable,
    Timeout,
    HttpStatus(u16),
}

impl fmt::Display for HibpClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TransportUnavailable => f.write_str("HIBP range client unavailable"),
            Self::Timeout => f.write_str("HIBP range client timed out"),
            Self::HttpStatus(code) => write!(f, "HIBP range HTTP status {code}"),
        }
    }
}

impl std::error::Error for HibpClientError {}

/// Abstract HIBP range client (`GET https://api.pwnedpasswords.com/range/{prefix}`,
/// mandatory `Add-Padding: true`, no cookies/PII). Tests and CLI use `MockHibpClient` only.
pub trait HibpRangeClient {
    fn fetch_range(&mut self, req: &HibpRangeRequest) -> Result<Vec<u8>, HibpClientError>;
}

/// Canned offline response mode for `MockHibpClient`.
#[derive(Debug, Clone)]
pub enum MockRangeReply {
    RawBytes(Vec<u8>),
    Error(HibpClientError),
}

/// 100% offline deterministic HIBP k-Anonymity range mock with request recording.
#[derive(Debug, Default)]
pub struct MockHibpClient {
    replies: BTreeMap<Sha1Prefix, MockRangeReply>,
    requests: Vec<HibpRangeRequest>,
}

impl MockHibpClient {
    /// Creates an empty offline mock client (unknown prefixes return valid padded clean ranges).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Populates offline HIBP fixtures from synthetic breached password lists (`High` > 100, `Low` <= 100),
    /// always including realistic `:0` padding entries simulating `Add-Padding: true`.
    #[must_use]
    pub fn from_breached_passwords(high: &[String], low: &[String]) -> Self {
        let mut per_prefix: BTreeMap<Sha1Prefix, BTreeMap<[u8; 35], u64>> = BTreeMap::new();
        for pw in high {
            insert_breach(&mut per_prefix, pw.as_bytes(), 42_500);
        }
        for pw in low {
            insert_breach(&mut per_prefix, pw.as_bytes(), 17);
        }
        let mut client = Self::new();
        for (prefix, entries) in per_prefix {
            let list: Vec<([u8; 35], u64)> = entries.into_iter().collect();
            client.insert_raw(prefix, build_padded_range(&list, MOCK_PADDED_LINES));
        }
        client
    }

    /// Injects a custom raw byte body for `prefix` (for malformed, truncated, oversized, or `:0` tests).
    pub fn insert_raw(&mut self, prefix: Sha1Prefix, body: Vec<u8>) {
        self.replies.insert(prefix, MockRangeReply::RawBytes(body));
    }

    /// Injects a transport/HTTP error for `prefix`.
    pub fn insert_error(&mut self, prefix: Sha1Prefix, err: HibpClientError) {
        self.replies.insert(prefix, MockRangeReply::Error(err));
    }

    /// Returns all requests issued to this mock client in exact call order.
    #[must_use]
    pub fn recorded_requests(&self) -> &[HibpRangeRequest] {
        &self.requests
    }
}

impl HibpRangeClient for MockHibpClient {
    fn fetch_range(&mut self, req: &HibpRangeRequest) -> Result<Vec<u8>, HibpClientError> {
        if !req.add_padding() {
            return Err(HibpClientError::HttpStatus(400));
        }
        self.requests.push(req.clone());
        match self.replies.get(&req.prefix()) {
            Some(MockRangeReply::RawBytes(bytes)) => Ok(bytes.clone()),
            Some(MockRangeReply::Error(err)) => Err(*err),
            None => Ok(default_clean_padded_range()),
        }
    }
}

fn insert_breach(
    per_prefix: &mut BTreeMap<Sha1Prefix, BTreeMap<[u8; 35], u64>>,
    secret: &[u8],
    count: u64,
) {
    let hex = sha1_hex_upper_zeroizing(secret);
    if let Ok((prefix, suffix)) = split_sha1_prefix_suffix(&hex) {
        let entry = per_prefix
            .entry(prefix)
            .or_default()
            .entry(*suffix)
            .or_insert(0);
        if count > *entry {
            *entry = count;
        }
    }
}

/// Builds a deterministic HIBP `Add-Padding: true` response with at least `total_lines` valid
/// 35-hex uppercase rows, filling unused rows with synthetic `:0` padding entries.
#[must_use]
pub fn build_padded_range(entries: &[([u8; 35], u64)], total_lines: usize) -> Vec<u8> {
    let mut occupied: BTreeSet<[u8; 35]> = BTreeSet::new();
    let mut body = String::with_capacity(total_lines * 42);
    for (suffix, count) in entries {
        occupied.insert(*suffix);
        let suf_str: String = suffix.iter().map(|b| char::from(*b)).collect();
        body.push_str(&format!("{suf_str}:{count}\r\n"));
    }
    let mut seq = 1u64;
    let mut emitted = entries.len();
    while emitted < total_lines {
        let cand = synthetic_padding_suffix(seq);
        seq = seq.saturating_add(1);
        if occupied.insert(cand) {
            let suf_str: String = cand.iter().map(|b| char::from(*b)).collect();
            body.push_str(&format!("{suf_str}:0\r\n"));
            emitted += 1;
        }
    }
    body.into_bytes()
}

fn synthetic_padding_suffix(seq: u64) -> [u8; 35] {
    let mut out = [b'0'; 35];
    let hex = format!("{seq:016X}");
    let src = hex.as_bytes();
    if let Some(dst) = out.get_mut(19..35) {
        dst.copy_from_slice(src);
    }
    out
}

fn default_clean_padded_range() -> Vec<u8> {
    let sample = [*b"11111111111111111111111111111111111"];
    let entry = (sample[0], 5u64);
    build_padded_range(&[entry], MOCK_PADDED_LINES)
}
