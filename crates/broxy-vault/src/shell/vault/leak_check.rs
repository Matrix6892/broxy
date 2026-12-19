//! Anti-oracle, zero-copy exact leak detection directly over page-locked vault buffers.
//! Secret bytes never leave [`super::MlockedBuffer`] and are never copied to unzeroized heap structures.

use super::Vault;

/// Minimum byte length of a vaulted secret eligible for exact leak matching.
/// Prevents both false positives on short words and brute-force oracle probes.
pub const MIN_VAULT_CHECK_SECRET_LEN: usize = 12;

impl Vault {
    /// Returns sorted, deduplicated 1-based line numbers in `text` that contain an exact,
    /// whole-token occurrence of any live, unexpired tainted vault entry (`>= 12` bytes).
    ///
    /// Never returns secret bytes, matched lengths, or handle IDs.
    pub fn detect_tainted_leak_lines(&mut self, text: &str, now_ms: u64) -> Vec<usize> {
        self.evict_expired(now_ms);
        let hay = text.as_bytes();
        if hay.len() < MIN_VAULT_CHECK_SECRET_LEN || self.entries.is_empty() {
            return Vec::new();
        }
        let line_starts = compute_line_starts(hay);
        let mut matched_lines = Vec::new();
        for entry in self.entries.values() {
            if !entry.handle.is_tainted() {
                continue;
            }
            let needle = entry.buffer.as_bytes();
            if needle.len() < MIN_VAULT_CHECK_SECRET_LEN || needle.len() > hay.len() {
                continue;
            }
            record_whole_token_matches(hay, needle, &line_starts, &mut matched_lines);
        }
        matched_lines.sort_unstable();
        matched_lines.dedup();
        matched_lines
    }
}

fn record_whole_token_matches(
    hay: &[u8],
    needle: &[u8],
    line_starts: &[usize],
    out: &mut Vec<usize>,
) {
    let Some(&first) = needle.first() else {
        return;
    };
    let last_start = hay.len().saturating_sub(needle.len());
    let mut offset = 0usize;
    while offset <= last_start {
        let Some(window) = hay.get(offset..=last_start) else {
            break;
        };
        let Some(rel) = window.iter().position(|&b| b == first) else {
            break;
        };
        let start = offset + rel;
        let end = start + needle.len();
        if hay.get(start..end) == Some(needle) && is_whole_token(hay, start, end) {
            let first_line = line_number_at(line_starts, start);
            let last_line = line_number_at(line_starts, end.saturating_sub(1));
            for line in first_line..=last_line {
                out.push(line);
            }
            offset = end;
        } else {
            offset = start + 1;
        }
    }
}

fn is_whole_token(hay: &[u8], start: usize, end: usize) -> bool {
    let left_ok = start == 0 || hay.get(start - 1).is_some_and(|&b| !is_token_byte(b));
    let right_ok = end == hay.len() || hay.get(end).is_some_and(|&b| !is_token_byte(b));
    left_ok && right_ok
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn compute_line_starts(bytes: &[u8]) -> Vec<usize> {
    let mut starts = vec![0];
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\n' && idx + 1 < bytes.len() {
            starts.push(idx + 1);
        }
    }
    starts
}

fn line_number_at(line_starts: &[usize], offset: usize) -> usize {
    match line_starts.binary_search(&offset) {
        Ok(idx) => idx + 1,
        Err(idx) => idx.max(1),
    }
}
