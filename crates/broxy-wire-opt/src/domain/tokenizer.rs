//! Calibrated BPE token estimator and exact prefix-cache metrics.
//!
//! NOTE: Neither `tiktoken` nor `tokenizers` is available in this offline environment.
//! [`tokenize_calibrated`] uses deterministic pre-tokenization rules modeled on OpenAI
//! `o200k_base` / `cl100k_base` (letter/digit splitting, 3-digit numeric chunks, 2-char hex
//! shattering, and conservative Cyrillic chunking) and preserves exact byte concatenation.

use serde::{Deserialize, Serialize};

use super::error::WireOptError;

/// Minimum prompt prefix before block-aligned caching activates (OpenAI-style 1024 tokens).
pub const MIN_CACHE_BLOCK_PREFIX_TOKENS: usize = 1024;
/// Fixed block granularity for block-aligned prompt caching (OpenAI-style 128 tokens).
pub const CACHE_BLOCK_SIZE_TOKENS: usize = 128;

/// Calibrated tokenizer profile used when native BPE libraries are unavailable offline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenizationProfile {
    /// Modeled on `o200k_base`: Cyrillic ~3 chars/token, ASCII ~6-8 chars/token, digits 3/token, hex 2/token.
    O200kCalibrated,
    /// Conservative `cl100k_base` cross-check: Cyrillic ~2 chars/token, ASCII ~5 chars/token, digits 3/token, hex 2/token.
    Cl100kCalibrated,
}

impl TokenizationProfile {
    /// Human-readable identifier used in reports and JSON exports.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::O200kCalibrated => "o200k_calibrated_offline",
            Self::Cl100kCalibrated => "cl100k_calibrated_offline",
        }
    }

    const fn cyrillic_chunk_chars(self) -> usize {
        match self {
            Self::O200kCalibrated => 3,
            Self::Cl100kCalibrated => 2,
        }
    }

    const fn ascii_word_chunk_chars(self) -> usize {
        match self {
            Self::O200kCalibrated => 8,
            Self::Cl100kCalibrated => 5,
        }
    }
}

/// Prefix-cache statistics for a single API turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnCacheStat {
    pub turn: u32,
    pub wire_bytes: usize,
    pub total_tokens: usize,
    pub byte_lcp: usize,
    pub cached_tokens: usize,
    pub uncached_tokens: usize,
    pub block_aligned_cached_tokens: usize,
    /// Exact integer cost index scaled by 10: `uncached * 10 + cached * 1` (90% cache discount).
    pub billable_cost_tenths: usize,
}

/// Cumulative prefix-cache metrics across a multi-turn transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefixCacheMetrics {
    pub profile: TokenizationProfile,
    pub total_wire_bytes: usize,
    pub total_tokens: usize,
    pub total_cached_tokens: usize,
    pub total_uncached_tokens: usize,
    pub total_block_aligned_cached_tokens: usize,
    pub total_billable_cost_tenths: usize,
    /// Exact token-prefix cache hit rate across turns 2..=N, scaled by 100 (basis points).
    pub followup_cache_hit_bps: u32,
    /// Exact token-prefix cache hit rate across all turns 1..=N, scaled by 100 (basis points).
    pub overall_cache_hit_bps: u32,
    pub per_turn: Vec<TurnCacheStat>,
}

/// Side-by-side comparison proving naive re-numbering breaks prompt caching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheComparison {
    pub naive_renumbering: PrefixCacheMetrics,
    pub append_only: PrefixCacheMetrics,
}

/// Byte length of the longest common prefix of two UTF-8 strings.
#[must_use]
pub fn common_byte_prefix_len(a: &str, b: &str) -> usize {
    a.bytes().zip(b.bytes()).take_while(|(x, y)| x == y).count()
}

/// Token count of the longest common prefix of two token sequences.
#[must_use]
pub fn common_token_prefix_len(a: &[String], b: &[String]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

/// Returns the calibrated token count for `text` under `profile`.
#[must_use]
pub fn estimate_tokens(text: &str, profile: TokenizationProfile) -> usize {
    tokenize_calibrated(text, profile).len()
}

/// Tokenizes `text` into deterministic pseudo-tokens whose concatenation equals `text`.
#[must_use]
pub fn tokenize_calibrated(text: &str, profile: TokenizationProfile) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut idx = 0;
    while idx < text.len() {
        let Some(rest) = text.get(idx..) else {
            break;
        };
        let Some(ch) = rest.chars().next() else {
            break;
        };
        if ch == ' ' {
            let space_run = count_while(rest, |c| c == ' ');
            if space_run == 1 && rest.len() > 1 {
                let next_idx = idx + 1;
                if let Some(after) = text.get(next_idx..) {
                    let next_len = next_token_byte_len(after, profile);
                    if let Some(tok) = text.get(idx..next_idx + next_len) {
                        tokens.push(tok.to_string());
                        idx = next_idx + next_len;
                        continue;
                    }
                }
            }
            if let Some(tok) = text.get(idx..idx + space_run) {
                tokens.push(tok.to_string());
            }
            idx += space_run;
            continue;
        }
        let step = next_token_byte_len(rest, profile);
        if let Some(tok) = text.get(idx..idx + step) {
            tokens.push(tok.to_string());
        }
        idx += step;
    }
    tokens
}

fn next_token_byte_len(rest: &str, profile: TokenizationProfile) -> usize {
    let Some(ch) = rest.chars().next() else {
        return 0;
    };
    if ch == '\n' || ch == '\r' || ch == '\t' {
        return ch.len_utf8();
    }
    if ch == '{' && rest.starts_with("{{") {
        return 2;
    }
    if ch == '}' && rest.starts_with("}}") {
        return 2;
    }
    if ch.is_ascii_alphanumeric() {
        let run_len = count_while(rest, |c| c.is_ascii_alphanumeric());
        let run = rest.get(..run_len).unwrap_or("");
        if is_hex_shatter_run(run) {
            return run_len.min(2);
        }
        if ch.is_ascii_digit() {
            return count_while(rest, |c| c.is_ascii_digit()).min(3);
        }
        return count_while(rest, |c| c.is_ascii_alphabetic())
            .min(profile.ascii_word_chunk_chars());
    }
    if is_cyrillic(ch) {
        return take_chars_byte_len(rest, is_cyrillic, profile.cyrillic_chunk_chars());
    }
    ch.len_utf8()
}

fn is_hex_shatter_run(run: &str) -> bool {
    if run.len() < 8 || !run.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let has_digit = run.bytes().any(|b| b.is_ascii_digit());
    let has_hex_letter = run.bytes().any(|b| matches!(b, b'a'..=b'f' | b'A'..=b'F'));
    (has_digit && has_hex_letter) || run.len() >= 24
}

fn is_cyrillic(ch: char) -> bool {
    ('\u{0400}'..='\u{04FF}').contains(&ch)
}

fn count_while(s: &str, pred: impl Fn(char) -> bool) -> usize {
    s.chars()
        .take_while(|c| pred(*c))
        .map(char::len_utf8)
        .sum()
}

fn take_chars_byte_len(s: &str, pred: impl Fn(char) -> bool, max_chars: usize) -> usize {
    s.chars()
        .take(max_chars)
        .take_while(|c| pred(*c))
        .map(char::len_utf8)
        .sum()
}

/// Computes exact byte- and token-level prefix-cache statistics across cumulative turn prompts.
pub fn compute_prefix_cache_metrics(
    turn_prompts: &[String],
    profile: TokenizationProfile,
) -> Result<PrefixCacheMetrics, WireOptError> {
    if turn_prompts.is_empty() {
        return Err(WireOptError::EmptyTranscript);
    }
    let mut per_turn = Vec::with_capacity(turn_prompts.len());
    let mut prev_text: Option<&str> = None;
    let mut prev_tokens: Vec<String> = Vec::new();
    let mut total_wire_bytes = 0usize;
    let mut total_tokens = 0usize;
    let mut total_cached_tokens = 0usize;
    let mut total_uncached_tokens = 0usize;
    let mut total_block_aligned_cached_tokens = 0usize;
    let mut total_billable_cost_tenths = 0usize;
    let mut followup_total = 0usize;
    let mut followup_cached = 0usize;

    for (idx, prompt) in turn_prompts.iter().enumerate() {
        let tokens = tokenize_calibrated(prompt, profile);
        let (byte_lcp, cached_tokens) = match prev_text {
            Some(prev) => (
                common_byte_prefix_len(prev, prompt),
                common_token_prefix_len(&prev_tokens, &tokens),
            ),
            None => (0, 0),
        };
        let block_aligned = if cached_tokens >= MIN_CACHE_BLOCK_PREFIX_TOKENS {
            (cached_tokens / CACHE_BLOCK_SIZE_TOKENS) * CACHE_BLOCK_SIZE_TOKENS
        } else {
            0
        };
        let turn_total = tokens.len();
        let uncached = turn_total.saturating_sub(cached_tokens);
        let cost_tenths = uncached.saturating_mul(10).saturating_add(cached_tokens);
        if idx > 0 {
            followup_total = followup_total.saturating_add(turn_total);
            followup_cached = followup_cached.saturating_add(cached_tokens);
        }
        total_wire_bytes = total_wire_bytes.saturating_add(prompt.len());
        total_tokens = total_tokens.saturating_add(turn_total);
        total_cached_tokens = total_cached_tokens.saturating_add(cached_tokens);
        total_uncached_tokens = total_uncached_tokens.saturating_add(uncached);
        total_block_aligned_cached_tokens =
            total_block_aligned_cached_tokens.saturating_add(block_aligned);
        total_billable_cost_tenths = total_billable_cost_tenths.saturating_add(cost_tenths);
        let turn_num = u32::try_from(idx + 1).map_err(|_| WireOptError::CounterExhausted('T'))?;
        per_turn.push(TurnCacheStat {
            turn: turn_num,
            wire_bytes: prompt.len(),
            total_tokens: turn_total,
            byte_lcp,
            cached_tokens,
            uncached_tokens: uncached,
            block_aligned_cached_tokens: block_aligned,
            billable_cost_tenths: cost_tenths,
        });
        prev_text = Some(prompt.as_str());
        prev_tokens = tokens;
    }

    Ok(PrefixCacheMetrics {
        profile,
        total_wire_bytes,
        total_tokens,
        total_cached_tokens,
        total_uncached_tokens,
        total_block_aligned_cached_tokens,
        total_billable_cost_tenths,
        followup_cache_hit_bps: ratio_bps(followup_cached, followup_total),
        overall_cache_hit_bps: ratio_bps(total_cached_tokens, total_tokens),
        per_turn,
    })
}

fn ratio_bps(numerator: usize, denominator: usize) -> u32 {
    if denominator == 0 {
        return 0;
    }
    let num = u128::try_from(numerator).unwrap_or(0);
    let den = u128::try_from(denominator).unwrap_or(1);
    let scaled = num.saturating_mul(10_000) / den;
    u32::try_from(scaled).unwrap_or(10_000)
}
