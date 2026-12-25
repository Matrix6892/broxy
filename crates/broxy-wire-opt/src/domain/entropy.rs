//! High-entropy token load analyzer quantifying raw hex/UUID/account exposure to LLM attention.

use serde::{Deserialize, Serialize};

use super::tokenizer::{TokenizationProfile, estimate_tokens};

/// High-entropy digit/hex load exposed to LLM attention (quantifies the hash/ID counting pathology).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntropyLoad {
    /// Count of raw hex digests (length >= 32, e.g. 64-char SHA-256) visible in the prompt.
    pub hex_digests_exposed: usize,
    /// Count of raw RFC-4122 UUIDs (`8-4-4-4-12` hex) visible in the prompt.
    pub uuids_exposed: usize,
    /// Count of raw 20-digit bank account numbers (`р/с`) visible in the prompt.
    pub bank_accounts_exposed: usize,
    /// Count of standalone 10/12-digit ИНН or 16-digit ОМС numbers visible in the prompt.
    pub tax_or_oms_ids_exposed: usize,
    /// Total calibrated BPE tokens belonging to raw exposed high-entropy items above.
    pub shattered_tokens: usize,
    /// Total calibrated BPE tokens belonging to opaque hex suffixes inside `{{ref:...}}` handles.
    pub handle_hex_tokens: usize,
}

/// Scans `text` for raw SHA-256/hex digests, UUIDs, 20-digit accounts, 10/12-digit ИНН,
/// 16-digit ОМС, and opaque hex IDs inside `{{ref:...}}` handles.
#[must_use]
pub fn estimate_entropy_load(text: &str, profile: TokenizationProfile) -> EntropyLoad {
    let mut load = EntropyLoad::default();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(rest) = text.get(i..)
            && rest.starts_with("{{ref:")
            && let Some(close) = rest.find("}}")
            && let Some(handle_str) = rest.get(..close + 2)
            && broxy_vault::RefHandle::parse(handle_str).is_ok()
        {
            if let Some(body) = handle_str
                .strip_prefix("{{ref:")
                .and_then(|s| s.strip_suffix("}}"))
                && let Some((_, id_and_meta)) = body.split_once('_')
            {
                let hex_id = id_and_meta.split('|').next().unwrap_or("");
                load.handle_hex_tokens = load
                    .handle_hex_tokens
                    .saturating_add(estimate_tokens(hex_id, profile));
            }
            i += close + 2;
            continue;
        }
        if let Some(uuid_str) = match_uuid_at(text, i) {
            load.uuids_exposed = load.uuids_exposed.saturating_add(1);
            load.shattered_tokens = load
                .shattered_tokens
                .saturating_add(estimate_tokens(uuid_str, profile));
            i += 36;
            continue;
        }
        if let Some(b) = bytes.get(i)
            && b.is_ascii_hexdigit()
            && !is_prev_alnum(bytes, i)
        {
            let run_end = scan_while_bytes(bytes, i, u8::is_ascii_hexdigit);
            if !is_next_alnum(bytes, run_end)
                && let Some(run) = text.get(i..run_end)
            {
                classify_hex_or_digit_run(run, profile, &mut load);
            }
            i = run_end;
            continue;
        }
        i += text
            .get(i..)
            .and_then(|s| s.chars().next())
            .map_or(1, char::len_utf8);
    }
    load
}

fn classify_hex_or_digit_run(run: &str, profile: TokenizationProfile, load: &mut EntropyLoad) {
    let all_digits = run.bytes().all(|b| b.is_ascii_digit());
    let len = run.len();
    if all_digits && len == 20 {
        load.bank_accounts_exposed = load.bank_accounts_exposed.saturating_add(1);
        load.shattered_tokens = load
            .shattered_tokens
            .saturating_add(estimate_tokens(run, profile));
    } else if all_digits && matches!(len, 10 | 12 | 16) {
        load.tax_or_oms_ids_exposed = load.tax_or_oms_ids_exposed.saturating_add(1);
        load.shattered_tokens = load
            .shattered_tokens
            .saturating_add(estimate_tokens(run, profile));
    } else if len >= 32 {
        load.hex_digests_exposed = load.hex_digests_exposed.saturating_add(1);
        load.shattered_tokens = load
            .shattered_tokens
            .saturating_add(estimate_tokens(run, profile));
    }
}

fn match_uuid_at(text: &str, start: usize) -> Option<&str> {
    let bytes = text.as_bytes();
    if is_prev_alnum(bytes, start) || is_next_alnum(bytes, start.saturating_add(36)) {
        return None;
    }
    let slice = text.get(start..start.checked_add(36)?)?;
    let sb = slice.as_bytes();
    let dashes = [8usize, 13, 18, 23];
    for (idx, b) in sb.iter().enumerate() {
        let expect_dash = dashes.contains(&idx);
        if expect_dash && *b != b'-' {
            return None;
        }
        if !expect_dash && !b.is_ascii_hexdigit() {
            return None;
        }
    }
    Some(slice)
}

fn scan_while_bytes(bytes: &[u8], start: usize, pred: fn(&u8) -> bool) -> usize {
    let mut end = start;
    while let Some(b) = bytes.get(end) {
        if !pred(b) {
            break;
        }
        end += 1;
    }
    end
}

fn is_prev_alnum(bytes: &[u8], idx: usize) -> bool {
    idx > 0 && bytes.get(idx - 1).is_some_and(u8::is_ascii_alphanumeric)
}

fn is_next_alnum(bytes: &[u8], idx: usize) -> bool {
    bytes.get(idx).is_some_and(u8::is_ascii_alphanumeric)
}
