//! Bounded O(1) zero-counter disambiguation with 0-indexed entity protection.

const MAX_IDENT_SCAN: usize = 48;
const MAX_SPACE_SCAN: usize = 64;
const MAX_WORD_SCAN: usize = 64;
const MAX_NUM_SCAN: usize = 16;

/// Ignore only the counter attached to this marker. Other markers on the line still count.
/// Strictly O(1) per call by bounding identifier, whitespace, and neighbor-word scans.
pub(super) fn zero_count_at(lower: &str, start: usize, len: usize) -> bool {
    zero_after(lower, start, len) || zero_before(lower, start)
}

pub(super) fn zero_after(lower: &str, start: usize, len: usize) -> bool {
    let Some(after_raw) = start.checked_add(len).and_then(|end| lower.get(end..)) else {
        return false;
    };
    let Some(after_ident) = skip_bounded_ident_prefix(after_raw) else {
        return false;
    };
    let Some(trimmed) = skip_bounded_spaces(after_ident) else {
        return false;
    };
    let value = if let Some(rest) = trimmed.strip_prefix(['=', ':']) {
        rest
    } else if lower.get(start..start.saturating_add(len)) == Some("error")
        && after_raw.starts_with(char::is_whitespace)
        && lower
            .get(..start)
            .and_then(prev_word)
            .is_some_and(|(_, w)| w.trim_start_matches(['(', '[']) == "os")
    {
        after_raw
    } else {
        return false;
    };
    let Some(val_trimmed) = skip_bounded_spaces(value) else {
        return false;
    };
    let window_end = val_trimmed.floor_char_boundary(val_trimmed.len().min(MAX_NUM_SCAN));
    let piece = val_trimmed
        .get(..window_end)
        .unwrap_or("")
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']'))
        .next()
        .unwrap_or("");
    if piece.len() == window_end
        && val_trimmed
            .get(window_end..)
            .and_then(|rest| rest.chars().next())
            .is_some_and(|c| !c.is_whitespace() && !matches!(c, ',' | ';' | ')' | ']'))
    {
        return false;
    }
    let number = piece.trim_end_matches('.');
    !number.is_empty() && number.bytes().all(|b| b == b'0')
}

fn zero_before(lower: &str, start: usize) -> bool {
    let before = lower.get(..start).unwrap_or("");
    let Some(before_ident) = skip_bounded_ident_suffix(before) else {
        return false;
    };
    if !before_ident.ends_with(char::is_whitespace) {
        return false;
    }
    let Some((rest1, last)) = prev_word(before_ident) else {
        return false;
    };
    if is_zero_counter(rest1, last) {
        return true;
    }
    // Handle "0 <plural> <marker>" counters (e.g. "0 requests timed out", "0 assertions failed"),
    // while keeping 0-indexed entity failures like "worker 0 requests timed out".
    if last.len() >= 2
        && last.ends_with('s')
        && last.bytes().all(|b| b.is_ascii_alphabetic())
        && let Some((rest2, prev)) = prev_word(rest1)
    {
        return is_zero_counter(rest2, prev);
    }
    false
}

fn is_zero_counter(rest: &str, token: &str) -> bool {
    let wrapped = token.starts_with(['(', '[']);
    let number = token.trim_start_matches(['(', '[']);
    if number.is_empty() || !number.bytes().all(|b| b == b'0') {
        return false;
    }
    if !wrapped && prev_word(rest).is_some_and(|(_, label)| is_entity_index_label(label)) {
        return false;
    }
    true
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn skip_bounded_ident_prefix(s: &str) -> Option<&str> {
    let count = s
        .as_bytes()
        .iter()
        .take(MAX_IDENT_SCAN + 1)
        .take_while(|&&b| is_ident_byte(b))
        .count();
    (count <= MAX_IDENT_SCAN).then(|| s.get(count..)).flatten()
}

fn skip_bounded_ident_suffix(s: &str) -> Option<&str> {
    let count = s
        .as_bytes()
        .iter()
        .rev()
        .take(MAX_IDENT_SCAN + 1)
        .take_while(|&&b| is_ident_byte(b))
        .count();
    (count <= MAX_IDENT_SCAN)
        .then(|| s.len().checked_sub(count).and_then(|cut| s.get(..cut)))
        .flatten()
}

fn skip_bounded_spaces(s: &str) -> Option<&str> {
    let mut skipped = 0usize;
    for (idx, ch) in s.char_indices() {
        if !ch.is_whitespace() {
            return s.get(idx..);
        }
        skipped += 1;
        if skipped > MAX_SPACE_SCAN {
            return None;
        }
    }
    Some("")
}

fn prev_word(s: &str) -> Option<(&str, &str)> {
    let mut spaces = 0usize;
    let mut word_end = None;
    for (idx, ch) in s.char_indices().rev() {
        if ch.is_whitespace() {
            spaces += 1;
            if spaces > MAX_SPACE_SCAN {
                return None;
            }
        } else {
            word_end = Some(idx + ch.len_utf8());
            break;
        }
    }
    let end = word_end?;
    let prefix = s.get(..end)?;
    let mut chars = 0usize;
    let mut word_start = 0usize;
    for (idx, ch) in prefix.char_indices().rev() {
        if ch.is_whitespace() {
            word_start = idx + ch.len_utf8();
            break;
        }
        chars += 1;
        if chars > MAX_WORD_SCAN {
            return None;
        }
    }
    Some((s.get(..word_start)?, s.get(word_start..end)?))
}

fn is_entity_index_label(word: &str) -> bool {
    if word.ends_with([':', ',', ';', '.']) {
        return false;
    }
    matches!(
        word.trim_matches(|c: char| !c.is_ascii_alphanumeric()),
        "worker"
            | "node"
            | "shard"
            | "slot"
            | "core"
            | "cpu"
            | "gpu"
            | "disk"
            | "port"
            | "rank"
            | "attempt"
            | "step"
            | "stage"
            | "phase"
            | "exit"
            | "code"
            | "status"
            | "line"
            | "id"
            | "peer"
            | "host"
            | "pod"
            | "job"
            | "task"
            | "thread"
            | "replica"
            | "partition"
            | "server"
            | "client"
            | "instance"
            | "container"
            | "backend"
            | "upstream"
            | "channel"
            | "stream"
            | "conn"
            | "batch"
            | "chunk"
            | "test"
            | "case"
            | "proc"
            | "process"
    )
}
