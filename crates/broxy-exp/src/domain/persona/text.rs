pub(super) fn contains_word_prefix(lower_text: &str, keyword: &str) -> bool {
    let mut cursor = 0usize;
    while let Some(rel) = lower_text.get(cursor..).and_then(|s| s.find(keyword)) {
        let pos = cursor + rel;
        let boundary_before = pos == 0
            || lower_text
                .get(..pos)
                .and_then(|s| s.chars().next_back())
                .is_some_and(|c| !c.is_alphabetic());
        if boundary_before {
            return true;
        }
        cursor = pos + keyword.len();
    }
    false
}

pub(super) fn take_inline_term(rest: &str) -> Option<(String, usize)> {
    if let Some(after_quote) = rest.strip_prefix('"') {
        let close = after_quote.find('"')?;
        let term = after_quote.get(..close)?.to_string();
        if term.is_empty() {
            return None;
        }
        return Some((term, close + 2));
    }
    let mut len = 0usize;
    for ch in rest.chars() {
        if ch.is_alphanumeric() || matches!(ch, '_' | '-') {
            len += ch.len_utf8();
        } else {
            break;
        }
    }
    if len == 0 {
        return None;
    }
    let term = rest.get(..len)?.to_string();
    Some((term, len))
}

/// Word-bounded Unicode case-insensitive replacement using identical per-character case folding
/// on both `needle` and `text` (normalizing Greek final sigma `ς` -> `σ`) while tracking exact
/// source-character origins so expanding codepoints (e.g. `İ` -> `i\u{0307}`) never disable
/// case-insensitive matching.
pub(super) fn replace_word_bounded_ci(
    text: &str,
    needle: &str,
    replacement: &str,
) -> (String, usize) {
    let needle_chars: Vec<char> = needle.chars().flat_map(fold_char).collect();
    if needle_chars.is_empty() {
        return (text.to_string(), 0);
    }
    let src_chars: Vec<char> = text.chars().collect();
    let mut lower_chars: Vec<char> = Vec::with_capacity(src_chars.len());
    let mut lower_origin: Vec<usize> = Vec::with_capacity(src_chars.len());
    let mut src_to_lower: Vec<usize> = Vec::with_capacity(src_chars.len());

    for (src_idx, &ch) in src_chars.iter().enumerate() {
        src_to_lower.push(lower_chars.len());
        for lch in fold_char(ch) {
            lower_chars.push(lch);
            lower_origin.push(src_idx);
        }
    }

    let mut out = String::with_capacity(text.len());
    let mut count = 0usize;
    let mut src_idx = 0usize;
    let nlen = needle_chars.len();

    while let Some((&current, &lo_start)) = src_chars.get(src_idx).zip(src_to_lower.get(src_idx)) {
        let lo_end = lo_start.saturating_add(nlen);
        let matches_here = lo_end <= lower_chars.len()
            && lower_chars.get(lo_start..lo_end) == Some(needle_chars.as_slice());
        let aligned_end = matches_here
            && (lo_end == lower_origin.len()
                || lower_origin.get(lo_end) != lower_origin.get(lo_end.saturating_sub(1)));

        if aligned_end {
            let src_end = lower_origin.get(lo_end).copied().unwrap_or(src_chars.len());
            let left_ok = src_idx
                .checked_sub(1)
                .and_then(|i| src_chars.get(i))
                .is_none_or(|&c| !is_word_char(c));
            let right_ok = src_chars.get(src_end).is_none_or(|&c| !is_word_char(c));
            if left_ok && right_ok {
                out.push_str(replacement);
                count += 1;
                src_idx = src_end;
                continue;
            }
        }
        out.push(current);
        src_idx += 1;
    }
    (out, count)
}

fn fold_char(ch: char) -> std::char::ToLowercase {
    let normalized = if ch == 'ς' { 'σ' } else { ch };
    normalized.to_lowercase()
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}
