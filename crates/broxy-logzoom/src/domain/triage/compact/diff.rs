//! Exact unified-diff and combined-diff hunk accounting so folding never groups or damages
//! patch context lines even when they look like telemetry, repeats, or test progress.

enum HunkState {
    Outside,
    Unified { old_rem: usize, new_rem: usize },
    Combined { parents: Vec<usize>, new_rem: usize },
}

/// Returns a per-row protection mask when `rows` contains at least one unified or combined diff
/// hunk header, or `None` when no diff hunk headers are present (zero-allocation fast path).
pub(super) fn protected_diff_rows(rows: &[&str]) -> Option<Vec<bool>> {
    if !rows.iter().any(|row| row.starts_with("@@")) {
        return None;
    }
    let mut protected = vec![false; rows.len()];
    let mut state = HunkState::Outside;
    for (idx, &raw) in rows.iter().enumerate() {
        let line = strip_line_ending(raw);
        let (keep, next_state) = step_state(state, line);
        if keep && let Some(slot) = protected.get_mut(idx) {
            *slot = true;
        }
        state = next_state;
    }
    protected.iter().any(|&flag| flag).then_some(protected)
}

pub(super) fn is_row_protected(mask: Option<&[bool]>, idx: usize) -> bool {
    mask.and_then(|m| m.get(idx).copied()).unwrap_or(false)
}

fn strip_line_ending(raw: &str) -> &str {
    let line = raw.strip_suffix('\n').unwrap_or(raw);
    line.strip_suffix('\r').unwrap_or(line)
}

fn step_state(state: HunkState, line: &str) -> (bool, HunkState) {
    match state {
        HunkState::Outside => enter_hunk(line),
        HunkState::Unified { old_rem, new_rem } => step_unified(old_rem, new_rem, line),
        HunkState::Combined { parents, new_rem } => step_combined(parents, new_rem, line),
    }
}

fn enter_hunk(line: &str) -> (bool, HunkState) {
    if let Some((old_rem, new_rem)) = parse_unified_hunk(line) {
        let next = if old_rem > 0 || new_rem > 0 {
            HunkState::Unified { old_rem, new_rem }
        } else {
            HunkState::Outside
        };
        return (true, next);
    }
    if let Some((parents, new_rem)) = parse_combined_hunk(line) {
        let active = new_rem > 0 || parents.iter().any(|&n| n > 0);
        let next = if active {
            HunkState::Combined { parents, new_rem }
        } else {
            HunkState::Outside
        };
        return (true, next);
    }
    (false, HunkState::Outside)
}

fn step_unified(old_rem: usize, new_rem: usize, line: &str) -> (bool, HunkState) {
    match line.as_bytes().first().copied() {
        Some(b'\\') => (true, HunkState::Unified { old_rem, new_rem }),
        Some(b' ') | None if old_rem > 0 && new_rem > 0 => {
            finish_unified(old_rem - 1, new_rem - 1)
        }
        Some(b'-') if old_rem > 0 => finish_unified(old_rem - 1, new_rem),
        Some(b'+') if new_rem > 0 => finish_unified(old_rem, new_rem - 1),
        Some(_) | None => enter_hunk(line),
    }
}

fn finish_unified(old_rem: usize, new_rem: usize) -> (bool, HunkState) {
    let next = if old_rem == 0 && new_rem == 0 {
        HunkState::Outside
    } else {
        HunkState::Unified { old_rem, new_rem }
    };
    (true, next)
}

fn combined_prefix(line: &str, cols: usize) -> Option<&[u8]> {
    let bytes = line.as_bytes();
    let slice = bytes.get(..cols).unwrap_or(bytes);
    slice
        .iter()
        .all(|b| matches!(*b, b' ' | b'+' | b'-'))
        .then_some(slice)
}

fn step_combined(mut parents: Vec<usize>, mut new_rem: usize, line: &str) -> (bool, HunkState) {
    if line.starts_with('\\') {
        return (true, HunkState::Combined { parents, new_rem });
    }
    let Some(prefix) = combined_prefix(line, parents.len()) else {
        return enter_hunk(line);
    };
    let has_minus = prefix.contains(&b'-');
    let has_plus = prefix.contains(&b'+');
    if has_minus && has_plus {
        return enter_hunk(line);
    }
    let in_new = !has_minus;
    if in_new && new_rem == 0 {
        return enter_hunk(line);
    }
    for (idx, rem) in parents.iter().enumerate() {
        let ch = prefix.get(idx).copied().unwrap_or(b' ');
        if parent_consumes_line(ch, has_minus) && *rem == 0 {
            return enter_hunk(line);
        }
    }
    for (idx, rem) in parents.iter_mut().enumerate() {
        let ch = prefix.get(idx).copied().unwrap_or(b' ');
        if parent_consumes_line(ch, has_minus) {
            *rem -= 1;
        }
    }
    if in_new {
        new_rem -= 1;
    }
    let active = new_rem > 0 || parents.iter().any(|&n| n > 0);
    let next = if active {
        HunkState::Combined { parents, new_rem }
    } else {
        HunkState::Outside
    };
    (true, next)
}

fn parent_consumes_line(ch: u8, has_minus: bool) -> bool {
    if has_minus { ch == b'-' } else { ch != b'+' }
}

fn parse_unified_hunk(line: &str) -> Option<(usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let (header, tail) = rest.split_once(" @@")?;
    if !tail.is_empty() && !tail.starts_with(' ') {
        return None;
    }
    let (old_spec, new_spec) = header.split_once(" +")?;
    Some((parse_range_count(old_spec)?, parse_range_count(new_spec)?))
}

fn parse_combined_hunk(line: &str) -> Option<(Vec<usize>, usize)> {
    let at_count = line.bytes().take_while(|&b| b == b'@').count();
    if at_count < 3 {
        return None;
    }
    let after_open = line.get(at_count..)?.strip_prefix(' ')?;
    let close = format!(" {}", "@".repeat(at_count));
    let (header, tail) = after_open.split_once(&close)?;
    if !tail.is_empty() && !tail.starts_with(' ') {
        return None;
    }
    let tokens: Vec<&str> = header.split(' ').collect();
    if tokens.len() != at_count {
        return None;
    }
    let (new_tok, parent_toks) = tokens.split_last()?;
    let new_rem = parse_range_count(new_tok.strip_prefix('+')?)?;
    let mut parents = Vec::with_capacity(parent_toks.len());
    for tok in parent_toks {
        parents.push(parse_range_count(tok.strip_prefix('-')?)?);
    }
    Some((parents, new_rem))
}

fn parse_range_count(spec: &str) -> Option<usize> {
    match spec.split_once(',') {
        Some((start, count)) => {
            let _ = parse_digits(start)?;
            parse_digits(count)
        }
        None => {
            let _ = parse_digits(spec)?;
            Some(1)
        }
    }
}

fn parse_digits(raw: &str) -> Option<usize> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<usize>().ok()
}
