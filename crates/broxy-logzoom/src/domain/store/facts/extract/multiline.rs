//! String-aware brace framing for multiline JSON objects and arrays within contiguous rows.

use super::super::super::super::window::LINE_CLIPPED_MARKER;
use super::super::json::{self, SpannedNode};

const MAX_MULTILINE_SPAN: usize = 64;

pub(super) enum FramedJson {
    NotJson,
    Incomplete,
    Complete {
        start: usize,
        end: usize,
        node: SpannedNode,
    },
}

#[derive(Default, PartialEq, Eq)]
enum JsonCursor {
    #[default]
    Structure,
    String,
    Escape,
    Invalid,
}

#[derive(Default)]
struct DelimBalance {
    braces: usize,
    brackets: usize,
    opened: bool,
    cursor: JsonCursor,
}

impl DelimBalance {
    fn feed_line(&mut self, text: &str) {
        for ch in text.chars() {
            match self.cursor {
                JsonCursor::Escape => {
                    self.cursor = JsonCursor::String;
                    continue;
                }
                JsonCursor::String => {
                    if ch == '\\' {
                        self.cursor = JsonCursor::Escape;
                    } else if ch == '"' {
                        self.cursor = JsonCursor::Structure;
                    }
                    continue;
                }
                JsonCursor::Invalid => return,
                JsonCursor::Structure => {}
            }
            match ch {
                '"' => self.cursor = JsonCursor::String,
                '{' => {
                    self.opened = true;
                    self.braces += 1;
                }
                '[' => {
                    self.opened = true;
                    self.brackets += 1;
                }
                '}' => {
                    if let Some(next) = self.braces.checked_sub(1) {
                        self.braces = next;
                    } else {
                        self.cursor = JsonCursor::Invalid;
                        return;
                    }
                }
                ']' => {
                    if let Some(next) = self.brackets.checked_sub(1) {
                        self.brackets = next;
                    } else {
                        self.cursor = JsonCursor::Invalid;
                        return;
                    }
                }
                _ => {}
            }
        }
    }

    const fn is_closed(&self) -> bool {
        self.opened && matches!(self.cursor, JsonCursor::Structure) && self.braces == 0 && self.brackets == 0
    }
}

pub(super) fn frame_multiline_json(
    rows: &[(usize, &str)],
    idx: usize,
    radius: usize,
) -> FramedJson {
    let Some(&(_, hit_text)) = rows.get(idx) else {
        return FramedJson::NotJson;
    };
    let trimmed = hit_text.trim();
    // A severity tag begins with a bracket but cannot start a JSON array.
    if let Some(tag) = trimmed.split_whitespace().next()
        && tag.starts_with('[')
        && tag.ends_with(']')
        && tag.len() > 2
        && tag.trim_matches(['[', ']']).bytes().all(|b| b.is_ascii_uppercase())
    {
        return FramedJson::NotJson;
    }
    let looks_json = trimmed.starts_with('{')
        || trimmed.starts_with('[')
        || (trimmed.starts_with('"')
            && (trimmed.contains(':') || trimmed.ends_with(',') || trimmed.ends_with('"')));
    if !looks_json {
        return FramedJson::NotJson;
    }
    let scan_back = radius.saturating_mul(2).clamp(radius, MAX_MULTILINE_SPAN);
    let candidates = collect_open_candidates(rows, idx, scan_back);
    let max_forward = radius.saturating_mul(2).clamp(radius, MAX_MULTILINE_SPAN);

    for start in candidates {
        match balance_from(rows, start, idx, max_forward) {
            BalanceOutcome::BeforeTarget => continue,
            BalanceOutcome::Incomplete => return FramedJson::Incomplete,
            BalanceOutcome::Closed(end) => {
                let Some(slice) = rows.get(start..=end) else {
                    return FramedJson::Incomplete;
                };
                if slice.iter().any(|&(_, s)| s.contains(LINE_CLIPPED_MARKER)) {
                    return FramedJson::Incomplete;
                }
                return match json::parse_multiline(slice) {
                    Some(node) => FramedJson::Complete { start, end, node },
                    None => FramedJson::Incomplete,
                };
            }
        }
    }
    FramedJson::Incomplete
}

enum BalanceOutcome {
    BeforeTarget,
    Incomplete,
    Closed(usize),
}

fn collect_open_candidates(rows: &[(usize, &str)], idx: usize, max_back: usize) -> Vec<usize> {
    let mut found = Vec::new();
    let mut cur = idx;
    for step in 0..=max_back {
        let Some(&(line, text)) = rows.get(cur) else {
            break;
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            break;
        }
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            found.push(cur);
        }
        if step == max_back || cur == 0 {
            break;
        }
        let Some(&(prev_line, prev_text)) = rows.get(cur - 1) else {
            break;
        };
        if prev_line.saturating_add(1) != line || prev_text.trim().is_empty() {
            break;
        }
        cur -= 1;
    }
    found.reverse();
    found
}

fn balance_from(
    rows: &[(usize, &str)],
    start: usize,
    target_idx: usize,
    max_forward: usize,
) -> BalanceOutcome {
    let mut bal = DelimBalance::default();
    let limit = target_idx
        .saturating_add(max_forward)
        .min(rows.len().saturating_sub(1));
    let mut prev_line = match rows.get(start) {
        Some(&(n, _)) => n,
        None => return BalanceOutcome::Incomplete,
    };

    for cur in start..=limit {
        let Some(&(line, text)) = rows.get(cur) else {
            return BalanceOutcome::Incomplete;
        };
        if cur > start && (line != prev_line.saturating_add(1) || text.trim().is_empty()) {
            return BalanceOutcome::Incomplete;
        }
        prev_line = line;
        bal.feed_line(text);
        if bal.cursor == JsonCursor::Invalid {
            return BalanceOutcome::Incomplete;
        }
        if bal.is_closed() {
            if cur < target_idx {
                return BalanceOutcome::BeforeTarget;
            }
            return BalanceOutcome::Closed(cur);
        }
    }
    BalanceOutcome::Incomplete
}
