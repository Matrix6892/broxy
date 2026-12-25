//! Location, scrubbed excerpts, and multi-line context extraction for triage frames.

use super::super::diagnostics::{BlockKind, advance_block, is_assert_continuation};
use super::super::window::LineMap;
use super::ReportMode;
use super::scrub::scrub_prose;

const MAX_BLOCK_SCAN: usize = 24;

/// Type-level privacy & length guard: every triage excerpt must pass through `scrub_prose` (P3).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(transparent)]
pub(super) struct ScrubbedExcerpt(String);

impl ScrubbedExcerpt {
    pub(super) fn from_raw(raw: &str, incomplete: &mut bool) -> Option<Self> {
        let (scrubbed, clipped) = scrub_prose(raw, ReportMode::Triage);
        *incomplete |= clipped;
        (!scrubbed.is_empty()).then_some(Self(scrubbed))
    }

    pub(super) fn as_str(&self) -> &str {
        &self.0
    }
}

pub(super) fn contiguous_next<'a>(
    lines: &'a [&'a str],
    map: &LineMap,
    idx: usize,
) -> Option<&'a str> {
    let next = lines.get(idx + 1).copied()?;
    (map.source(idx + 1).checked_add(1) == Some(map.source(idx + 2))).then_some(next)
}

pub(super) fn collect_rustc_excerpt(
    lines: &[&str],
    map: &LineMap,
    idx: usize,
    incomplete: &mut bool,
) -> (Option<ScrubbedExcerpt>, usize) {
    let head = lines.get(idx).copied().unwrap_or("");
    let mut parts = Vec::new();
    if let Some(msg) = rustc_headline(head) {
        parts.push(msg.to_owned());
    }
    let mut cur = idx;
    let mut scanned = 0;
    while scanned < MAX_BLOCK_SCAN
        && let Some(next) = contiguous_next(lines, map, cur)
        && advance_block(BlockKind::Rustc, next).is_some()
    {
        cur += 1;
        scanned += 1;
        let trimmed = next.trim_start();
        if let Some(rest) = trimmed.strip_prefix("= ") {
            parts.push(rest.trim().to_owned());
        } else if trimmed.starts_with("help:") || trimmed.starts_with("note:") {
            parts.push(trimmed.trim().to_owned());
        } else if let Some(bar) = trimmed.strip_prefix("| ")
            && let Some((_, detail)) = bar.rsplit_once('^')
        {
            let detail = detail.trim();
            if !detail.is_empty() {
                parts.push(detail.to_owned());
            }
        }
    }
    if contiguous_next(lines, map, cur)
        .is_some_and(|n| advance_block(BlockKind::Rustc, n).is_some())
    {
        *incomplete = true;
    }
    if parts.is_empty() {
        return (None, cur + 1);
    }
    (
        ScrubbedExcerpt::from_raw(&parts.join(" | "), incomplete),
        cur + 1,
    )
}

fn rustc_headline(line: &str) -> Option<&str> {
    if let Some((_, tail)) = line.split_once("error[E")
        && let Some((digits, rest)) = tail.split_at_checked(4)
        && digits.bytes().all(|c| c.is_ascii_digit())
        && let Some(after) = rest.strip_prefix(']')
    {
        let msg = after.strip_prefix(':').unwrap_or(after).trim();
        return (!msg.is_empty()).then_some(msg);
    }
    let msg = line.trim();
    (!msg.is_empty()).then_some(msg)
}

pub(super) fn collect_assert_excerpt(
    lines: &[&str],
    map: &LineMap,
    idx: usize,
    incomplete: &mut bool,
) -> (Option<ScrubbedExcerpt>, usize) {
    let head = lines.get(idx).copied().unwrap_or("").trim();
    let mut parts = vec![head.to_owned()];
    let mut cur = idx;
    let mut scanned = 0;
    while scanned < MAX_BLOCK_SCAN
        && let Some(next) = contiguous_next(lines, map, cur)
        && is_assert_continuation(next)
    {
        cur += 1;
        scanned += 1;
        parts.push(next.trim().to_owned());
    }
    if contiguous_next(lines, map, cur).is_some_and(is_assert_continuation) {
        *incomplete = true;
    }
    (
        ScrubbedExcerpt::from_raw(&parts.join(" | "), incomplete),
        cur + 1,
    )
}

pub(super) fn extract_location(
    line: &str,
) -> Option<(Option<String>, Option<usize>, Option<usize>)> {
    for token in line.split_whitespace() {
        let clean = token
            .trim_matches(|c: char| {
                matches!(c, '\'' | '"' | '`' | '(' | ')' | '[' | ']' | ',' | ';')
            })
            .trim_end_matches(':');
        let parts: Vec<&str> = clean.split(':').collect();
        if let Some((last, head)) = parts.split_last()
            && !head.is_empty()
            && let Ok(n) = last.parse::<usize>()
            && n > 0
        {
            if let Some((prev, prefix)) = head.split_last()
                && !prefix.is_empty()
                && let Ok(p) = prev.parse::<usize>()
                && p > 0
            {
                return Some((safe_repo_path(&prefix.join(":")), Some(p), Some(n)));
            }
            let path = head.join(":");
            if let Some(file) = safe_repo_path(&path) {
                return Some((Some(file), Some(n), None));
            }
        }
    }
    let words: Vec<&str> = line.split_whitespace().collect();
    let (mut file, mut line_no, mut col_no) = (None, None, None);
    for pair in words.windows(2) {
        if let [label, raw_val] = pair {
            if label.eq_ignore_ascii_case("file") {
                file = safe_repo_path(
                    raw_val.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';')),
                );
            }
            let num = raw_val.trim_end_matches([',', ':', '.', ')']);
            if label.eq_ignore_ascii_case("line")
                && let Ok(n) = num.parse::<usize>()
                && n > 0
            {
                line_no = Some(n);
            } else if (label.eq_ignore_ascii_case("column") || label.eq_ignore_ascii_case("col"))
                && let Ok(n) = num.parse::<usize>()
                && n > 0
            {
                col_no = Some(n);
            }
        }
    }
    line_no.map(|n| (file, Some(n), col_no))
}

pub(super) fn safe_repo_path(raw: &str) -> Option<String> {
    let p = raw.strip_prefix("./").unwrap_or(raw);
    if p.is_empty()
        || p.len() > 64
        || p.starts_with(['/', '~', '$', '.'])
        || p.contains("..")
        || p.contains(['\\', '@', ':'])
        || !p
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        return None;
    }
    const ROOTS: &[&str] = &[
        "src/",
        "crates/",
        "tests/",
        "tools/",
        "docs/",
        "config/",
        "scripts/",
        "app/",
        "lib/",
        "pkg/",
        "cmd/",
        "migrations/",
    ];
    const EXTS: &[&str] = &[
        ".rs", ".py", ".ts", ".js", ".go", ".toml", ".yaml", ".yml", ".json", ".sql", ".sh", ".md",
    ];
    (ROOTS.iter().any(|r| p.starts_with(r))
        || (!p.contains('/') && EXTS.iter().any(|e| p.ends_with(e))))
    .then(|| p.to_owned())
}
