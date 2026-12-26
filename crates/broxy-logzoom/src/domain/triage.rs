//! Closed-world typed diagnostic triage for command transcripts.
//! Emits enumerated error codes, repo-relative coordinates, and structurally scrubbed excerpts
//! for unclassified errors, rustc diagnostics, and assert left/right context without leaking
//! private entities or hiding incompleteness.

use super::command::{ExitOutcome, Extent, ReportMode};
use super::diagnostics::{
    CodeMatch, DiagnosticKind, classify_line, is_error_line, is_python_traceback_head,
    is_rust_panic_header,
};
use super::window::{LINE_CLIPPED_MARKER, LineMap};

mod compact;
mod extract;
mod report;
mod scrub;

use compact::compact;
use extract::{
    ScrubbedExcerpt, collect_assert_excerpt, collect_rustc_excerpt, collect_test_failure_location,
    contiguous_next, extract_location, safe_repo_path, scan_traceback_block,
};
use report::{Findings, FrameKey, FrameMap, record_frame};
use scrub::has_diagnostic_substance;

pub(super) const BUDGET: usize = 16 * 1024;
const MAX_FRAMES: usize = 32;
const MAX_EXCERPT_CHARS: usize = 160;

/// Extracts typed diagnostic frames and scrubbed unclassified excerpts from a redacted transcript.
#[must_use]
pub fn triage_transcript(cleaned: &str, outcome: ExitOutcome, log_ref: Option<&str>) -> String {
    analyze(cleaned, &LineMap::default()).json(Some(outcome), log_ref, Extent::Complete, 0)
}

pub(super) fn diagnose(
    text: &str,
    outcome: Option<ExitOutcome>,
    handle: Option<&str>,
    map: &LineMap,
    extent: Extent,
    omitted_lines: usize,
    mode: ReportMode,
) -> Option<String> {
    match mode {
        ReportMode::Plain => None,
        ReportMode::Triage => Some(analyze(text, map).json(outcome, handle, extent, omitted_lines)),
        ReportMode::Agent if extent == Extent::Complete && omitted_lines == 0 && !map.has_gaps() => {
            compact(text, outcome?, handle)
        }
        ReportMode::Agent => None,
    }
}

fn analyze(cleaned: &str, map: &LineMap) -> Findings {
    let lines: Vec<&str> = cleaned.lines().collect();
    let mut frames = FrameMap::new();
    let mut error_lines = 0usize;
    let mut unclassified_errors = 0usize;
    let mut incomplete = cleaned.contains(LINE_CLIPPED_MARKER);
    let mut idx = 0;

    while let Some(&line) = lines.get(idx) {
        let Some(kind) = classify_line(line) else {
            idx += 1;
            continue;
        };
        error_lines += 1;
        if is_rust_panic_header(line)
            && let Some(next_idx) = record_panic_block(
                &lines,
                map,
                idx,
                &mut frames,
                &mut incomplete,
                &mut unclassified_errors,
            )
        {
            idx = next_idx;
            continue;
        }
        if is_python_traceback_head(line)
            && let Some(next_idx) = record_traceback_block(
                &lines,
                map,
                idx,
                &mut frames,
                &mut incomplete,
                &mut unclassified_errors,
            )
        {
            idx = next_idx;
            continue;
        }
        match kind {
            DiagnosticKind::Coded { primary, extra } => {
                idx = record_coded(&lines, map, idx, primary, extra, &mut frames, &mut incomplete);
            }
            DiagnosticKind::Unclassified => {
                idx = record_unclassified(
                    &lines,
                    map,
                    idx,
                    &mut frames,
                    &mut incomplete,
                    &mut unclassified_errors,
                );
            }
        }
    }

    let total_lines = map.source(lines.len());
    Findings {
        total_lines,
        has_gaps: total_lines > lines.len() || map.has_gaps(),
        error_lines,
        unclassified_errors,
        incomplete: incomplete || frames.len() > MAX_FRAMES,
        frames,
    }
}

fn record_panic_block(
    lines: &[&str],
    map: &LineMap,
    idx: usize,
    frames: &mut FrameMap,
    incomplete: &mut bool,
    unclassified_errors: &mut usize,
) -> Option<usize> {
    let head = *lines.get(idx)?;
    let next = contiguous_next(lines, map, idx)?;
    let seen_at = map.source(idx + 1);
    if let Some(DiagnosticKind::Coded { primary, extra }) = classify_line(next) {
        let mut codes = Vec::with_capacity(1 + extra.len());
        codes.push(primary);
        codes.extend(extra);
        if codes.iter().any(|c| c.code == "ASSERTION_FAILED") {
            let (file, line_no, col) = extract_location(head)
                .or_else(|| extract_location(next))
                .unwrap_or_default();
            let (excerpt, end_idx) = collect_assert_excerpt(lines, map, idx + 1, incomplete);
            emit_coded_group(
                frames,
                codes,
                (file, line_no, col),
                excerpt,
                Some("ASSERTION_FAILED"),
            );
            return Some(end_idx);
        }
    }
    if next.trim().is_empty() || is_error_line(next) {
        return None;
    }
    *unclassified_errors += 1;
    let combined = format!("{} | {}", head.trim(), next.trim());
    let excerpt = ScrubbedExcerpt::from_raw(&combined, incomplete);
    let (file, loc_line, col) = extract_location(head).unwrap_or_default();
    if let Some(ex) = excerpt
        && has_diagnostic_substance(ex.as_str())
    {
        record_frame(
            frames,
            FrameKey {
                category: "unclassified",
                code: "UNCLASSIFIED".into(),
                file,
                line: loc_line.or(Some(seen_at)),
                col,
                excerpt: Some(ex),
            },
        );
    } else {
        *incomplete = true;
    }
    Some(idx + 2)
}

fn record_traceback_block(
    lines: &[&str],
    map: &LineMap,
    idx: usize,
    frames: &mut FrameMap,
    incomplete: &mut bool,
    unclassified_errors: &mut usize,
) -> Option<usize> {
    let tail = scan_traceback_block(lines, map, idx, incomplete);
    let exc_idx = tail.exception_idx?;
    let exc_line = lines.get(exc_idx).copied()?;
    let seen_at = map.source(exc_idx + 1);
    let loc = tail
        .loc
        .or_else(|| extract_location(exc_line))
        .unwrap_or_default();
    match classify_line(exc_line) {
        Some(DiagnosticKind::Coded { primary, extra }) => {
            let mut codes = Vec::with_capacity(1 + extra.len());
            codes.push(primary);
            codes.extend(extra);
            let excerpt = ScrubbedExcerpt::from_raw(exc_line, incomplete);
            let owner = codes.first().map(|c| c.code.clone());
            emit_coded_group(frames, codes, loc, excerpt, owner.as_deref());
            Some(tail.end_idx)
        }
        Some(DiagnosticKind::Unclassified) | None => {
            *unclassified_errors += 1;
            let (file, loc_line, col) = loc;
            if let Some(ex) = ScrubbedExcerpt::from_raw(exc_line, incomplete)
                && has_diagnostic_substance(ex.as_str())
            {
                record_frame(
                    frames,
                    FrameKey {
                        category: "unclassified",
                        code: "UNCLASSIFIED".into(),
                        file,
                        line: loc_line.or(Some(seen_at)),
                        col,
                        excerpt: Some(ex),
                    },
                );
            } else {
                *incomplete = true;
            }
            Some(tail.end_idx)
        }
    }
}

fn record_coded(
    lines: &[&str],
    map: &LineMap,
    idx: usize,
    primary: CodeMatch,
    extra: Vec<CodeMatch>,
    frames: &mut FrameMap,
    incomplete: &mut bool,
) -> usize {
    let line = lines.get(idx).copied().unwrap_or("");
    let n = map.source(idx + 1);
    let pointer = contiguous_next(lines, map, idx).filter(|p| p.trim_start().starts_with("-->"));
    let preceding = lines.iter().take(idx).rev().take(6);
    let trace = preceding
        .enumerate()
        .take_while(|(d, p)| map.source(idx - d).checked_add(d + 1) == Some(n) && !is_error_line(p))
        .find(|(_, p)| p.trim_start().starts_with("File "));
    let mut loc = extract_location(line)
        .or_else(|| pointer.and_then(extract_location))
        .or_else(|| trace.and_then(|(_, p)| extract_location(p)))
        .or_else(|| collect_test_failure_location(lines, map, idx))
        .unwrap_or_default();

    let mut codes = Vec::with_capacity(1 + extra.len());
    codes.push(primary);
    codes.extend(extra);
    let is_rustc = codes.iter().any(|c| c.category == "rustc");
    let is_assert = codes.iter().any(|c| c.code == "ASSERTION_FAILED");
    let (excerpt, owner_code, next_idx) = if is_rustc {
        let (ex, end_idx) = collect_rustc_excerpt(lines, map, idx, incomplete);
        (ex, None, end_idx)
    } else if is_assert {
        let (ex, end_idx) = collect_assert_excerpt(lines, map, idx, incomplete);
        if loc.0.is_none()
            && let Some(last) = lines.get(end_idx.saturating_sub(1))
            && let Some(found) = extract_location(last)
        {
            loc = found;
        }
        (ex, Some("ASSERTION_FAILED"), end_idx)
    } else {
        (None, None, idx + 1)
    };
    emit_coded_group(frames, codes, loc, excerpt, owner_code);
    next_idx
}

fn emit_coded_group(
    frames: &mut FrameMap,
    codes: Vec<CodeMatch>,
    loc: (Option<String>, Option<usize>, Option<usize>),
    mut excerpt: Option<ScrubbedExcerpt>,
    owner_code: Option<&str>,
) {
    let (mut file, line_no, col) = loc;
    let total = codes.len();
    for (idx, m) in codes.into_iter().enumerate() {
        let attach = match owner_code {
            Some(code) => m.code == code,
            None => m.category == "rustc",
        };
        let key = FrameKey {
            category: m.category,
            code: m.code,
            file: if idx + 1 == total {
                file.take()
            } else {
                file.clone()
            },
            line: line_no,
            col,
            excerpt: if attach { excerpt.take() } else { None },
        };
        record_frame(frames, key);
    }
}

fn record_unclassified(
    lines: &[&str],
    map: &LineMap,
    idx: usize,
    frames: &mut FrameMap,
    incomplete: &mut bool,
    unclassified_errors: &mut usize,
) -> usize {
    let line = lines.get(idx).copied().unwrap_or("");
    let n = map.source(idx + 1);
    *unclassified_errors += 1;
    let pointer = contiguous_next(lines, map, idx).filter(|p| p.trim_start().starts_with("-->"));
    let (excerpt, next_idx) = if pointer.is_some() {
        collect_rustc_excerpt(lines, map, idx, incomplete)
    } else {
        (ScrubbedExcerpt::from_raw(line, incomplete), idx + 1)
    };
    if let Some(ex) = excerpt
        && has_diagnostic_substance(ex.as_str())
    {
        let (file, loc_line, col) = extract_location(line)
            .or_else(|| pointer.and_then(extract_location))
            .unwrap_or_default();
        record_frame(
            frames,
            FrameKey {
                category: "unclassified",
                code: "UNCLASSIFIED".into(),
                file,
                line: loc_line.or(Some(n)),
                col,
                excerpt: Some(ex),
            },
        );
    } else {
        *incomplete = true;
    }
    next_idx
}
