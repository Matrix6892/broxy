//! Closed-world typed diagnostic triage for command transcripts.
//! Partitions transcripts into stream- and gap-isolated causal segments, then emits enumerated
//! error codes, repo-relative coordinates, and structurally scrubbed excerpts for unclassified
//! errors, rustc diagnostics, and Rust assert left/right context without leaking private entities
//! or hiding incompleteness.

use super::command::{ExitOutcome, Extent, ReportMode};
use super::diagnostics::{
    BlockKind, CodeMatch, DiagnosticKind, classify_line, is_error_line, is_pytest_error_line,
    is_python_traceback_head, is_rust_panic_header,
};
use super::window::{LINE_CLIPPED_MARKER, LineMap};

mod compact;
mod extract;
mod report;
mod scrub;

use compact::compact;
pub(super) use compact::scrub_agent_stream;
use extract::{
    GoSegmentState, TracebackBlock, collect_assert_excerpt, collect_rustc_excerpt,
    find_headless_python_loc, is_rustc_pointer_host, scan_go_panic_loc, scan_pytest_error_block,
    scan_traceback_block,
};
use report::{
    Findings, FrameKey, FrameMap, LineSpan, RepoLoc, ScrubbedExcerpt, SourceLoc, extract_location,
    extract_repo_location, record_frame, safe_repo_path, split_segments,
};
use scrub::has_diagnostic_substance;

pub(super) const BUDGET: usize = 16 * 1024;
const MAX_FRAMES: usize = 32;
const MAX_EXCERPT_CHARS: usize = 160;

/// Metadata describing transcript outcome, stream seam, and completeness for triage rendering.
#[derive(Clone, Copy)]
pub(super) struct TriageContext {
    pub outcome: Option<ExitOutcome>,
    pub stderr_start: usize,
    pub extent: Extent,
    pub omitted_lines: usize,
}

struct AnalysisAcc {
    frames: FrameMap,
    error_lines: usize,
    unclassified_errors: usize,
    incomplete: bool,
}

#[derive(Default)]
struct SegmentState {
    go: GoSegmentState,
    claimed_end: usize,
}

/// Extracts typed diagnostic frames and scrubbed unclassified excerpts from a redacted transcript.
#[must_use]
pub fn triage_transcript(cleaned: &str, outcome: ExitOutcome, log_ref: Option<&str>) -> String {
    analyze(cleaned, &LineMap::default(), cleaned.len()).json(
        Some(outcome), log_ref, Extent::Complete, 0,
    )
}

pub(super) fn diagnose(
    text: &str, handle: Option<&str>, map: &LineMap, ctx: TriageContext, mode: ReportMode,
) -> Option<String> {
    match mode {
        ReportMode::Plain => None,
        ReportMode::Triage => Some(
            analyze(text, map, ctx.stderr_start).json(ctx.outcome, handle, ctx.extent, ctx.omitted_lines),
        ),
        ReportMode::Agent if ctx.extent == Extent::Complete && ctx.omitted_lines == 0 && !map.has_gaps() => {
            compact(text, ctx.outcome?, ctx.stderr_start, handle)
        }
        ReportMode::Agent => None,
    }
}

fn analyze(cleaned: &str, map: &LineMap, stderr_start: usize) -> Findings {
    let (spans, segments) = split_segments(cleaned, map, stderr_start);
    let mut acc = AnalysisAcc {
        frames: FrameMap::new(), error_lines: 0, unclassified_errors: 0,
        incomplete: cleaned.contains(LINE_CLIPPED_MARKER),
    };
    for seg in segments {
        if let Some(slice) = spans.get(seg.start..seg.end) { analyze_segment(cleaned, slice, &mut acc); }
    }
    let total_lines = map.source(spans.len());
    Findings {
        total_lines, has_gaps: total_lines > spans.len() || map.has_gaps(),
        error_lines: acc.error_lines, unclassified_errors: acc.unclassified_errors,
        incomplete: acc.incomplete || acc.frames.len() > MAX_FRAMES, frames: acc.frames,
    }
}

fn analyze_segment(buf: &str, seg: &[LineSpan], acc: &mut AnalysisAcc) {
    let (mut state, mut idx) = (SegmentState::default(), 0usize);
    while let Some(&span) = seg.get(idx) {
        let line = span.text(buf);
        state.go.observe_line(idx, line);
        let Some(kind) = classify_line(line) else {
            idx += 1;
            continue;
        };
        acc.error_lines += 1;
        let next_idx = if is_rust_panic_header(line) {
            record_panic_block(buf, seg, idx, acc)
                .unwrap_or_else(|| record_unclassified(buf, seg, idx, acc))
        } else if is_python_traceback_head(line) {
            record_traceback_block(buf, seg, idx, acc)
        } else if is_pytest_error_line(line) {
            record_pytest_error_block(buf, seg, idx, acc)
        } else {
            match kind {
                DiagnosticKind::Coded { primary, extra } => {
                    record_coded(buf, seg, idx, collect_codes(primary, extra), &mut state, acc)
                }
                DiagnosticKind::Unclassified => record_unclassified(buf, seg, idx, acc),
            }
        };
        state.claimed_end = next_idx;
        idx = next_idx;
    }
}

fn record_panic_block(buf: &str, seg: &[LineSpan], idx: usize, acc: &mut AnalysisAcc) -> Option<usize> {
    let head_span = *seg.get(idx)?;
    let head = head_span.text(buf);
    let Some(&next_span) = seg.get(idx + 1) else {
        acc.incomplete = true;
        return None;
    };
    let next = next_span.text(buf);
    if BlockKind::is_rust_assert_head(next)
        && let Some(DiagnosticKind::Coded { primary, extra }) = classify_line(next)
    {
        let codes = collect_codes(primary, extra);
        if codes.iter().any(|c| c.code == "ASSERTION_FAILED") {
            let loc = extract_location(head).or_else(|| extract_location(next)).unwrap_or_default();
            let (excerpt, end_idx) = collect_assert_excerpt(buf, seg, idx + 1, &mut acc.incomplete);
            emit_coded_group(&mut acc.frames, codes, loc, excerpt, Some("ASSERTION_FAILED"));
            return Some(end_idx);
        }
    }
    if next.trim().is_empty() || is_error_line(next) || BlockKind::is_indented_block_boundary(next) {
        acc.incomplete = true;
        return None;
    }
    acc.unclassified_errors += 1;
    let combined = format!("{} | {}", head.trim(), next.trim());
    let excerpt = ScrubbedExcerpt::from_raw(&combined, &mut acc.incomplete);
    emit_unclassified_excerpt(excerpt, extract_location(head).unwrap_or_default(), head_span.source_line, acc);
    Some(idx + 2)
}

fn record_traceback_block(buf: &str, seg: &[LineSpan], idx: usize, acc: &mut AnalysisAcc) -> usize {
    match scan_traceback_block(buf, seg, idx) {
        TracebackBlock::Complete { exception_idx, end_idx, repo_loc } => {
            let Some(&exc_span) = seg.get(exception_idx) else {
                acc.incomplete = true;
                return end_idx;
            };
            let exc_line = exc_span.text(buf);
            let loc = repo_loc.map(RepoLoc::into_source_loc).or_else(|| extract_location(exc_line)).unwrap_or_default();
            match classify_line(exc_line) {
                Some(DiagnosticKind::Coded { primary, extra }) => {
                    emit_coded_group(&mut acc.frames, collect_codes(primary, extra), loc, None, None);
                }
                Some(DiagnosticKind::Unclassified) | None => {
                    acc.unclassified_errors += 1;
                    let ex = ScrubbedExcerpt::from_raw(exc_line, &mut acc.incomplete);
                    emit_unclassified_excerpt(ex, loc, exc_span.source_line, acc);
                }
            }
            end_idx
        }
        TracebackBlock::Incomplete { end_idx, repo_loc } => {
            acc.incomplete = true;
            acc.unclassified_errors += 1;
            if let Some(&head_span) = seg.get(idx) {
                let ex = ScrubbedExcerpt::from_raw(head_span.text(buf), &mut acc.incomplete);
                let loc = repo_loc.map(RepoLoc::into_source_loc).unwrap_or_default();
                emit_unclassified_excerpt(ex, loc, head_span.source_line, acc);
            }
            end_idx
        }
    }
}

fn record_pytest_error_block(buf: &str, seg: &[LineSpan], idx: usize, acc: &mut AnalysisAcc) -> usize {
    let block = scan_pytest_error_block(buf, seg, idx);
    if block.footer_idx.is_none() {
        acc.incomplete = true;
    }
    let mut codes = Vec::new();
    for cur in (idx..block.error_end_idx).chain(block.footer_idx) {
        if let Some(&span) = seg.get(cur) { push_coded_from_line(span.text(buf), &mut codes); }
    }
    let Some(&head_span) = seg.get(idx) else { return block.end_idx; };
    let loc = block
        .footer_loc
        .map(RepoLoc::into_source_loc)
        .unwrap_or_default()
        .or_prefer_repo(extract_location(head_span.text(buf)));
    if !codes.is_empty() {
        emit_coded_group(&mut acc.frames, codes, loc, None, None);
    } else {
        acc.unclassified_errors += 1;
        let ex = ScrubbedExcerpt::from_raw(head_span.text(buf), &mut acc.incomplete);
        emit_unclassified_excerpt(ex, loc, head_span.source_line, acc);
    }
    block.end_idx
}

fn record_coded(
    buf: &str, seg: &[LineSpan], idx: usize, codes: Vec<CodeMatch>,
    state: &mut SegmentState, acc: &mut AnalysisAcc,
) -> usize {
    let line = seg.get(idx).map_or("", |s| s.text(buf));
    let mut loc = resolve_coded_location(buf, seg, idx, state);
    let is_rustc = codes.iter().any(|c| c.category == "rustc")
        && BlockKind::is_rustc_diagnostic_head(line);
    let is_rust_assert = codes.iter().any(|c| c.code == "ASSERTION_FAILED")
        && BlockKind::is_rust_assert_head(line);

    let (excerpt, owner_code, next_idx) = if is_rustc {
        let (ex, end_idx) = collect_rustc_excerpt(buf, seg, idx, &mut acc.incomplete);
        (ex, None, end_idx)
    } else if is_rust_assert {
        let (ex, end_idx) = collect_assert_excerpt(buf, seg, idx, &mut acc.incomplete);
        if !loc.has_repo_file()
            && let Some(&last) = seg.get(end_idx.saturating_sub(1))
            && let Some(found) = extract_repo_location(last.text(buf))
        {
            loc = found.into_source_loc();
        }
        (ex, Some("ASSERTION_FAILED"), end_idx)
    } else {
        (None, None, idx + 1)
    };
    emit_coded_group(&mut acc.frames, codes, loc, excerpt, owner_code);
    next_idx
}

fn resolve_coded_location(buf: &str, seg: &[LineSpan], idx: usize, state: &mut SegmentState) -> SourceLoc {
    let line = seg.get(idx).map_or("", |s| s.text(buf));
    let self_loc = extract_location(line).unwrap_or_default();
    if self_loc.has_repo_file() { return self_loc; }
    let context_loc = if let Some(test_name) = BlockKind::parse_go_fail_name(line) {
        state.go.resolve_go_fail(buf, seg, idx, state.claimed_end, test_name)
    } else if let Some(ptr) = rustc_pointer_loc(buf, seg, idx) {
        Some(ptr.into_source_loc())
    } else if let Some(py_loc) = find_headless_python_loc(buf, seg, state.claimed_end, idx) {
        Some(py_loc.into_source_loc())
    } else {
        BlockKind::pytest_failed_file(line).and_then(SourceLoc::file_only)
    };
    self_loc.or_prefer_repo(context_loc)
}

fn rustc_pointer_loc(buf: &str, seg: &[LineSpan], idx: usize) -> Option<RepoLoc> {
    if !is_rustc_pointer_host(seg.get(idx)?.text(buf)) { return None; }
    let next = seg.get(idx + 1)?.text(buf);
    next.trim_start().starts_with("--> ").then(|| extract_repo_location(next)).flatten()
}

fn record_unclassified(buf: &str, seg: &[LineSpan], idx: usize, acc: &mut AnalysisAcc) -> usize {
    let Some(&span) = seg.get(idx) else { return idx + 1; };
    let line = span.text(buf);
    acc.unclassified_errors += 1;
    let pointer = rustc_pointer_loc(buf, seg, idx);
    let (excerpt, next_idx) = if pointer.is_some() {
        collect_rustc_excerpt(buf, seg, idx, &mut acc.incomplete)
    } else {
        (ScrubbedExcerpt::from_raw(line, &mut acc.incomplete), idx + 1)
    };
    let loc = extract_location(line)
        .unwrap_or_default()
        .or_prefer_repo(pointer.map(RepoLoc::into_source_loc))
        .or_prefer_repo(scan_go_panic_loc(buf, seg, idx).map(RepoLoc::into_source_loc));
    emit_unclassified_excerpt(excerpt, loc, span.source_line, acc);
    next_idx
}

fn emit_unclassified_excerpt(
    excerpt: Option<ScrubbedExcerpt>, loc: SourceLoc, seen_at: usize, acc: &mut AnalysisAcc,
) {
    if let Some(ex) = excerpt && has_meaningful_substance(ex.as_str()) {
        record_frame(&mut acc.frames, FrameKey {
            category: "unclassified", code: "UNCLASSIFIED".into(),
            file: loc.file, line: loc.line.or(Some(seen_at)), col: loc.col, excerpt: Some(ex),
        });
    } else {
        acc.incomplete = true;
    }
}

fn has_meaningful_substance(excerpt: &str) -> bool {
    has_diagnostic_substance(excerpt) && excerpt.split_whitespace().any(|w| {
        let low = w.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_').to_ascii_lowercase();
        !low.is_empty() && !w.starts_with('<') && !w.contains("=<")
            && !matches!(low.as_str(),
                "error" | "fatal" | "warn" | "info" | "crit" | "critical"
                | "fail" | "failed" | "failure"
                | "for" | "in" | "on" | "by" | "of" | "to" | "from" | "with")
    })
}

fn collect_codes(primary: CodeMatch, extra: Vec<CodeMatch>) -> Vec<CodeMatch> {
    let mut codes = Vec::with_capacity(1 + extra.len());
    codes.push(primary);
    codes.extend(extra);
    codes
}

fn push_coded_from_line(line: &str, out: &mut Vec<CodeMatch>) {
    if let Some(DiagnosticKind::Coded { primary, extra }) = classify_line(line) {
        for item in std::iter::once(primary).chain(extra) {
            if !out.iter().any(|m| m.category == item.category && m.code == item.code) {
                out.push(item);
            }
        }
    }
}

fn emit_coded_group(
    frames: &mut FrameMap, codes: Vec<CodeMatch>, loc: SourceLoc,
    mut excerpt: Option<ScrubbedExcerpt>, owner_code: Option<&str>,
) {
    let (mut file, total) = (loc.file, codes.len());
    for (idx, m) in codes.into_iter().enumerate() {
        let attach = match owner_code {
            Some(code) => m.code == code,
            None => m.category == "rustc",
        };
        record_frame(frames, FrameKey {
            category: m.category,
            code: m.code,
            file: if idx + 1 == total { file.take() } else { file.clone() },
            line: loc.line,
            col: loc.col,
            excerpt: if attach { excerpt.take() } else { None },
        });
    }
}
