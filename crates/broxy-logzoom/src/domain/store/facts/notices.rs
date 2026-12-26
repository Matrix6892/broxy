//! Daemon notice decoding and key-free ambiguity/incompleteness notice formatting.
use std::collections::BTreeSet;
use std::num::NonZeroUsize;

use super::render::RenderState;
use super::{FactQuery, LogZoomError, RawSlice};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct SourceMeta {
    pub(super) partial_notices: Vec<String>,
    pub(super) capture_incomplete: bool,
    pub(super) daemon_byte_limit: Option<(usize, Option<usize>)>,
    pub(super) daemon_match_limit_from: Option<usize>,
    pub(super) extra_notices: Vec<String>,
}

pub(super) struct PageSummary {
    pub(super) no_records: bool,
    pub(super) empty_output: bool,
    pub(super) budget_stop: Option<usize>,
    pub(super) next_hit: Option<usize>,
}

pub(super) fn decode_view_page(
    page: &RawSlice,
) -> Result<(Vec<(usize, String)>, SourceMeta), LogZoomError> {
    let mut rows = Vec::new();
    for raw_row in page.text.split_inclusive('\n') {
        let Some(stripped) = raw_row.strip_suffix('\n') else {
            return Err(LogZoomError::InvalidSliceFormat);
        };
        let Some((num, body)) = stripped.split_once(": ") else {
            return Err(LogZoomError::InvalidSliceFormat);
        };
        let line_no = num
            .parse::<NonZeroUsize>()
            .map_err(|_| LogZoomError::InvalidSliceFormat)?
            .get();
        rows.push((line_no, body.to_owned()));
    }
    let meta = match page.truncation_notice.as_deref() {
        Some(notice) => parse_daemon_notice(notice),
        None => SourceMeta::default(),
    };
    Ok((rows, meta))
}

fn parse_daemon_notice(notice: &str) -> SourceMeta {
    let mut meta = SourceMeta::default();
    for segment in notice.split(" | ") {
        if segment.starts_with("partial log: omitted ") {
            meta.partial_notices.push(segment.to_owned());
        } else if segment.starts_with("capture incomplete:") {
            meta.capture_incomplete = true;
        } else if let Some(rest) = segment.strip_prefix("byte limit at line ") {
            if let Some(line) = leading_usize(rest) {
                let hit = rest
                    .split_once("(match ")
                    .and_then(|(_, tail)| leading_usize(tail));
                meta.daemon_byte_limit = Some((line, hit));
            }
        } else if let Some((_, tail)) = segment.split_once("--from ") {
            if let Some(next_from) = leading_usize(tail) {
                meta.daemon_match_limit_from = Some(next_from);
            }
        } else if !segment.is_empty() {
            meta.extra_notices.push(segment.to_owned());
        }
    }
    meta
}

fn leading_usize(text: &str) -> Option<usize> {
    let digits_end = text.bytes().take_while(u8::is_ascii_digit).count();
    text.get(..digits_end)?.parse::<usize>().ok()
}

pub(super) fn build_notices(
    handle: &str,
    query: &FactQuery,
    meta: &SourceMeta,
    state: &RenderState,
    summary: PageSummary,
) -> Vec<String> {
    let mut notes = meta.partial_notices.clone();
    if meta.capture_incomplete {
        notes.push("capture incomplete: searched retained lines only".to_owned());
    }
    if !state.gap_lines.is_empty() {
        notes.push(format!("gap adjacent to line {}", join_lines(&state.gap_lines)));
    }
    if query.from().get() > 1 {
        notes.push(format!("partial scan: started at line {}", query.from().get()));
    }
    push_line_issue(
        &mut notes,
        &state.clipped_lines,
        "clipped line at",
        " (trailing data omitted)",
        handle,
    );
    push_line_issue(
        &mut notes,
        &state.incomplete_blocks,
        "incomplete block at line",
        "",
        handle,
    );
    push_line_issue(
        &mut notes,
        &state.long_value_lines,
        "long value truncated at line",
        "",
        handle,
    );
    push_field_diagnostics(&mut notes, query, state);
    push_page_notices(&mut notes, handle, query, meta, summary);
    notes.extend(meta.extra_notices.iter().cloned());
    notes
}

fn push_line_issue(
    notes: &mut Vec<String>,
    lines: &BTreeSet<usize>,
    label: &str,
    suffix: &str,
    handle: &str,
) {
    let Some(&first) = lines.first() else {
        return;
    };
    notes.push(format!(
        "{label} {}{suffix}, next: broxy log slice --raw '{handle}' {first}..{first}",
        join_lines(lines),
    ));
}

fn push_field_diagnostics(notes: &mut Vec<String>, query: &FactQuery, state: &RenderState) {
    let mut missing = Vec::new();
    for (idx, field) in query.fields().iter().enumerate() {
        let seen = state.field_seen.get(idx).map_or(&[][..], Vec::as_slice);
        if seen.is_empty() {
            missing.push(field.as_str());
            continue;
        }
        if seen.len() < 2 {
            continue;
        }
        let distinct: BTreeSet<&str> = seen.iter().map(|(_, v)| v.as_str()).collect();
        let line_list = join_vec_lines(seen.iter().map(|(n, _)| *n));
        if distinct.len() > 1 {
            notes.push(format!(
                "ambiguous: conflicting field '{}' at lines {line_list}",
                field.as_str()
            ));
        } else {
            notes.push(format!(
                "duplicate: field '{}' repeated {}x at lines {line_list}",
                field.as_str(),
                seen.len()
            ));
        }
    }
    if query.fields().is_empty() {
        for lines in state.identical_hits.values() {
            if lines.len() >= 2 {
                notes.push(format!(
                    "duplicate: identical hit at lines {}",
                    join_vec_lines(lines.iter().copied())
                ));
            }
        }
    }
    if !missing.is_empty() {
        notes.push(format!("missing fields: {}", missing.join(", ")));
    }
}

fn push_page_notices(
    notes: &mut Vec<String>,
    handle: &str,
    query: &FactQuery,
    meta: &SourceMeta,
    summary: PageSummary,
) {
    let field_flags: String = query
        .fields()
        .iter()
        .map(|f| format!(" --field {}", shell_token(f.as_str())))
        .collect();
    let facts_cmd = |from_line: usize| {
        format!(
            "broxy log facts{field_flags} --from {from_line} -C {} --max-bytes {} --limit {} -- '{handle}' \"$key\"",
            query.context().get(),
            query.budget().get(),
            query.limit().get(),
        )
    };
    if let Some(line) = summary.budget_stop {
        let next = if summary.empty_output {
            format!("broxy log slice --raw '{handle}' {line}..{line}")
        } else {
            facts_cmd(line)
        };
        notes.push(format!("byte limit at line {line}, next: {next}"));
    } else if let Some(next_line) = summary.next_hit {
        notes.push(format!("match limit, reuse key: {}", facts_cmd(next_line)));
    }
    if let Some((line, hit)) = meta.daemon_byte_limit {
        let mut msg = format!(
            "incomplete page (byte limit at line {line}), next: broxy log slice --raw '{handle}' {line}..{line}"
        );
        if let Some(hit_line) = hit
            && line < hit_line
        {
            msg.push_str(&format!(", or retry -C 0 --from {hit_line}"));
        }
        notes.push(msg);
    }
    if summary.no_records && meta.daemon_byte_limit.is_none() {
        notes.push("no matches".to_owned());
    }
}

fn join_lines(lines: &BTreeSet<usize>) -> String {
    join_vec_lines(lines.iter().copied())
}

fn join_vec_lines(lines: impl Iterator<Item = usize>) -> String {
    lines.map(|n| n.to_string()).collect::<Vec<_>>().join(", ")
}

fn shell_token(raw: &str) -> String {
    if raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return raw.to_owned();
    }
    format!("'{}'", raw.replace('\'', "'\\''"))
}
