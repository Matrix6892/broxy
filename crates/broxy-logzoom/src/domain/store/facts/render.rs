//! Budgeted rendering of key-linked projected and raw fact views.
use std::collections::{BTreeMap, BTreeSet};

use super::super::super::window::LINE_CLIPPED_MARKER;
use super::extract::{ExtractedField, MatchedRecord, extract_records};
use super::notices::{PageSummary, SourceMeta, build_notices};
use super::{FactQuery, RawSlice};

const MAX_FIELD_VALUE_BYTES: usize = 256;

// A decoded value must not add a row or masquerade as a second field.
fn display_value(raw: &str) -> String {
    if raw.is_empty()
        || raw.contains(['"', '\\'])
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        format!("{raw:?}")
    } else {
        raw.to_owned()
    }
}

fn display_anchor(raw: &str) -> String {
    raw.escape_debug().to_string()
}

pub(super) struct RenderState {
    pub(super) field_seen: Vec<Vec<(usize, String)>>,
    pub(super) identical_hits: BTreeMap<String, Vec<usize>>,
    pub(super) clipped_lines: BTreeSet<usize>,
    pub(super) incomplete_blocks: BTreeSet<usize>,
    pub(super) long_value_lines: BTreeSet<usize>,
    pub(super) gap_lines: BTreeSet<usize>,
}

impl RenderState {
    fn new(field_count: usize) -> Self {
        Self {
            field_seen: vec![Vec::new(); field_count],
            identical_hits: BTreeMap::new(),
            clipped_lines: BTreeSet::new(),
            incomplete_blocks: BTreeSet::new(),
            long_value_lines: BTreeSet::new(),
            gap_lines: BTreeSet::new(),
        }
    }

    fn record_flags(&mut self, record: &MatchedRecord) {
        if record.clipped {
            for (line_no, raw) in &record.raw_lines {
                if raw.contains(LINE_CLIPPED_MARKER) {
                    self.clipped_lines.insert(*line_no);
                }
            }
        }
        if record.incomplete_block {
            self.incomplete_blocks.insert(record.line_no);
        }
        if record.gap_after {
            self.gap_lines.insert(record.line_no);
        }
    }
}

pub(super) fn render_facts(
    handle: &str,
    rows: &[(usize, &str)],
    query: &FactQuery,
    meta: SourceMeta,
) -> RawSlice {
    let (mut records, local_next_hit) = extract_records(rows, query);
    // Context around an earlier match can include the first match of the
    // daemon's next page. Defer that anchor and keep the context for prior hits.
    if let Some(next) = meta.daemon_match_limit_from {
        records.retain(|record| record.line_no < next);
    }
    let mut state = RenderState::new(query.fields().len());
    let mut text = String::new();
    let budget = query.budget().get();
    let mut budget_stop = None;

    for record in &records {
        let emitted = if query.fields().is_empty() {
            append_raw_record(&mut text, budget, record, &mut state)
        } else {
            append_projected_record(&mut text, budget, record, query, &mut state)
        };
        if !emitted {
            // The whole record was deferred. Resume at its anchor, even when
            // a continuation line was the first one beyond the byte budget.
            let end = record.raw_lines.last().map_or(record.line_no, |(n, _)| *n);
            budget_stop = Some((record.line_no, end));
            break;
        }
    }

    let summary = PageSummary {
        no_records: records.is_empty(),
        empty_output: text.is_empty(),
        budget_stop,
        next_hit: local_next_hit.into_iter().chain(meta.daemon_match_limit_from).min(),
    };
    let notes = build_notices(handle, query, &meta, &state, summary);
    RawSlice {
        text,
        truncation_notice: (!notes.is_empty()).then(|| notes.join(" | ")),
    }
}

fn append_raw_record(
    text: &mut String,
    budget: usize,
    record: &MatchedRecord,
    state: &mut RenderState,
) -> bool {
    let mut staged = String::new();
    for (line_no, body) in &record.raw_lines {
        let row = format!("{line_no}: {body}\n");
        if text.len() + staged.len() + row.len() > budget {
            return false;
        }
        staged.push_str(&row);
    }
    text.push_str(&staged);
    state.record_flags(record);
    if let Some((_, head)) = record.raw_lines.first() {
        state
            .identical_hits
            .entry(head.clone())
            .or_default()
            .push(record.line_no);
    }
    true
}

fn append_projected_record(
    text: &mut String,
    budget: usize,
    record: &MatchedRecord,
    query: &FactQuery,
    state: &mut RenderState,
) -> bool {
    let mut row = format!("{}: [{}]", record.line_no, display_anchor(&record.anchor));
    let mut truncated_at = Vec::new();
    if record.fields.is_empty() {
        row.push_str(" (no requested fields)");
    } else {
        for field in &record.fields {
            let name = query
                .fields()
                .get(field.field_index)
                .map_or("", super::FieldName::as_str);
            let value = format_field_value(field, &mut truncated_at);
            row.push(' ');
            row.push_str(name);
            row.push('=');
            row.push_str(&value);
            if field.line_no != record.line_no {
                row.push_str(&format!(" (@{})", field.line_no));
            }
        }
    }
    if record.clipped {
        row.push_str(" [clipped]");
    }
    if record.incomplete_block {
        row.push_str(" [incomplete block]");
    }
    row.push('\n');
    if row.len() > budget.saturating_sub(text.len()) {
        return false;
    }
    text.push_str(&row);
    state.record_flags(record);
    for line in truncated_at {
        state.long_value_lines.insert(line);
    }
    for field in &record.fields {
        if let Some(bucket) = state.field_seen.get_mut(field.field_index) {
            bucket.push((field.line_no, field.value.clone()));
        }
    }
    true
}

fn format_field_value(field: &ExtractedField, truncated_at: &mut Vec<usize>) -> String {
    if field.value.len() <= MAX_FIELD_VALUE_BYTES {
        return display_value(&field.value);
    }
    truncated_at.push(field.line_no);
    let cut = field.value.floor_char_boundary(MAX_FIELD_VALUE_BYTES);
    format!("{}…", display_value(field.value.get(..cut).unwrap_or("")))
}
