//! Structured JSON and KV record extraction with strict continuation boundaries.
use std::collections::BTreeSet;

use super::super::super::window::LINE_CLIPPED_MARKER;
use super::{FactQuery, FieldName, boundary, json, kv};

/// One extracted field occurrence tied to its exact 1-based source line number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ExtractedField {
    pub(super) field_index: usize,
    pub(super) value: String,
    pub(super) line_no: usize,
}

/// One matched key record together with any attached fields and local incompleteness flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MatchedRecord {
    pub(super) line_no: usize,
    pub(super) anchor: String,
    pub(super) raw_lines: Vec<(usize, String)>,
    pub(super) fields: Vec<ExtractedField>,
    pub(super) clipped: bool,
    pub(super) incomplete_block: bool,
    pub(super) gap_after: bool,
}

enum MultilineBlock {
    NotJson,
    Incomplete,
    Complete {
        start: usize,
        end: usize,
        anchor: String,
        fields: Vec<ExtractedField>,
        clipped: bool,
    },
}

struct HitCursor {
    hit_set: BTreeSet<usize>,
    consumed: BTreeSet<usize>,
}

pub(super) fn extract_records(
    rows: &[(usize, &str)],
    query: &FactQuery,
) -> (Vec<MatchedRecord>, Option<usize>) {
    let key = query.key().as_str();
    let from = query.from().get();
    let limit = query.limit().get();
    let mut hits = Vec::new();
    let mut hit_set = BTreeSet::new();
    for (idx, &(line_no, text)) in rows.iter().enumerate() {
        if line_no >= from
            && let Some(anchor) = boundary::line_matches_key(text, key)
        {
            hits.push((idx, anchor));
            hit_set.insert(idx);
        }
    }
    let mut cursor = HitCursor {
        hit_set,
        consumed: BTreeSet::new(),
    };
    let mut records = Vec::new();
    let mut next_hit_line = None;
    for (idx, anchor) in hits {
        if cursor.consumed.contains(&idx) {
            continue;
        }
        let Some(&(line_no, text)) = rows.get(idx) else {
            continue;
        };
        if records.len() >= limit {
            next_hit_line = Some(line_no);
            break;
        }
        records.push(build_record(rows, idx, line_no, text, anchor, &mut cursor, query));
    }
    (records, next_hit_line)
}

fn build_record(
    rows: &[(usize, &str)],
    idx: usize,
    line_no: usize,
    text: &str,
    anchor: boundary::MatchAnchor,
    cursor: &mut HitCursor,
    query: &FactQuery,
) -> MatchedRecord {
    cursor.consumed.insert(idx);
    if anchor.is_json_object {
        let fields = json::parse_object(text)
            .map(|entries| {
                json::extract_fields(&entries, query.fields())
                    .into_iter()
                    .map(|(field_index, value)| ExtractedField {
                        field_index,
                        value,
                        line_no,
                    })
                    .collect()
            })
            .unwrap_or_default();
        return MatchedRecord {
            line_no,
            anchor: anchor.label,
            raw_lines: vec![(line_no, text.to_owned())],
            fields,
            clipped: text.contains(LINE_CLIPPED_MARKER),
            incomplete_block: false,
            gap_after: false,
        };
    }

    match try_multiline_json(rows, idx, &cursor.hit_set, query) {
        MultilineBlock::Complete {
            start,
            end,
            anchor: json_anchor,
            fields,
            clipped,
        } => {
            for pos in start..=end {
                cursor.consumed.insert(pos);
            }
            let raw_lines = rows
                .get(start..=end)
                .unwrap_or(&[])
                .iter()
                .map(|&(n, s)| (n, s.to_owned()))
                .collect();
            return MatchedRecord {
                line_no: rows.get(start).map_or(line_no, |&(n, _)| n),
                anchor: json_anchor,
                raw_lines,
                fields,
                clipped,
                incomplete_block: false,
                gap_after: false,
            };
        }
        MultilineBlock::Incomplete => {
            let mut fields = Vec::new();
            kv::extract_text_fields(text, line_no, query.fields(), &mut fields);
            return MatchedRecord {
                line_no,
                anchor: anchor.label,
                raw_lines: vec![(line_no, text.to_owned())],
                fields,
                clipped: text.contains(LINE_CLIPPED_MARKER),
                incomplete_block: true,
                gap_after: false,
            };
        }
        MultilineBlock::NotJson => {}
    }

    build_plain_record(rows, idx, line_no, text, anchor.label, cursor, query)
}

fn build_plain_record(
    rows: &[(usize, &str)],
    idx: usize,
    line_no: usize,
    text: &str,
    anchor: String,
    cursor: &mut HitCursor,
    query: &FactQuery,
) -> MatchedRecord {
    let trimmed = text.trim_start();
    let mut clipped = text.contains(LINE_CLIPPED_MARKER)
        || (trimmed.starts_with('{') && json::parse_object(text).is_none());
    let mut fields = Vec::new();
    let mut raw_lines = vec![(line_no, text.to_owned())];
    kv::extract_text_fields(text, line_no, query.fields(), &mut fields);
    let mut gap_after = false;

    let radius = query.context().get();
    let key = query.key().as_str();
    let mut prev_line = line_no;
    for offset in 1..=radius {
        let Some(&(next_line, next_text)) = rows.get(idx + offset) else {
            break;
        };
        if next_line != prev_line.saturating_add(1) {
            gap_after = true;
            break;
        }
        if cursor.hit_set.contains(&(idx + offset))
            || boundary::starts_new_record(next_text, key)
            || !boundary::is_continuation_line(next_text)
        {
            break;
        }
        cursor.consumed.insert(idx + offset);
        if next_text.contains(LINE_CLIPPED_MARKER) {
            clipped = true;
        }
        kv::extract_text_fields(next_text, next_line, query.fields(), &mut fields);
        raw_lines.push((next_line, next_text.to_owned()));
        prev_line = next_line;
    }

    MatchedRecord {
        line_no,
        anchor,
        raw_lines,
        fields,
        clipped,
        incomplete_block: false,
        gap_after,
    }
}

fn try_multiline_json(
    rows: &[(usize, &str)],
    idx: usize,
    hit_set: &BTreeSet<usize>,
    query: &FactQuery,
) -> MultilineBlock {
    let Some(&(_, hit_text)) = rows.get(idx) else {
        return MultilineBlock::NotJson;
    };
    let trimmed = hit_text.trim();
    if !(trimmed.starts_with('"') && trimmed.contains(':')) && trimmed != "{" {
        return MultilineBlock::NotJson;
    }
    let radius = query.context().get();
    let (Some(start), Some(end)) = (
        find_json_open(rows, idx, radius, hit_set),
        find_json_close(rows, idx, radius, hit_set),
    ) else {
        return MultilineBlock::Incomplete;
    };
    let slice = rows.get(start..=end).unwrap_or(&[]);
    let joined: String = slice.iter().map(|&(_, s)| s).collect::<Vec<_>>().join("\n");
    let Some(entries) = json::parse_object(&joined) else {
        return MultilineBlock::Incomplete;
    };
    let Some(anchor) = boundary::match_json_entries(&entries, query.key().as_str()) else {
        return MultilineBlock::NotJson;
    };
    let default_line = rows.get(idx).map_or(1, |&(n, _)| n);
    let fields = json::extract_fields(&entries, query.fields())
        .into_iter()
        .map(|(field_index, value)| {
            let name = query.fields().get(field_index).map_or("", FieldName::as_str);
            ExtractedField {
                field_index,
                value,
                line_no: locate_json_field_line(slice, name).unwrap_or(default_line),
            }
        })
        .collect();
    let clipped = slice.iter().any(|&(_, s)| s.contains(LINE_CLIPPED_MARKER));
    MultilineBlock::Complete {
        start,
        end,
        anchor,
        fields,
        clipped,
    }
}

fn find_json_open(
    rows: &[(usize, &str)],
    idx: usize,
    radius: usize,
    hit_set: &BTreeSet<usize>,
) -> Option<usize> {
    let mut cur = idx;
    for _ in 0..=radius {
        let &(line, text) = rows.get(cur)?;
        let trimmed = text.trim();
        if trimmed == "{" || trimmed.starts_with('{') {
            return Some(cur);
        }
        if cur == 0 || (cur != idx && hit_set.contains(&cur)) {
            return None;
        }
        let &(prev_line, prev_text) = rows.get(cur - 1)?;
        if prev_line.saturating_add(1) != line
            || prev_text.trim().is_empty()
            || prev_text.trim() == "}"
        {
            return None;
        }
        cur -= 1;
    }
    None
}

fn find_json_close(
    rows: &[(usize, &str)],
    idx: usize,
    radius: usize,
    hit_set: &BTreeSet<usize>,
) -> Option<usize> {
    let mut cur = idx;
    for _ in 0..=radius {
        let &(line, text) = rows.get(cur)?;
        let trimmed = text.trim();
        if trimmed == "}" || trimmed.ends_with('}') {
            return Some(cur);
        }
        let next = cur + 1;
        let &(next_line, next_text) = rows.get(next)?;
        if line.saturating_add(1) != next_line
            || next_text.trim().is_empty()
            || hit_set.contains(&next)
        {
            return None;
        }
        cur = next;
    }
    None
}

fn locate_json_field_line(slice: &[(usize, &str)], name: &str) -> Option<usize> {
    let needle = format!("\"{}\"", name.rsplit('.').next().unwrap_or(name));
    slice.iter().find_map(|&(line_no, text)| {
        let at = text.find(&needle)?;
        let rest = text.get(at + needle.len()..)?.trim_start();
        rest.starts_with(':').then_some(line_no)
    })
}
