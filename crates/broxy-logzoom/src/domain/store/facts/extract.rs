//! Structured JSON and KV record extraction with strict scope and continuation boundaries.
use std::collections::BTreeSet;

use super::super::super::window::LINE_CLIPPED_MARKER;
use super::{FactQuery, boundary, json, kv};

mod multiline;
mod plain;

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

enum CandidateHit {
    JsonSingle {
        anchor: String,
        fields: Vec<ExtractedField>,
        ambiguous_identity: bool,
    },
    JsonMultiline {
        start: usize,
        end: usize,
        anchor: String,
        fields: Vec<ExtractedField>,
        ambiguous_identity: bool,
    },
    IncompleteJson {
        anchor: String,
    },
    SealedPrefix {
        anchor: String,
        conflicting: bool,
        prefix_end: usize,
    },
    Plain {
        anchor: String,
        conflicting: bool,
    },
}

pub(super) struct HitCursor {
    pub(super) hit_set: BTreeSet<usize>,
    pub(super) consumed: BTreeSet<usize>,
}

pub(super) fn extract_records(
    rows: &[(usize, &str)],
    query: &FactQuery,
    next_page: Option<usize>,
) -> (Vec<MatchedRecord>, Option<usize>) {
    let key = query.key().as_str();
    let from = query.from().get();
    let limit = query.limit().get();
    let line_masks = plain::compute_line_masks(rows, key);

    let mut hits: Vec<(usize, CandidateHit)> = Vec::new();
    let mut hit_set = BTreeSet::new();
    for (idx, &(line_no, text)) in rows.iter().enumerate() {
        if line_no < from || line_masks.is_blocked(idx) {
            continue;
        }
        if let Some(hit) = classify_row(rows, idx, line_no, text, query) {
            hits.push((idx, hit));
            hit_set.insert(idx);
        }
    }

    let mut cursor = HitCursor {
        hit_set,
        consumed: BTreeSet::new(),
    };
    let mut records = Vec::new();
    let mut next_hit_line = None;
    for (idx, hit) in hits {
        if cursor.consumed.contains(&idx) {
            continue;
        }
        let Some(&(line_no, text)) = rows.get(idx) else {
            continue;
        };
        // Grep context can expose the following page, including a JSON
        // opener before its first matching row. Defer that object as a unit.
        if let Some(next) = next_page {
            if line_no >= next {
                break;
            }
            if let CandidateHit::JsonMultiline { end, .. } = &hit
                && rows.get(*end).is_some_and(|(last, _)| *last >= next)
            {
                break;
            }
        }
        if records.len() >= limit {
            next_hit_line = Some(line_no);
            break;
        }
        records.push(materialize_hit(rows, idx, line_no, text, hit, &mut cursor, query));
    }
    (records, next_hit_line)
}

fn classify_row(
    rows: &[(usize, &str)],
    idx: usize,
    line_no: usize,
    text: &str,
    query: &FactQuery,
) -> Option<CandidateHit> {
    let key = query.key().as_str();
    if let Some((prefix, json_tail)) = boundary::extract_trailing_json(text)
        && let Some(node) = json::parse_single_line(json_tail, line_no)
        && (prefix.is_empty() || node.is_structured_record())
    {
        return classify_parsed_json_line(prefix, &node, key, query);
    }

    match multiline::frame_multiline_json(rows, idx, query.context().get()) {
        multiline::FramedJson::Complete { start, end, node } => {
            return match json::match_and_extract(&node, key, query.fields()) {
                json::JsonMatchOutcome::NoMatch => None,
                json::JsonMatchOutcome::Matched {
                    anchor,
                    fields,
                    status,
                } => {
                    let ambiguous = matches!(status, json::JsonMatchStatus::AmbiguousIdentity);
                    Some(CandidateHit::JsonMultiline {
                        start,
                        end,
                        anchor: boundary::cap_anchor(&anchor),
                        fields: if ambiguous { Vec::new() } else { fields },
                        ambiguous_identity: ambiguous,
                    })
                }
            };
        }
        multiline::FramedJson::Incomplete => {
            return classify_incomplete_json_line(text, key);
        }
        multiline::FramedJson::NotJson => {}
    }

    classify_plain_text(text, None, key)
}

fn classify_parsed_json_line(
    prefix: &str,
    node: &json::SpannedNode,
    key: &str,
    query: &FactQuery,
) -> Option<CandidateHit> {
    match json::match_and_extract(node, key, query.fields()) {
        json::JsonMatchOutcome::Matched {
            anchor,
            fields,
            status,
        } => {
            let prefix_conflict = boundary::prefix_conflicts_with_key(prefix, key);
            let ambiguous =
                prefix_conflict || matches!(status, json::JsonMatchStatus::AmbiguousIdentity);
            let final_fields = if ambiguous { Vec::new() } else { fields };
            let final_anchor = if prefix_conflict {
                boundary::cap_anchor(&format!("{anchor} [conflicting prefix]"))
            } else {
                boundary::cap_anchor(&anchor)
            };
            Some(CandidateHit::JsonSingle {
                anchor: final_anchor,
                fields: final_fields,
                ambiguous_identity: ambiguous,
            })
        }
        json::JsonMatchOutcome::NoMatch => {
            if prefix.is_empty() {
                None
            } else {
                classify_plain_text(prefix, Some(prefix.len()), key)
            }
        }
    }
}

fn classify_plain_text(
    slice: &str,
    sealed_prefix_end: Option<usize>,
    key: &str,
) -> Option<CandidateHit> {
    let visible = kv::roles::visible_prefix(slice);
    let lexed = kv::lex::lex_line(visible);
    let (anchor, conflicting) = match boundary::classify_plain_line(&lexed, visible, key) {
        boundary::PlainMatch::NoMatch => return None,
        boundary::PlainMatch::Clean(anchor) => (anchor, false),
        boundary::PlainMatch::Conflicting(anchor) => (anchor, true),
    };
    if kv::roles::has_unbalanced_container(visible) {
        return Some(CandidateHit::IncompleteJson { anchor });
    }
    match sealed_prefix_end {
        Some(prefix_end) => Some(CandidateHit::SealedPrefix {
            anchor,
            conflicting,
            prefix_end,
        }),
        None => Some(CandidateHit::Plain {
            anchor,
            conflicting,
        }),
    }
}

fn classify_incomplete_json_line(text: &str, key: &str) -> Option<CandidateHit> {
    let visible = kv::roles::visible_prefix(text);
    let lexed = kv::lex::lex_line(visible);
    match boundary::classify_plain_line(&lexed, visible, key) {
        boundary::PlainMatch::Clean(anchor) | boundary::PlainMatch::Conflicting(anchor) => {
            Some(CandidateHit::IncompleteJson { anchor })
        }
        boundary::PlainMatch::NoMatch => {
            if text.contains(LINE_CLIPPED_MARKER)
                && visible.trim_start().starts_with(['{', '['])
                && boundary::find_delimited_key(visible, key).is_some()
            {
                return Some(CandidateHit::IncompleteJson {
                    anchor: boundary::cap_anchor(key),
                });
            }
            None
        }
    }
}

fn materialize_hit(
    rows: &[(usize, &str)],
    idx: usize,
    line_no: usize,
    text: &str,
    hit: CandidateHit,
    cursor: &mut HitCursor,
    query: &FactQuery,
) -> MatchedRecord {
    cursor.consumed.insert(idx);
    match hit {
        CandidateHit::JsonSingle {
            anchor,
            fields,
            ambiguous_identity,
        } => single_line_record(line_no, text, anchor, fields, ambiguous_identity),
        CandidateHit::JsonMultiline {
            start,
            end,
            anchor,
            fields,
            ambiguous_identity,
        } => {
            for pos in start..=end {
                cursor.consumed.insert(pos);
            }
            let slice = rows.get(start..=end).unwrap_or(&[]);
            let raw_lines = slice.iter().map(|&(n, s)| (n, s.to_owned())).collect();
            let clipped = slice.iter().any(|&(_, s)| s.contains(LINE_CLIPPED_MARKER));
            MatchedRecord {
                line_no: slice.first().map_or(line_no, |&(n, _)| n),
                anchor,
                raw_lines,
                fields,
                clipped,
                incomplete_block: ambiguous_identity,
                gap_after: false,
            }
        }
        CandidateHit::IncompleteJson { anchor } => {
            single_line_record(line_no, text, anchor, Vec::new(), true)
        }
        CandidateHit::SealedPrefix {
            anchor,
            conflicting,
            prefix_end,
        } => {
            let mut fields = Vec::new();
            if !conflicting {
                let prefix_slice = text.get(..prefix_end).unwrap_or(text);
                let head_lex = kv::lex::lex_line(prefix_slice);
                kv::extract_fields_from_lexed(&head_lex, line_no, query.fields(), &mut fields);
            }
            single_line_record(line_no, text, anchor, fields, conflicting)
        }
        CandidateHit::Plain {
            anchor,
            conflicting,
        } => {
            if conflicting {
                return single_line_record(line_no, text, anchor, Vec::new(), true);
            }
            plain::build_plain_record(rows, idx, anchor, None, cursor, query)
        }
    }
}

fn single_line_record(
    line_no: usize,
    text: &str,
    anchor: String,
    fields: Vec<ExtractedField>,
    incomplete_block: bool,
) -> MatchedRecord {
    MatchedRecord {
        line_no,
        anchor,
        raw_lines: vec![(line_no, text.to_owned())],
        fields,
        clipped: text.contains(LINE_CLIPPED_MARKER),
        incomplete_block,
        gap_after: false,
    }
}
