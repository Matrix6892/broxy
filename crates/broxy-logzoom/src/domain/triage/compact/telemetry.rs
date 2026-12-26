//! Typed telemetry run folding with MAD duration outlier splitting and range summarization.

use super::fold::FoldedLine;
use super::metrics::{DurationUnit, detect_duration_anomalies, format_duration_range};
use super::telemetry_parse::{SlotTemplate, SlotValue, TelemetryRow, parse_telemetry_row};

const TELEMETRY_ZERO_OUTLIER_NS: u64 = 50_000_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SeqMode {
    None,
    Unknown(u64),
    Constant(u64),
    StepOne(u64),
}

pub(super) struct TelemetryEmission {
    pub consumed: usize,
    pub folded_lines: usize,
    pub folded_spans: usize,
    pub items: Vec<FoldedLine>,
}

pub(super) fn fold_telemetry_run(rows: &[&str], start: usize) -> Option<TelemetryEmission> {
    let first = parse_telemetry_row(start, rows.get(start)?)?;
    let mut seq_mode = match first.seq {
        Some((val, _)) => SeqMode::Unknown(val),
        None => SeqMode::None,
    };
    let mut collected = vec![first];
    let mut cursor = start + 1;

    while let Some(&raw) = rows.get(cursor) {
        let Some(next) = parse_telemetry_row(cursor, raw) else {
            break;
        };
        let Some(first_row) = collected.first() else {
            break;
        };
        if next.level != first_row.level
            || next.timestamp.is_some() != first_row.timestamp.is_some()
            || next.template != first_row.template
        {
            break;
        }
        let Some(updated_seq) = advance_seq_mode(seq_mode, next.seq) else {
            break;
        };
        seq_mode = updated_seq;
        collected.push(next);
        cursor += 1;
    }

    if collected.len() < 3 {
        return None;
    }

    let mut items = Vec::new();
    let mut folded_lines = 0usize;
    let mut folded_spans = 0usize;
    emit_segment(
        rows,
        &collected,
        start,
        true,
        &mut items,
        &mut folded_lines,
        &mut folded_spans,
    );
    (folded_spans > 0).then_some(TelemetryEmission {
        consumed: collected.len(),
        folded_lines,
        folded_spans,
        items,
    })
}

fn advance_seq_mode(mode: SeqMode, next: Option<(u64, usize)>) -> Option<SeqMode> {
    match (mode, next) {
        (SeqMode::None, None) => Some(SeqMode::None),
        (SeqMode::Unknown(prev), Some((val, _))) if val == prev => Some(SeqMode::Constant(val)),
        (SeqMode::Unknown(prev), Some((val, _))) if prev.checked_add(1) == Some(val) => {
            Some(SeqMode::StepOne(val))
        }
        (SeqMode::Constant(prev), Some((val, _))) if val == prev => Some(SeqMode::Constant(val)),
        (SeqMode::StepOne(prev), Some((val, _))) if prev.checked_add(1) == Some(val) => {
            Some(SeqMode::StepOne(val))
        }
        _ => None,
    }
}

fn emit_segment(
    rows: &[&str],
    segment: &[TelemetryRow],
    base_idx: usize,
    allow_recurse: bool,
    out: &mut Vec<FoldedLine>,
    folded_lines: &mut usize,
    folded_spans: &mut usize,
) {
    if segment.len() < 3 {
        push_literals(rows, segment, out);
        return;
    }
    let anomalies = mark_duration_anomalies(segment);
    if !anomalies.iter().any(|&flag| flag) {
        emit_clean_slice(rows, segment, base_idx, out, folded_lines, folded_spans);
        return;
    }

    let mut pos = 0usize;
    while pos < segment.len() {
        let is_anom = anomalies.get(pos).copied().unwrap_or(false);
        let mut end = pos + 1;
        while anomalies.get(end).copied() == Some(is_anom) {
            end += 1;
        }
        let slice = segment.get(pos..end).unwrap_or(&[]);
        if !is_anom {
            emit_clean_slice(rows, slice, base_idx + pos, out, folded_lines, folded_spans);
        } else if allow_recurse && slice.len() >= 3 {
            emit_segment(rows, slice, base_idx + pos, false, out, folded_lines, folded_spans);
        } else {
            push_literals(rows, slice, out);
        }
        pos = end;
    }
}

fn emit_clean_slice(
    rows: &[&str],
    slice: &[TelemetryRow],
    base_idx: usize,
    out: &mut Vec<FoldedLine>,
    folded_lines: &mut usize,
    folded_spans: &mut usize,
) {
    if slice.len() < 3 {
        push_literals(rows, slice, out);
        return;
    }
    let start = base_idx + 1;
    let end = base_idx + slice.len();
    let scrubbed = slice.iter().any(|row| row.scrubbed);
    out.push(FoldedLine::Folded {
        text: render_summary(slice, start, end),
        scrubbed,
    });
    *folded_lines += slice.len();
    *folded_spans += 1;
}

fn push_literals(rows: &[&str], slice: &[TelemetryRow], out: &mut Vec<FoldedLine>) {
    for row in slice {
        if let Some(&raw) = rows.get(row.row_idx) {
            out.push(FoldedLine::Literal(raw.to_owned()));
        }
    }
}

fn mark_duration_anomalies(segment: &[TelemetryRow]) -> Vec<bool> {
    let mut flags = vec![false; segment.len()];
    let Some(first) = segment.first() else {
        return flags;
    };
    for (col, slot) in first.template.iter().enumerate() {
        if !matches!(slot, SlotTemplate::Duration(_)) {
            continue;
        }
        let col_ns: Vec<u64> = segment
            .iter()
            .map(|row| match row.values.get(col) {
                Some(SlotValue::Duration { ns, .. }) => *ns,
                _ => 0,
            })
            .collect();
        let col_flags = detect_duration_anomalies(&col_ns, TELEMETRY_ZERO_OUTLIER_NS);
        for (dst, src) in flags.iter_mut().zip(col_flags) {
            *dst |= src;
        }
    }
    flags
}

fn render_summary(segment: &[TelemetryRow], start: usize, end: usize) -> String {
    let Some(first) = segment.first() else {
        return String::new();
    };
    let count = segment.len();
    let mut out = format!("L{start}..{end} [x{count} ~]");
    if let (Some(ts_a), Some(ts_b)) = (
        first.timestamp.as_deref(),
        segment.last().and_then(|r| r.timestamp.as_deref()),
    ) {
        out.push(' ');
        out.push_str(&format_ts_span(ts_a, ts_b));
    }
    out.push(' ');
    out.push_str(first.level.label());
    if let (Some((a, w)), Some((b, _))) = (first.seq, segment.last().and_then(|r| r.seq)) {
        out.push(' ');
        if a == b {
            out.push_str(&format!("{a:0w$}"));
        } else {
            out.push_str(&format!("{a:0w$}..{b:0w$}"));
        }
    }
    for (col, slot) in first.template.iter().enumerate() {
        out.push(' ');
        render_slot(segment, col, slot, &mut out);
    }
    out.push('\n');
    out
}

fn format_ts_span(first: &str, last: &str) -> String {
    if first == last {
        return first.to_owned();
    }
    if first.len() >= 11
        && last.len() >= 11
        && first.get(..11) == last.get(..11)
        && first.as_bytes().get(10) == Some(&b'T')
    {
        return format!("{first}..{}", last.get(11..).unwrap_or(last));
    }
    format!("{first}..{last}")
}

fn render_slot(segment: &[TelemetryRow], col: usize, slot: &SlotTemplate, out: &mut String) {
    match slot {
        SlotTemplate::Exact(lit) => out.push_str(lit),
        SlotTemplate::Index(key) => render_index_slot(segment, col, key, out),
        SlotTemplate::Duration(key) => render_duration_slot(segment, col, key, out),
        SlotTemplate::Correlation(key) => render_correlation_slot(segment, col, key, out),
    }
}

fn render_index_slot(segment: &[TelemetryRow], col: usize, key: &str, out: &mut String) {
    let mut min_v = u64::MAX;
    let mut max_v = 0u64;
    for row in segment {
        if let Some(SlotValue::Index(v)) = row.values.get(col) {
            min_v = min_v.min(*v);
            max_v = max_v.max(*v);
        }
    }
    if min_v == max_v {
        out.push_str(&format!("{key}={min_v}"));
    } else {
        out.push_str(&format!("{key}={min_v}..{max_v}"));
    }
}

fn render_duration_slot(segment: &[TelemetryRow], col: usize, key: &str, out: &mut String) {
    let mut min_ns = u64::MAX;
    let mut max_ns = 0u64;
    let mut preferred = DurationUnit::Ms;
    for row in segment {
        if let Some(SlotValue::Duration { ns, unit }) = row.values.get(col) {
            min_ns = min_ns.min(*ns);
            max_ns = max_ns.max(*ns);
            preferred = *unit;
        }
    }
    let range = format_duration_range(min_ns, max_ns, preferred);
    out.push_str(&format!("{key}={range}"));
}

fn render_correlation_slot(segment: &[TelemetryRow], col: usize, key: &str, out: &mut String) {
    let first_val = segment.first().and_then(|r| match r.values.get(col) {
        Some(SlotValue::Correlation(s)) => Some(s.as_str()),
        _ => None,
    });
    let all_same = first_val.is_some_and(|f| {
        segment.iter().all(|r| match r.values.get(col) {
            Some(SlotValue::Correlation(s)) => s == f,
            _ => false,
        })
    });
    if let (true, Some(val)) = (all_same, first_val) {
        out.push_str(&format!("{key}={val}"));
    } else {
        out.push_str(&format!("{key}=*"));
    }
}
