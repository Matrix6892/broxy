//! Per-block salience plan with exact gap-aware byte measurement for Agent water-filling.

use super::super::super::diagnostics::BlockKind;
use super::super::super::window::LineMap;
use super::super::causal::ErrorBlock;
use super::super::salience::{
    LineTier, SpanKind, classify_before_tiers, classify_trace_tiers, measure_span_with_gaps,
    render_span_with_gaps,
};
use super::super::truncate::{extract_long_line_evidence, truncate_error_head, truncate_line};

#[derive(Clone, Copy)]
pub(super) enum UpgradeSlot {
    Before(usize),
    Trace(usize),
    TracePair(usize),
}

pub(super) struct BlockPlan {
    pub kind: BlockKind,
    pub source_line: usize,
    pub priority: u8,
    pub family: String,
    head_rendered: String,
    before_entries: Vec<(usize, String)>,
    before_tiers: Vec<LineTier>,
    before_keep: Vec<bool>,
    trace_entries: Vec<(usize, String)>,
    trace_tiers: Vec<LineTier>,
    trace_keep: Vec<bool>,
    pub admitted: bool,
}

impl BlockPlan {
    pub(super) fn from_block(
        block: &ErrorBlock,
        map: &LineMap,
        lines: &[&str],
        max_chars: usize,
    ) -> Option<Self> {
        let (head, trace_lines) = lines.get(block.rows.clone())?.split_first()?;
        let source_line = map.source(block.rows.start + 1);
        let (rendered_head, head_cut) = truncate_error_head(head, max_chars);
        let mut head_rendered =
            format!("L{source_line} [occurrences={}] {rendered_head}\n", block.count);
        if let Some(evidence) = extract_long_line_evidence(head, head_cut, max_chars) {
            head_rendered.push_str(&format!("  … {evidence}\n"));
        }
        let (before_entries, before_tiers) = collect_before(block, map, lines, max_chars);
        let (trace_entries, trace_tiers) = collect_trace(block, trace_lines, max_chars);
        Some(Self {
            kind: block.kind,
            source_line,
            priority: block.priority,
            family: block.family.clone(),
            head_rendered,
            before_keep: vec![false; before_entries.len()],
            before_entries,
            before_tiers,
            trace_keep: vec![false; trace_entries.len()],
            trace_entries,
            trace_tiers,
            admitted: false,
        })
    }

    pub(super) fn measure(&self, map: &LineMap) -> usize {
        self.head_rendered.len()
            + measure_span_with_gaps(map, SpanKind::Before, &self.before_entries, &self.before_keep)
            + measure_span_with_gaps(map, SpanKind::Trace, &self.trace_entries, &self.trace_keep)
    }

    pub(super) fn render(&self, map: &LineMap, out: &mut String) {
        out.push_str(&self.head_rendered);
        render_span_with_gaps(map, SpanKind::Before, &self.before_entries, &self.before_keep, out);
        render_span_with_gaps(map, SpanKind::Trace, &self.trace_entries, &self.trace_keep, out);
    }

    pub(super) fn select_tier(&mut self, tier: LineTier) {
        for (idx, &t) in self.before_tiers.iter().enumerate() {
            if t == tier {
                set_bool(&mut self.before_keep, idx, true);
            }
        }
        for (idx, &t) in self.trace_tiers.iter().enumerate() {
            if t == tier {
                set_bool(&mut self.trace_keep, idx, true);
            }
        }
    }

    pub(super) fn select_minimal_spine(&mut self) {
        self.before_keep.fill(false);
        self.trace_keep.fill(false);
        let key_trace = match self.kind {
            BlockKind::Traceback | BlockKind::TracebackDone | BlockKind::PytestError => self
                .trace_tiers
                .iter()
                .rposition(|&t| t == LineTier::Decisive),
            BlockKind::Rustc
            | BlockKind::RustcNote
            | BlockKind::PanicHeader
            | BlockKind::Assert
            | BlockKind::JsTestFailure
            | BlockKind::Idle
            | BlockKind::Generic => self
                .trace_tiers
                .iter()
                .position(|&t| t == LineTier::Decisive),
        };
        if let Some(pos) = key_trace {
            set_bool(&mut self.trace_keep, pos, true);
        }
    }

    pub(super) fn next_unkept_for_tier(&self, tier: LineTier) -> Option<UpgradeSlot> {
        if let Some(pos) = self
            .before_tiers
            .iter()
            .enumerate()
            .position(|(i, &t)| t == tier && !self.before_keep.get(i).copied().unwrap_or(true))
        {
            return Some(UpgradeSlot::Before(pos));
        }
        let is_tb = matches!(self.kind, BlockKind::Traceback | BlockKind::TracebackDone);
        for (i, &t) in self.trace_tiers.iter().enumerate() {
            if t != tier || self.trace_keep.get(i).copied().unwrap_or(true) {
                continue;
            }
            if is_tb
                && tier == LineTier::Context
                && self
                    .trace_entries
                    .get(i)
                    .is_some_and(|(_, text)| text.trim_start().starts_with("File \""))
                && i + 1 < self.trace_entries.len()
                && !self.trace_keep.get(i + 1).copied().unwrap_or(true)
            {
                return Some(UpgradeSlot::TracePair(i));
            }
            return Some(UpgradeSlot::Trace(i));
        }
        None
    }

    pub(super) fn set_slot(&mut self, slot: UpgradeSlot, value: bool) {
        match slot {
            UpgradeSlot::Before(i) => set_bool(&mut self.before_keep, i, value),
            UpgradeSlot::Trace(i) => set_bool(&mut self.trace_keep, i, value),
            UpgradeSlot::TracePair(i) => {
                set_bool(&mut self.trace_keep, i, value);
                set_bool(&mut self.trace_keep, i + 1, value);
            }
        }
    }
}

fn collect_before(
    block: &ErrorBlock,
    map: &LineMap,
    lines: &[&str],
    max_chars: usize,
) -> (Vec<(usize, String)>, Vec<LineTier>) {
    let raw_tiers = classify_before_tiers(&block.before, lines);
    let mut entries = Vec::with_capacity(block.before.len());
    let mut tiers = Vec::with_capacity(block.before.len());
    for (pos, &prev_idx) in block.before.iter().enumerate() {
        if let Some(prev_line) = lines.get(prev_idx) {
            let prev_no = map.source(prev_idx + 1);
            let trimmed = prev_line.trim_end_matches('\r');
            entries.push((
                prev_idx,
                format!("  ^ L{prev_no} {}\n", truncate_line(trimmed, max_chars)),
            ));
            tiers.push(raw_tiers.get(pos).copied().unwrap_or(LineTier::Context));
        }
    }
    (entries, tiers)
}

fn collect_trace(
    block: &ErrorBlock,
    trace_lines: &[&str],
    max_chars: usize,
) -> (Vec<(usize, String)>, Vec<LineTier>) {
    let raw_tiers = classify_trace_tiers(block.kind, trace_lines);
    let trace_start = block.rows.start + 1;
    let mut entries = Vec::with_capacity(trace_lines.len());
    let mut tiers = Vec::with_capacity(trace_lines.len());
    for (offset, &raw) in trace_lines.iter().enumerate() {
        let clean = raw.trim_end_matches('\r');
        if clean.trim().is_empty() {
            continue;
        }
        entries.push((
            trace_start + offset,
            format!("  {}\n", truncate_line(clean, max_chars)),
        ));
        tiers.push(raw_tiers.get(offset).copied().unwrap_or(LineTier::Context));
    }
    (entries, tiers)
}

fn set_bool(slice: &mut [bool], idx: usize, value: bool) {
    if let Some(slot) = slice.get_mut(idx) {
        *slot = value;
    }
}
