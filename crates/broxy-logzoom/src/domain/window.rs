//! Bounded excerpts from an already redacted stream, in transcript line order.
use std::collections::{HashSet, VecDeque};

pub const CAPTURE_BYTES: usize = 512 * 1024;

#[derive(Default)]
pub struct Window {
    head: String,
    tail: VecDeque<(usize, String)>,
    tail_bytes: usize,
    pending: String,
    rows: usize,
    retained: usize,
    jumps: Vec<(usize, usize)>,
    seen: HashSet<String>,
    context: usize,
}

impl Window {
    pub fn push(&mut self, chunk: &str) {
        for part in chunk.split_inclusive('\n') {
            let limit = 16 * 1024;
            if self.pending.len() <= limit {
                let end = part.floor_char_boundary((limit - self.pending.len()).min(part.len()));
                self.pending.push_str(&part[..end]);
                if end < part.len() {
                    self.pending.push_str("… [line clipped]");
                }
            }
            if part.ends_with('\n') {
                if !self.pending.ends_with('\n') { self.pending.push('\n'); }
                self.row();
            }
        }
    }
    fn row(&mut self) {
        self.rows += 1;
        let line = std::mem::take(&mut self.pending);
        self.tail_bytes += line.len();
        self.tail.push_back((self.rows, line));
        while self.tail_bytes > CAPTURE_BYTES * 3 / 8 {
            let Some((number, text)) = self.tail.pop_front() else { break };
            self.tail_bytes -= text.len();
            if self.head.len() + text.len() <= CAPTURE_BYTES * 3 / 8 && self.retained + 1 == number {
                self.keep(number, &text);
            } else if self.head.len() + text.len() <= CAPTURE_BYTES * 5 / 8 && self.seen.len() < 512 {
                if super::diagnostics::is_error_line(&text) {
                    self.context = if self.seen.insert(super::digest::normalize_error_identity(&text)) { 4 } else { 0 };
                }
                if self.context > 0 {
                    self.keep(number, &text);
                    self.context -= 1;
                }
            }
        }
    }
    fn keep(&mut self, number: usize, text: &str) {
        self.retained += 1;
        let skip = number - self.retained;
        if skip != self.jumps.last().map_or(0, |&(_, n)| n) {
            self.jumps.push((self.retained, skip));
        }
        self.head.push_str(text);
    }
    #[must_use]
    pub fn finish(mut self) -> (String, Vec<(usize, usize)>) {
        if !self.pending.is_empty() { self.row(); }
        while let Some((number, text)) = self.tail.pop_front() {
            self.keep(number, &text);
        }
        (self.head, self.jumps)
    }
}

#[derive(Default, Debug, Clone)]
pub struct LineMap(Vec<(usize, usize)>);

impl LineMap {
    pub fn new(jumps: Vec<(usize, usize)>, rows: usize) -> Result<Self, &'static str> {
        if jumps.len() > 513 { return Err("too many transcript gaps"); }
        let (mut last, mut delta) = (0, 0);
        for &(row, skip) in &jumps {
            if row <= last || row > rows || skip <= delta || rows.checked_add(skip).is_none() {
                return Err("invalid transcript coordinates");
            }
            (last, delta) = (row, skip);
        }
        Ok(Self(jumps))
    }
    /// A smaller store budget can drop a whole segment after capture.
    pub(super) fn retained(mut self, count: usize) -> Self {
        let visible = self.0.partition_point(|&(at, _)| at <= count);
        self.0.truncate(visible);
        self
    }
    fn skipped(&self, n: usize) -> usize {
        self.0.get(..n).and_then(<[_]>::last).map_or(0, |&(_, skip)| skip)
    }
    pub(super) fn bounds(&self, first: usize, last: usize, count: usize) -> (usize, usize) {
        let offset = |number| {
            let n = self.0.partition_point(|&(at, skip)| at + skip <= number);
            let end = self.0.get(n).map_or(count, |&(at, _)| at - 1);
            end.min(number - self.skipped(n))
        };
        (offset(first - 1) + 1, offset(last))
    }
    /// Exclusive retained row offsets at capture gaps, followed by the end.
    pub(super) fn segment_ends(&self, rows: usize) -> impl Iterator<Item = usize> {
        self.0.iter().map(|&(at, _)| at - 1).chain(std::iter::once(rows))
    }

    /// Expand a verified, uninterrupted match only within its retained segment.
    pub(super) fn neighbors(&self, first: usize, last: usize, radius: usize, count: usize) -> (usize, usize) {
        let n = self.0.partition_point(|&(at, _)| at <= first);
        let left = self.0.get(..n).and_then(<[_]>::last).map_or(1, |&(at, _)| at);
        let right = self.0.get(n).map_or(count, |&(at, _)| at - 1);
        (first.saturating_sub(radius).max(left), last.saturating_add(radius).min(right))
    }
    pub(super) fn ranges(&self, count: usize) -> String {
        let mut bounds = String::new();
        let mut first = 1;
        for &(at, _) in &self.0 {
            if at > count { break; }
            if at > first {
                bounds.push_str(&format!("{}..={}, ", self.source(first), self.source(at - 1)));
            }
            first = at;
        }
        bounds.push_str(&format!("{}..={}", self.source(first), self.source(count)));
        bounds
    }
    pub(super) fn source(&self, row: usize) -> usize {
        let n = self.0.partition_point(|&(at, _)| at <= row);
        row.saturating_add(self.skipped(n))
    }
}
