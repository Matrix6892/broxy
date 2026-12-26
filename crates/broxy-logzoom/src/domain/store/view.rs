//! Opt-in log views. Budgeting is a property of numbered output only.
use super::{LogEntry, LogStore, LogZoomError, RawSlice};
use serde::{Deserialize, Serialize};
use std::num::NonZeroUsize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "usize")]
pub struct ByteBudget(usize);

impl ByteBudget {
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

impl TryFrom<usize> for ByteBudget {
    type Error = &'static str;
    fn try_from(n: usize) -> Result<Self, Self::Error> {
        if !(1..=262_144).contains(&n) {
            return Err("--max-bytes must be in 1..=262144");
        }
        Ok(Self(n))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "usize")]
pub struct Context(usize);

impl Context {
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

impl TryFrom<usize> for Context {
    type Error = &'static str;
    fn try_from(n: usize) -> Result<Self, Self::Error> {
        if n > 32 {
            return Err("--context must be in 0..=32");
        }
        Ok(Self(n))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "(usize, usize)")]
pub struct LineRange(usize, usize);

impl TryFrom<(usize, usize)> for LineRange {
    type Error = &'static str;
    fn try_from(bounds: (usize, usize)) -> Result<Self, Self::Error> {
        let (start, end) = bounds;
        if start == 0 || end < start {
            return Err("expected 1 <= start <= end");
        }
        Ok(Self(start, end))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewFormat {
    Raw,
    Numbered(ByteBudget),
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum LogView {
    Slice {
        lines: LineRange,
        budget: ByteBudget,
    },
    Grep {
        pattern: String,
        max_matches: usize,
        from: NonZeroUsize,
        context: Context,
        output: ViewFormat,
    },
}

impl LogView {
    /// A local path alias can expand an otherwise complete numbered page.
    pub fn limit_rendered(&self, page: &mut RawSlice) {
        let limit = match self {
            Self::Slice { budget, .. }
            | Self::Grep { output: ViewFormat::Numbered(budget), .. } => budget.0,
            Self::Grep { output: ViewFormat::Raw, .. } => return,
        };
        if page.text.len() <= limit {
            return;
        }
        // The newline is an ASCII boundary, even if the byte limit cuts UTF-8.
        let keep = page.text.as_bytes().iter().take(limit)
            .rposition(|&b| b == b'\n').map_or(0, |pos| pos + 1);
        let first = page.text.get(keep..).and_then(|s| s.split(['.', ':']).next())
            .and_then(|n| n.parse::<NonZeroUsize>().ok());
        let last = page.text.lines().next_back().and_then(|row| row.split_once(": "))
            .and_then(|(range, _)| range.rsplit('.').next()?.parse::<NonZeroUsize>().ok());
        let note = match first.zip(last) {
            Some((n, end)) if n <= end => format!(
                "agent byte limit at line {n} through {end}, next: broxy log slice --raw \"$log\" {n}..{n}"
            ),
            Some(_) | None => "agent byte limit, read a smaller range".to_owned(),
        };
        page.text.truncate(keep);
        page.truncation_notice = Some(match page.truncation_notice.take() {
            Some(previous) => format!("{note} | {previous}"),
            None => note,
        });
    }
}

impl LogStore {
    pub fn view_at(
        &mut self,
        handle: &str,
        view: LogView,
        now: u64,
    ) -> Result<RawSlice, LogZoomError> {
        self.lookup(handle, now)?.bounded_view(view)
    }
}

impl LogEntry {
    pub(super) fn bounded_view(&self, view: LogView) -> Result<RawSlice, LogZoomError> {
        match view {
            LogView::Slice { lines, budget } => Ok(self.slice_page(lines, budget)),
            LogView::Grep {
                pattern,
                max_matches,
                from,
                context,
                output,
            } => self.grep_page(&pattern, max_matches, from, context, output),
        }
    }

    fn slice_page(&self, lines: LineRange, budget: ByteBudget) -> RawSlice {
        let LineRange(start, end) = lines;
        let (mut first, last) = self.map.bounds(start, end, self.line_count());
        let mut notes = Vec::new();
        if self.omitted_lines > 0 {
            let unit = if self.omitted_lines == 1 { "line" } else { "lines" };
            notes.push(format!(
                "partial log: omitted {} malformed private JSON {unit}",
                self.omitted_lines
            ));
        }
        if self.missing(start, end, last + 1 - first) {
            notes.push("capture incomplete: requested lines missing or partial".to_owned());
        }
        let mut text = String::new();
        while first <= last {
            let mut run = first;
            while run < last
                && self.map.source(run + 1) - self.map.source(run) == 1
                && self.rows(run + 1, run + 1) == self.rows(first, first)
            {
                run += 1;
            }
            if !self.append(&mut text, first, run, ViewFormat::Numbered(budget)) {
                let n = self.map.source(first);
                let handle = self.handle().as_str();
                let next = if text.is_empty() {
                    format!("broxy log slice --raw '{handle}' {n}..{n} # requested through {end}")
                } else {
                    format!(
                        "broxy log slice --max-bytes {} '{handle}' {n}..{end}",
                        budget.0
                    )
                };
                notes.push(format!("byte limit at line {n}, next: {next}"));
                break;
            }
            first = run + 1;
        }
        RawSlice {
            text,
            truncation_notice: (!notes.is_empty()).then(|| notes.join(" | ")),
        }
    }

    fn grep_page(
        &self,
        pattern: &str,
        limit: usize,
        from: NonZeroUsize,
        context: Context,
        output: ViewFormat,
    ) -> Result<RawSlice, LogZoomError> {
        let mut notes = Vec::new();
        if self.omitted_lines > 0 {
            let unit = if self.omitted_lines == 1 { "line" } else { "lines" };
            notes.push(format!(
                "partial log: omitted {} malformed private JSON {unit}",
                self.omitted_lines
            ));
        }
        if self.extent != super::Extent::Complete
            || self.map.source(self.line_count()) > self.line_count()
        {
            notes.push("capture incomplete: searched retained lines only".to_owned());
        }
        let mut text = String::new();
        let mut seen = 0;
        let mut next = 1;
        let mut incomplete_window = false;
        let handle = self.handle().as_str();
        self.search(pattern, |first, last| {
            let hit = self.map.source(first);
            if hit < from.get() { return true; }
            if incomplete_window || seen == limit {
                let mode = match output {
                    ViewFormat::Raw => "--raw".to_owned(),
                    ViewFormat::Numbered(ByteBudget(bytes)) => format!("--max-bytes {bytes}"),
                };
                let reason = if incomplete_window { "more matches" } else { "match limit" };
                notes.push(format!(
                    "{reason}, reuse pattern: broxy log grep --from {hit} -C {} {mode} --limit {} -- '{handle}' \"$pattern\"",
                    context.0, limit.max(1),
                ));
                return false;
            }
            seen += 1;
            let (left, right) = self.map.neighbors(first, last, context.0, self.line_count());
            for row in left.max(next)..=right {
                if !self.append(&mut text, row, row, output) {
                    let n = self.map.source(row);
                    let end = self.map.source(right);
                    let mode = match output {
                        ViewFormat::Numbered(ByteBudget(bytes)) if n < end => format!("--max-bytes {bytes}"),
                        ViewFormat::Raw | ViewFormat::Numbered(_) => "--raw".to_owned(),
                    };
                    notes.push(format!(
                        "byte limit at line {n} (match {hit}), next: broxy log slice {mode} '{handle}' {n}..{end}"
                    ));
                    // Look ahead by one hit to offer an exact continuation,
                    // without consuming a hit from the next page.
                    incomplete_window = true;
                    return true;
                }
                next = row + 1;
            }
            true
        })?;
        Ok(RawSlice {
            text,
            truncation_notice: (!notes.is_empty()).then(|| notes.join(" | ")),
        })
    }

    fn append(&self, text: &mut String, first: usize, last: usize, output: ViewFormat) -> bool {
        let body = self.rows(first, first).trim_end_matches(['\r', '\n']);
        if let ViewFormat::Numbered(ByteBudget(limit)) = output {
            let start = self.map.source(first);
            let prefix = if first == last {
                format!("{start}: ")
            } else {
                format!("{start}..{}: ", self.map.source(last))
            };
            if prefix.len() + body.len() + 1 > limit.saturating_sub(text.len()) {
                return false;
            }
            text.push_str(&prefix);
        }
        text.push_str(body);
        text.push('\n');
        true
    }
}
