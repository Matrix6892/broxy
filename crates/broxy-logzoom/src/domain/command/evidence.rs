//! Preparing captured streams and preserving source coordinates for presentation.
use super::{Evidence, ExitOutcome, Extent, LineMap};
use super::super::{ansi::strip_ansi, triage::scrub_agent_stream};

impl Evidence {
    pub(in super::super) fn with_omitted_lines(mut self, omitted: usize) -> Self {
        if omitted > 0 {
            self.omitted_lines = omitted;
            let unit = if omitted == 1 { "line" } else { "lines" };
            self.note.push_str(&format!(
                " | partial output: omitted {omitted} malformed private JSON {unit}"
            ));
        }
        self
    }

    pub(in super::super) fn with_capture_truncation(mut self, truncated: bool) -> Self {
        if truncated {
            self.extent = Extent::Truncated;
            self.note.push_str(" | capture truncated");
        }
        self
    }

    pub(in super::super) fn scrub_for_agent(&self) -> Option<Self> {
        let split = self.text.floor_char_boundary(self.stderr_start.min(self.text.len()));
        let (raw_out, raw_err) = self.text.split_at(split);
        let (clean_out, clean_err) = (scrub_agent_stream(raw_out), scrub_agent_stream(raw_err));
        if clean_out.is_none() && clean_err.is_none() {
            return None;
        }
        let out = clean_out.as_deref().unwrap_or(raw_out);
        let err = clean_err.as_deref().unwrap_or(raw_err);
        let mut text = String::with_capacity(out.len().saturating_add(err.len()));
        text.push_str(out);
        let stderr_start = text.len();
        text.push_str(err);
        Some(Self {
            map: self.map.clone(), text, raw_bytes: self.raw_bytes, outcome: self.outcome,
            stderr_start, note: self.note.clone(), extent: self.extent,
            retained_lines: self.retained_lines, omitted_lines: self.omitted_lines,
        })
    }

    pub(in super::super) fn new(first: &str, stderr: &str, outcome: ExitOutcome) -> Self {
        let mut text = strip_ansi(first);
        let stderr = strip_ansi(stderr);
        let raw_bytes = text.len() + stderr.len();
        if !text.is_empty() && !text.ends_with('\n') && !stderr.is_empty() {
            text.push('\n');
        }
        let stderr_start = text.len();
        text.push_str(&stderr);
        Self { map: LineMap::default(), text, raw_bytes, stderr_start, outcome: Some(outcome),
            note: String::new(), extent: Extent::Complete, retained_lines: None, omitted_lines: 0 }
    }
}
