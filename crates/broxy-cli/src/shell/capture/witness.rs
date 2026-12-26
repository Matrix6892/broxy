//! Pre-truncation online prefix-closure witness shared across short, offline-overflow, and
//! daemon-overflow command captures.
//!
//! Tracks ANSI state, multi-line quotes/raw strings/triple quotes/backticks, PEM balance,
//! multi-line JSON nesting, genuine non-JSON text presence, and post-omission closure strictly
//! BEFORE any `Window` drops middle rows or clips lines at 16 KiB, and BEFORE any daemon
//! `CaptureFinish` runs on truncated output.

use std::borrow::Cow;

use broxy_logzoom::domain::ansi::Ansi;
use broxy_proxy::domain::mixed_json::{line_starts_with_closing_fragment, split_line_ending};

mod closed;
mod proof;
mod scan;
pub(super) use proof::{PrefixProof, UnprovenReason, WitnessSnapshot};
pub(super) use scan::is_genuine_non_json_line;
use scan::{JsonStep, PemStep, QuoteState, advance_open_json, scan_pem_markers};

const SCANNER_CARRY_MARGIN_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
enum WitnessMode {
    Closed,
    OpenJson {
        stack: Vec<u8>,
        in_string: bool,
        escaped: bool,
    },
    Unproven(UnprovenReason),
}

/// Online O(depth) witness validating prefix closure before any window clipping or truncation.
pub(super) struct PrefixWitness {
    ansi: Ansi,
    mode: WitnessMode,
    quotes: QuoteState,
    pem_depth: usize,
    just_omitted: bool,
    has_non_json: bool,
    complete_lines: usize,
    bytes_since_multiline_close: Option<usize>,
}

impl Default for PrefixWitness {
    fn default() -> Self {
        Self::new()
    }
}

impl PrefixWitness {
    #[must_use]
    pub(super) fn new() -> Self {
        Self {
            ansi: Ansi::default(),
            mode: WitnessMode::Closed,
            quotes: QuoteState::default(),
            pem_depth: 0,
            just_omitted: false,
            has_non_json: false,
            complete_lines: 0,
            bytes_since_multiline_close: None,
        }
    }

    pub(super) fn mark_unproven(&mut self, reason: UnprovenReason) {
        self.mode = WitnessMode::Unproven(reason);
    }

    #[must_use]
    pub(super) const fn is_in_open_json(&self) -> bool {
        matches!(self.mode, WitnessMode::OpenJson { .. })
    }

    #[must_use]
    pub(super) const fn is_unproven(&self) -> bool {
        matches!(self.mode, WitnessMode::Unproven(_))
    }

    #[must_use]
    pub(super) const fn snapshot(&self) -> WitnessSnapshot {
        let scanner_flushed = match self.bytes_since_multiline_close {
            None => true,
            Some(bytes) => bytes >= SCANNER_CARRY_MARGIN_BYTES,
        };
        match (self.prove_salvageable(), scanner_flushed) {
            (Some(proof), true) => WitnessSnapshot::Salvageable(proof),
            (Some(_), false) | (None, true | false) => WitnessSnapshot::NotSalvageable,
        }
    }

    /// Proves that ALL complete lines observed so far (e.g. before `InvalidUtf8`) are closed.
    #[must_use]
    pub(super) const fn prove_salvageable(&self) -> Option<PrefixProof> {
        if matches!(self.mode, WitnessMode::Closed)
            && !self.quotes.is_open()
            && self.pem_depth == 0
            && matches!(self.ansi, Ansi::Text)
            && !self.just_omitted
            && self.has_non_json
            && self.complete_lines > 0
        {
            Some(PrefixProof::new(self.complete_lines))
        } else {
            None
        }
    }

    /// Feeds one complete `\n`-terminated raw physical line prior to truncation or windowing.
    pub(super) fn feed_line(&mut self, raw_line: &str) {
        if self.is_unproven() {
            return;
        }
        let cleaned: Cow<'_, str> =
            if matches!(self.ansi, Ansi::Text) && !raw_line.contains('\x1b') {
                Cow::Borrowed(raw_line)
            } else {
                Cow::Owned(self.ansi.push(raw_line))
            };
        let (body, ending) = split_line_ending(&cleaned);
        if ending.is_empty() {
            // An ANSI control string swallowed a physical line separator. A
            // subsequent newline cannot certify the discarded prefix.
            self.mark_unproven(UnprovenReason::IncompleteEofLine);
            return;
        }
        self.complete_lines = self.complete_lines.saturating_add(1);
        if let Some(bytes) = &mut self.bytes_since_multiline_close {
            *bytes = bytes.saturating_add(cleaned.len());
        }
        if !self.check_post_omission(body) {
            return;
        }
        let started_closed = matches!(self.mode, WitnessMode::Closed)
            && !self.quotes.is_open()
            && self.pem_depth == 0;
        self.scan_body(body, ending, started_closed);
        if started_closed
            && matches!(self.mode, WitnessMode::Closed)
            && !self.quotes.is_open()
            && self.pem_depth == 0
            && !self.just_omitted
            && is_genuine_non_json_line(body)
        {
            self.has_non_json = true;
        }
    }

    fn check_post_omission(&mut self, body: &str) -> bool {
        if !self.just_omitted {
            return true;
        }
        if body.trim().is_empty() {
            return false;
        }
        if line_starts_with_closing_fragment(body) {
            self.mode = WitnessMode::Unproven(UnprovenReason::StrayCloserAfterOmission);
            return false;
        }
        self.just_omitted = false;
        true
    }

    fn note_multiline_close(&mut self, started_closed: bool) {
        if !started_closed {
            self.bytes_since_multiline_close = Some(0);
        }
    }

    fn scan_body(&mut self, body: &str, ending: &str, started_closed: bool) {
        let mut rest = body;
        while !rest.is_empty() && !self.is_unproven() {
            let next = if self.is_in_open_json() {
                self.step_open_json(rest, started_closed)
            } else if self.pem_depth > 0 {
                self.step_open_pem(rest, started_closed)
            } else if self.quotes.is_open() {
                self.step_open_quote(rest, ending, started_closed)
            } else {
                self.step_closed(body, rest, ending, started_closed)
            };
            match next {
                Some(tail) => rest = tail,
                None => return,
            }
        }
    }

    fn step_open_json<'a>(&mut self, rest: &'a str, started_closed: bool) -> Option<&'a str> {
        let WitnessMode::OpenJson {
            stack,
            in_string,
            escaped,
        } = &mut self.mode
        else {
            return None;
        };
        match advance_open_json(stack, in_string, escaped, rest) {
            JsonStep::StillOpen => None,
            JsonStep::ClosedAt(pos) => {
                self.mode = WitnessMode::Closed;
                self.note_multiline_close(started_closed);
                rest.get(pos..)
            }
            JsonStep::Invalid => {
                self.mode = WitnessMode::Unproven(UnprovenReason::MalformedJson);
                None
            }
            JsonStep::TooDeep => {
                self.mode = WitnessMode::Unproven(UnprovenReason::OpenJsonTooDeep);
                None
            }
        }
    }

    fn step_open_pem<'a>(&mut self, rest: &'a str, started_closed: bool) -> Option<&'a str> {
        match scan_pem_markers(&mut self.pem_depth, rest, true) {
            PemStep::Ok => None,
            PemStep::ClosedAt(pos) => {
                self.note_multiline_close(started_closed);
                rest.get(pos..)
            }
            PemStep::Unbalanced => {
                self.mode = WitnessMode::Unproven(UnprovenReason::UnbalancedPem);
                None
            }
        }
    }

    fn step_open_quote<'a>(
        &mut self,
        rest: &'a str,
        ending: &str,
        started_closed: bool,
    ) -> Option<&'a str> {
        match self.quotes.advance_until_closed(rest) {
            Some(pos) => {
                let chunk = rest.get(..pos).unwrap_or("");
                if matches!(
                    scan_pem_markers(&mut self.pem_depth, chunk, false),
                    PemStep::Unbalanced
                ) {
                    self.mode = WitnessMode::Unproven(UnprovenReason::UnbalancedPem);
                    return None;
                }
                self.note_multiline_close(started_closed);
                rest.get(pos..)
            }
            None => {
                if matches!(
                    scan_pem_markers(&mut self.pem_depth, rest, false),
                    PemStep::Unbalanced
                ) {
                    self.mode = WitnessMode::Unproven(UnprovenReason::UnbalancedPem);
                    return None;
                }
                self.quotes.advance_until_closed(ending);
                None
            }
        }
    }
}
