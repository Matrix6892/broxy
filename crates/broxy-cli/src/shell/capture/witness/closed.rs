//! Closed-state line stepping for [`super::PrefixWitness`].

use std::ops::Range;

use broxy_proxy::domain::mixed_json::{
    JsonFrame, is_self_contained_problem_line, json_frame, line_has_json_error,
};

use super::{
    PrefixWitness, UnprovenReason, WitnessMode,
    scan::{PemStep, has_unclosed_json_like_opener, scan_pem_markers},
};

impl PrefixWitness {
    pub(super) fn step_closed<'a>(
        &mut self,
        body: &str,
        rest: &'a str,
        ending: &str,
        started_closed: bool,
    ) -> Option<&'a str> {
        match json_frame(rest, false) {
            Ok(JsonFrame::Text) => {
                if !self.advance_prefix_before_json(rest) {
                    return None;
                }
                if self.quotes.is_open() {
                    self.quotes.advance_until_closed(ending);
                }
                None
            }
            Ok(JsonFrame::Complete(span)) => {
                self.step_closed_complete(body, rest, span, started_closed)
            }
            Ok(JsonFrame::Pending(start)) => self.step_closed_pending(rest, start),
            Err(_) => self.step_closed_err(body, rest, started_closed),
        }
    }

    fn step_closed_complete<'a>(
        &mut self,
        body: &str,
        rest: &'a str,
        span: Range<usize>,
        started_closed: bool,
    ) -> Option<&'a str> {
        let prefix = rest.get(..span.start)?;
        if !self.advance_prefix_before_json(prefix) {
            return None;
        }
        if self.quotes.is_open() || self.pem_depth > 0 {
            return rest.get(span.start..);
        }
        let doc = rest.get(span.clone())?;
        if line_has_json_error(doc) {
            self.record_broken_line(body, started_closed);
            return None;
        }
        rest.get(span.end..)
    }

    fn step_closed_pending<'a>(&mut self, rest: &'a str, start: usize) -> Option<&'a str> {
        let prefix = rest.get(..start)?;
        if !self.advance_prefix_before_json(prefix) {
            return None;
        }
        if self.quotes.is_open() || self.pem_depth > 0 {
            return rest.get(start..);
        }
        self.mode = WitnessMode::OpenJson {
            stack: Vec::new(),
            in_string: false,
            escaped: false,
        };
        rest.get(start..)
    }

    fn step_closed_err<'a>(
        &mut self,
        body: &str,
        rest: &'a str,
        started_closed: bool,
    ) -> Option<&'a str> {
        if let Some(brace_pos) = rest.find(['{', '['])
            && brace_pos > 0
        {
            let prefix = rest.get(..brace_pos)?;
            let mut probe_quotes = self.quotes;
            probe_quotes.advance_collecting(prefix, None);
            if probe_quotes.is_open() || prefix.contains("-----BEGIN ") {
                if matches!(
                    scan_pem_markers(&mut self.pem_depth, prefix, false),
                    PemStep::Unbalanced
                ) {
                    self.mode = WitnessMode::Unproven(UnprovenReason::UnbalancedPem);
                    return None;
                }
                self.quotes = probe_quotes;
                return rest.get(brace_pos..);
            }
        }
        self.record_broken_line(body, started_closed);
        None
    }

    fn advance_prefix_before_json(&mut self, prefix: &str) -> bool {
        if matches!(
            scan_pem_markers(&mut self.pem_depth, prefix, false),
            PemStep::Unbalanced
        ) {
            self.mode = WitnessMode::Unproven(UnprovenReason::UnbalancedPem);
            return false;
        }
        if self.pem_depth > 0 {
            return true;
        }
        let mut unquoted = String::new();
        self.quotes.advance_collecting(prefix, Some(&mut unquoted));
        if !self.quotes.is_open() && has_unclosed_json_like_opener(&unquoted) {
            self.mode = WitnessMode::Unproven(UnprovenReason::UnclosedJsonOpener);
            return false;
        }
        true
    }

    fn record_broken_line(&mut self, body: &str, started_closed: bool) {
        if started_closed
            && !self.quotes.is_open()
            && self.pem_depth == 0
            && is_self_contained_problem_line(body)
        {
            self.just_omitted = true;
        } else {
            self.mode = WitnessMode::Unproven(UnprovenReason::MalformedJson);
        }
    }
}
