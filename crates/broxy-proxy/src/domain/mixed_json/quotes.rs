//! Multi-line delimiter tracking (Rust raw strings, triple quotes, JS template backticks, PEM)
//! shared by both short-transcript boundary proofs and streaming mixed-output isolation.

use super::scan::rust_raw_string_opener;

/// Tracks unclosed multi-line string/template/PEM contexts across physical lines and chunks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MultilineQuoteState {
    in_raw: Option<usize>,
    triple_double: bool,
    triple_single: bool,
    backtick: bool,
    pem_depth: usize,
}

impl MultilineQuoteState {
    /// Returns true when any multi-line quote, JS template backtick, or PEM block is open.
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.in_raw.is_some()
            || self.triple_double
            || self.triple_single
            || self.backtick
            || self.pem_depth > 0
    }

    /// Advances delimiter and PEM state across `text` (must contain non-JSON gaps only).
    pub fn advance(&mut self, text: &str) {
        self.advance_pem(text);
        let bytes = text.as_bytes();
        let mut i = 0;
        while let Some(&b) = bytes.get(i) {
            if let Some(hashes) = self.in_raw {
                if b == b'"'
                    && bytes
                        .get(i + 1..i + 1 + hashes)
                        .is_some_and(|s| s.iter().all(|&c| c == b'#'))
                {
                    self.in_raw = None;
                    i += 1 + hashes;
                } else {
                    i += 1;
                }
                continue;
            }
            if self.backtick {
                if b == b'\\' {
                    i = i.saturating_add(2);
                } else if b == b'`' {
                    self.backtick = false;
                    i += 1;
                } else {
                    i += 1;
                }
                continue;
            }
            if !self.triple_single && bytes.get(i..i + 3) == Some(b"\"\"\"") {
                self.triple_double = !self.triple_double;
                i += 3;
                continue;
            }
            if !self.triple_double && bytes.get(i..i + 3) == Some(b"'''") {
                self.triple_single = !self.triple_single;
                i += 3;
                continue;
            }
            if !self.triple_double && !self.triple_single {
                if b == b'`' {
                    self.backtick = true;
                    i += 1;
                    continue;
                }
                if let Some((hashes, next_i)) = rust_raw_string_opener(bytes, i) {
                    self.in_raw = Some(hashes);
                    i = next_i;
                    continue;
                }
            }
            i += 1;
        }
    }

    fn advance_pem(&mut self, text: &str) {
        if !text.contains("-----BEGIN ") && !text.contains("-----END ") {
            return;
        }
        for line in text.lines() {
            if line.contains("-----BEGIN ") {
                self.pem_depth = self.pem_depth.saturating_add(1);
            }
            if line.contains("-----END ") {
                self.pem_depth = self.pem_depth.saturating_sub(1);
            }
        }
    }
}
