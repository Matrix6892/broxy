//! A local model view. Only mapped source byte ranges may be used for redaction.

use std::ops::Range;

use zeroize::Zeroizing;

use super::homoglyph::{CharSpan, fold_confusable_to_cyrillic, is_cyrillic, is_invisible};

/// Owns sensitive text. Offsets in both directions are half-open UTF-8 byte ranges.
pub struct Normalized {
    text: Zeroizing<String>,
    edits: Vec<CharSpan>,
    protected: Vec<Range<usize>>,
}

/// Protected intervals are copied verbatim and break words. Callers must
/// identify language-specific code regions that look exactly like prose.
pub fn normalize(text: &str, protected: &[Range<usize>]) -> Result<Normalized, &'static str> {
    let protected = barriers(text, protected)?;
    // Each Latin substitution grows by one byte. Reserve before writing so
    // reallocation cannot leave a second, unwiped copy of sensitive text.
    let extra = text.bytes().filter(u8::is_ascii_alphabetic).count();
    let mut buffer = Zeroizing::new(String::new());
    buffer
        .try_reserve_exact(text.len() + extra)
        .map_err(|_| "projection too large")?;
    let mut view = Normalized {
        text: buffer,
        edits: Vec::new(),
        protected: Vec::new(),
    };
    let mut cursor = 0;
    for span in &protected {
        let free = text
            .get(cursor..span.start)
            .ok_or("invalid free interval")?;
        view.project(free, cursor)?;
        let locked = text
            .get(span.start..span.end)
            .ok_or("invalid protected interval")?;
        view.text.push_str(locked);
        cursor = span.end;
    }
    view.project(text.get(cursor..).ok_or("invalid free tail")?, cursor)?;
    view.protected = protected;
    Ok(view)
}

impl Normalized {
    /// For local inference only. Never send this text in place of the source.
    #[must_use]
    pub fn text(&self) -> &str {
        self.text.as_str()
    }

    /// Reject empty, invalid or protected predictions, including crossings.
    pub fn original(&self, span: Range<usize>) -> Result<Range<usize>, &'static str> {
        validate(self.text(), &span)?;
        // Deleted bytes at a cut belong to neither neighbour alone. A span
        // straddling that cut always covers the entire deleted sequence.
        let left = self.edits.partition_point(|e| e.norm_end <= span.start);
        let right = self.edits.partition_point(|e| e.norm_start < span.end);
        let prior = |n: usize| self.edits.get(..n).and_then(|prefix| prefix.last());
        let start = source_offset(prior(left), span.start);
        let end = source_offset(prior(right), span.end);
        let next = self.protected.partition_point(|r| r.end <= start);
        if self.protected.get(next).is_some_and(|r| r.start < end) {
            return Err("prediction overlaps a protected range");
        }
        Ok(start..end)
    }

    fn project(&mut self, input: &str, base: usize) -> Result<(), &'static str> {
        let mut start = 0;
        for (i, ch) in input.char_indices() {
            if ch.is_alphanumeric()
                || matches!(ch, '_' | '&' | '@' | '#')
                || is_invisible(ch)
                || soft_wrap(input, i, ch)
            {
                continue;
            }
            // Keep qualified identifiers and hyphenated codes in one token.
            if matches!(ch, '.' | '-')
                && start < i
                && input
                    .get(i + 1..)
                    .and_then(|s| s.chars().next())
                    .is_some_and(char::is_alphanumeric)
            {
                continue;
            }
            let word = input.get(start..i).ok_or("invalid word boundary")?;
            self.word(word, base + start);
            self.text.push(ch);
            start = i + ch.len_utf8();
        }
        self.word(input.get(start..).ok_or("invalid word tail")?, base + start);
        Ok(())
    }

    fn word(&mut self, word: &str, base: usize) {
        if !cyrillic_word(word) {
            self.text.push_str(word);
            return;
        }
        let gap = |c| is_invisible(c) || matches!(c, '\r' | '\n');
        let first = word.len() - word.trim_start_matches(gap).len();
        let end = word.trim_end_matches(gap).len();
        for (i, ch) in word.char_indices() {
            let (mapped, changed) = fold_confusable_to_cyrillic(ch);
            let removed = first <= i && i < end && gap(ch);
            let norm_start = self.text.len();
            if !removed {
                self.text.push(mapped);
            }
            if removed || changed {
                self.edits.push(CharSpan {
                    norm_start,
                    norm_end: self.text.len(),
                    orig_start: base + i,
                    orig_end: base + i + ch.len_utf8(),
                });
            }
        }
    }
}

fn validate(text: &str, span: &Range<usize>) -> Result<(), &'static str> {
    if span.is_empty() || !text.is_char_boundary(span.start) || !text.is_char_boundary(span.end) {
        return Err("invalid UTF-8 byte range");
    }
    Ok(())
}

fn barriers(text: &str, spans: &[Range<usize>]) -> Result<Vec<Range<usize>>, &'static str> {
    let mut sorted = spans.to_vec();
    sorted.sort_unstable_by_key(|range| range.start);
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(sorted.len());
    for range in sorted {
        validate(text, &range)?;
        if let Some(last) = merged.last_mut()
            && range.start <= last.end
        {
            last.end = last.end.max(range.end);
            continue;
        }
        merged.push(range);
    }
    Ok(merged)
}

fn cyrillic_word(word: &str) -> bool {
    let mut anchored = false;
    for ch in word.chars() {
        if is_cyrillic(ch) && ch.is_alphabetic() {
            anchored = true;
        } else if !is_invisible(ch)
            && !matches!(ch, '\r' | '\n')
            && !fold_confusable_to_cyrillic(ch).1
        {
            return false;
        }
    }
    anchored
}

fn soft_wrap(text: &str, offset: usize, ch: char) -> bool {
    matches!(ch, '\r' | '\n')
        && text.get(..offset).is_some_and(|before| {
            before.ends_with('\u{00ad}') || (ch == '\n' && before.ends_with("\u{00ad}\r"))
        })
}

fn source_offset(edit: Option<&CharSpan>, offset: usize) -> usize {
    match edit {
        Some(previous) => previous.orig_end + (offset - previous.norm_end),
        None => offset,
    }
}
