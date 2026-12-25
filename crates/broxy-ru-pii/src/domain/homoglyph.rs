//! Cyrillic/Latin confusable normalizer and zero-width stripper with exact byte-span mapping.

/// Maps one emitted normalized character slice back to its source byte range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CharSpan {
    pub norm_start: usize,
    pub norm_end: usize,
    pub orig_start: usize,
    pub orig_end: usize,
}

/// Normalized view preserving exact byte-offset mapping back to the original string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedText {
    pub text: String,
    pub spans: Vec<CharSpan>,
    pub obfuscated_chars: usize,
    pub stripped_invisibles: usize,
}

impl NormalizedText {
    /// Maps a normalized byte range `norm_start..norm_end` back to original UTF-8 byte bounds.
    #[must_use]
    pub fn map_span(&self, norm_start: usize, norm_end: usize) -> Option<(usize, usize)> {
        if norm_start >= norm_end || self.spans.is_empty() {
            return None;
        }
        let first_idx = self.spans.partition_point(|s| s.norm_end <= norm_start);
        let last_idx = self.spans.partition_point(|s| s.norm_start < norm_end);
        if first_idx >= self.spans.len() || last_idx == 0 || last_idx <= first_idx {
            return None;
        }
        let first = self.spans.get(first_idx)?;
        let last = self.spans.get(last_idx - 1)?;
        Some((first.orig_start, last.orig_end))
    }
}

/// Strips zero-width/soft-hyphen invisibles and normalizes exotic spaces to ASCII `' '`.
/// Used before checksum scanning so inserted ZWSP/ZWNJ cannot evade digit validators.
#[must_use]
pub fn strip_invisibles(orig: &str) -> NormalizedText {
    let mut text = String::with_capacity(orig.len());
    let mut spans = Vec::with_capacity(orig.chars().count());
    let mut stripped_invisibles = 0usize;

    for (orig_start, ch) in orig.char_indices() {
        let orig_end = orig_start + ch.len_utf8();
        if is_invisible(ch) {
            stripped_invisibles += 1;
            continue;
        }
        let mapped = normalize_space(ch);
        let norm_start = text.len();
        text.push(mapped);
        let norm_end = text.len();
        spans.push(CharSpan {
            norm_start,
            norm_end,
            orig_start,
            orig_end,
        });
    }

    NormalizedText {
        text,
        spans,
        obfuscated_chars: 0,
        stripped_invisibles,
    }
}

/// Produces a lowercase, `ё->е`, invisible-stripped, Latin-confusable-to-Cyrillic view.
/// Suitable for matching Russian dictionary entities and declined initials.
#[must_use]
pub fn normalize_for_match(orig: &str) -> NormalizedText {
    let mut text = String::with_capacity(orig.len());
    let mut spans = Vec::with_capacity(orig.chars().count());
    let mut obfuscated_chars = 0usize;
    let mut stripped_invisibles = 0usize;

    for (orig_start, ch) in orig.char_indices() {
        let orig_end = orig_start + ch.len_utf8();
        if is_invisible(ch) {
            stripped_invisibles += 1;
            continue;
        }
        let space_norm = normalize_space(ch);
        let (folded, was_confusable) = fold_confusable_to_cyrillic(space_norm);
        if was_confusable {
            obfuscated_chars += 1;
        }
        let norm_start = text.len();
        for lower in folded.to_lowercase() {
            let final_ch = if lower == 'ё' { 'е' } else { lower };
            text.push(final_ch);
        }
        let norm_end = text.len();
        spans.push(CharSpan {
            norm_start,
            norm_end,
            orig_start,
            orig_end,
        });
    }

    NormalizedText {
        text,
        spans,
        obfuscated_chars,
        stripped_invisibles,
    }
}

/// Returns true if an original span contains zero-width/invisible chars or Latin lookalikes.
#[must_use]
pub fn span_has_obfuscation(orig_slice: &str) -> bool {
    let mut has_cyrillic = false;
    let mut has_latin_confusable = false;
    for ch in orig_slice.chars() {
        if is_invisible(ch) || ch == '\u{00A0}' {
            return true;
        }
        if is_cyrillic(ch) {
            has_cyrillic = true;
        }
        if fold_confusable_to_cyrillic(ch).1 {
            has_latin_confusable = true;
        }
    }
    has_latin_confusable && (has_cyrillic || orig_slice.len() >= 2)
}

#[must_use]
pub const fn is_invisible(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}' | '\u{00AD}'
    )
}

#[must_use]
pub const fn normalize_space(ch: char) -> char {
    match ch {
        '\u{00A0}' | '\u{2002}' | '\u{2003}' | '\u{2007}' | '\u{2009}' | '\u{202F}' => ' ',
        other => other,
    }
}

/// Maps visually identical Latin letters to their Cyrillic counterparts.
#[must_use]
pub const fn fold_confusable_to_cyrillic(ch: char) -> (char, bool) {
    match ch {
        'A' => ('А', true),
        'B' => ('В', true),
        'C' => ('С', true),
        'E' => ('Е', true),
        'H' => ('Н', true),
        'K' => ('К', true),
        'M' => ('М', true),
        'O' => ('О', true),
        'P' => ('Р', true),
        'T' => ('Т', true),
        'X' => ('Х', true),
        'a' => ('а', true),
        'c' => ('с', true),
        'e' => ('е', true),
        'o' => ('о', true),
        'p' => ('р', true),
        'x' => ('х', true),
        'y' => ('у', true),
        other => (other, false),
    }
}

#[must_use]
pub const fn is_cyrillic(ch: char) -> bool {
    matches!(ch, '\u{0400}'..='\u{04FF}')
}
