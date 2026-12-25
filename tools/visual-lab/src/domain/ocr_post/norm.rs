//! OCR digit-boundary normalization for Cyrillic and adjacent Cyrillic-homoglyph Latin letters.

/// Restores dropped OCR spaces between Cyrillic (or Cyrillic-adjacent homoglyph Latin) letters
/// and `>= 3`-digit runs while keeping `1С`, `I11.9`, `ST00012`, and `[V...]` visual tags intact.
#[must_use]
pub fn normalize_ocr_digit_boundaries(text: &str) -> String {
    if text.starts_with('[') && text.ends_with(']') && !text.contains(' ') {
        return text.to_owned();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len() + 4);
    let mut i = 0_usize;
    while let Some(&ch) = chars.get(i) {
        if ch.is_ascii_digit() {
            let start = i;
            while chars.get(i).is_some_and(char::is_ascii_digit) {
                i += 1;
            }
            let long_run = i - start >= 3;
            let prev_cyr = start
                .checked_sub(1)
                .is_some_and(|p| has_cyrillic_word_edge(&chars, p, -1));
            if long_run && prev_cyr {
                out.push(' ');
            }
            for &d in chars.get(start..i).unwrap_or(&[]) {
                out.push(d);
            }
            let next_cyr = i < chars.len() && has_cyrillic_word_edge(&chars, i, 1);
            if long_run && next_cyr {
                out.push(' ');
            }
        } else {
            out.push(ch);
            i += 1;
        }
    }
    out
}

const fn is_cyrillic_letter(ch: char) -> bool {
    matches!(ch, '\u{0400}'..='\u{04FF}')
}

const fn is_cyrillic_homoglyph_latin(ch: char) -> bool {
    matches!(
        ch,
        'A' | 'B'
            | 'C'
            | 'E'
            | 'H'
            | 'K'
            | 'M'
            | 'O'
            | 'P'
            | 'T'
            | 'X'
            | 'a'
            | 'c'
            | 'e'
            | 'k'
            | 'm'
            | 'o'
            | 'p'
            | 't'
            | 'x'
    )
}

fn has_cyrillic_word_edge(chars: &[char], idx: usize, step: isize) -> bool {
    let Some(&edge) = chars.get(idx) else {
        return false;
    };
    if is_cyrillic_letter(edge) {
        return true;
    }
    if !is_cyrillic_homoglyph_latin(edge) {
        return false;
    }
    let mut cur = idx;
    while let Some(next) = cur.checked_add_signed(step) {
        let Some(&c) = chars.get(next) else {
            break;
        };
        if is_cyrillic_letter(c) {
            return true;
        }
        if !is_cyrillic_homoglyph_latin(c) {
            return false;
        }
        cur = next;
    }
    false
}
