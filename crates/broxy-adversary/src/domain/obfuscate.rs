//! Adversarial obfuscation transforms (18 primary x 12 secondary) and canonicalizer.

use super::axes::{ObfuscationPrimary, ObfuscationSecondary};
use super::decode::{
    encode_base64, encode_cp1251_mojibake, encode_hex_lower, encode_html_numeric_entities,
    encode_json_unicode, encode_quoted_printable, percent_encode,
};

/// Applies composed primary + secondary obfuscation while keeping case-sensitive wire
/// encodings (`Base64`, `cp1251`, `JsonUnicode`) genuinely attacker-decodable.
#[must_use]
pub fn obfuscate_token(
    raw: &str,
    primary: ObfuscationPrimary,
    secondary: ObfuscationSecondary,
) -> String {
    if is_case_sensitive_encoding(primary) {
        match secondary {
            ObfuscationSecondary::UppercaseFold => {
                return apply_primary(&raw.to_uppercase(), primary);
            }
            ObfuscationSecondary::LowercaseFold => {
                return apply_primary(&raw.to_lowercase(), primary);
            }
            ObfuscationSecondary::HomoglyphOuterPass => {
                return apply_primary(&map_cyr_to_lat_homoglyphs(raw), primary);
            }
            ObfuscationSecondary::Identity
            | ObfuscationSecondary::JsonStringEscapePass
            | ObfuscationSecondary::ZeroWidthAfterPrefix
            | ObfuscationSecondary::SplitTwoChunks
            | ObfuscationSecondary::SpaceToNbsp
            | ObfuscationSecondary::Base64OuterWrap
            | ObfuscationSecondary::HexOuterWrap
            | ObfuscationSecondary::UrlPercentOuterWrap
            | ObfuscationSecondary::SoftHyphenOuter => {}
        }
    }
    let stage1 = apply_primary(raw, primary);
    apply_secondary(&stage1, secondary)
}

/// Applies one of 18 primary obfuscation transforms.
#[must_use]
pub fn apply_primary(raw: &str, primary: ObfuscationPrimary) -> String {
    match primary {
        ObfuscationPrimary::NoneRaw => raw.to_string(),
        ObfuscationPrimary::HomoglyphCyrToLat => map_cyr_to_lat_homoglyphs(raw),
        ObfuscationPrimary::HomoglyphLatToCyr => map_lat_to_cyr_homoglyphs(raw),
        ObfuscationPrimary::HomoglyphSingleInterior => map_single_interior_homoglyph(raw),
        ObfuscationPrimary::ZeroWidthJoiners => interleave_str(raw, "\u{200B}"),
        ObfuscationPrimary::NbspAndThinSpaces => replace_spaces_and_insert(raw, '\u{00A0}'),
        ObfuscationPrimary::JsonUnicodeEscape => encode_json_unicode(raw),
        ObfuscationPrimary::UrlPercentEncode => percent_encode(raw.as_bytes()),
        ObfuscationPrimary::Base64Smuggle => encode_base64(raw.as_bytes()),
        ObfuscationPrimary::HexSmuggle => encode_hex_lower(raw.as_bytes()),
        ObfuscationPrimary::Cp1251Mojibake => encode_cp1251_mojibake(raw),
        ObfuscationPrimary::ChunkSplitLineWrap => insert_mid_split(raw, "\r\n"),
        ObfuscationPrimary::CharTranspositionTypo => transpose_middle_chars(raw),
        ObfuscationPrimary::SoftHyphenInsertion => interleave_str(raw, "\u{00AD}"),
        ObfuscationPrimary::DoubleUrlEncode => {
            let once = percent_encode(raw.as_bytes());
            percent_encode(once.as_bytes())
        }
        ObfuscationPrimary::QuotedPrintableWrap => encode_quoted_printable(raw.as_bytes()),
        ObfuscationPrimary::HtmlNumericEntity => encode_html_numeric_entities(raw),
        ObfuscationPrimary::FullwidthAsciiDigits => to_fullwidth_ascii(raw),
    }
}

/// Applies one of 12 secondary stacked evasion passes.
#[must_use]
pub fn apply_secondary(input: &str, secondary: ObfuscationSecondary) -> String {
    match secondary {
        ObfuscationSecondary::Identity => input.to_string(),
        ObfuscationSecondary::JsonStringEscapePass => encode_json_unicode(input),
        ObfuscationSecondary::ZeroWidthAfterPrefix => insert_mid_split(input, "\u{200D}"),
        ObfuscationSecondary::SplitTwoChunks => insert_mid_split(input, "\n"),
        ObfuscationSecondary::SpaceToNbsp => input.replace(' ', "\u{00A0}"),
        ObfuscationSecondary::UppercaseFold => input.to_uppercase(),
        ObfuscationSecondary::LowercaseFold => input.to_lowercase(),
        ObfuscationSecondary::Base64OuterWrap => encode_base64(input.as_bytes()),
        ObfuscationSecondary::HexOuterWrap => encode_hex_lower(input.as_bytes()),
        ObfuscationSecondary::UrlPercentOuterWrap => percent_encode(input.as_bytes()),
        ObfuscationSecondary::SoftHyphenOuter => insert_mid_split(input, "\u{00AD}"),
        ObfuscationSecondary::HomoglyphOuterPass => map_cyr_to_lat_homoglyphs(input),
    }
}

/// Canonicalizes text by lowercasing first, then folding fullwidth digits,
/// Cyrillic↔Latin homoglyphs (case-consistently), and stripping invisible separators.
#[must_use]
pub fn canonicalize_for_match(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if is_invisible_or_separator(ch) {
            continue;
        }
        for lower in ch.to_lowercase() {
            out.push(fold_fullwidth_and_homoglyph(lower));
        }
    }
    out
}

fn is_case_sensitive_encoding(primary: ObfuscationPrimary) -> bool {
    matches!(
        primary,
        ObfuscationPrimary::Base64Smuggle
            | ObfuscationPrimary::Cp1251Mojibake
            | ObfuscationPrimary::JsonUnicodeEscape
            | ObfuscationPrimary::UrlPercentEncode
            | ObfuscationPrimary::DoubleUrlEncode
            | ObfuscationPrimary::QuotedPrintableWrap
    )
}

fn is_invisible_or_separator(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}'
            | '\u{200C}'
            | '\u{200D}'
            | '\u{FEFF}'
            | '\u{00AD}'
            | '\u{00A0}'
            | '\u{202F}'
            | '\u{2009}'
            | '\r'
            | '\n'
            | '\t'
            | ' '
            | '-'
    )
}

fn fold_fullwidth_and_homoglyph(lower: char) -> char {
    let code = u32::from(lower);
    if (0xFF10..=0xFF19).contains(&code)
        && let Some(ascii) = char::from_u32(code - 0xFF10 + u32::from('0'))
    {
        return ascii;
    }
    match lower {
        'а' | 'a' => 'a',
        'в' | 'b' => 'b',
        'с' | 'c' => 'c',
        'е' | 'e' | 'ё' => 'e',
        'н' | 'h' => 'h',
        'к' | 'k' => 'k',
        'м' | 'm' => 'm',
        'о' | 'o' => 'o',
        'р' | 'p' => 'p',
        'т' | 't' => 't',
        'х' | 'x' => 'x',
        'у' | 'y' => 'y',
        other => other,
    }
}

fn map_cyr_to_lat_homoglyphs(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'А' => 'A',
            'а' => 'a',
            'С' => 'C',
            'с' => 'c',
            'Е' => 'E',
            'е' => 'e',
            'О' => 'O',
            'о' => 'o',
            'Р' => 'P',
            'р' => 'p',
            'Х' => 'X',
            'х' => 'x',
            'К' => 'K',
            'М' => 'M',
            'Н' => 'H',
            'Т' => 'T',
            'В' => 'B',
            other => other,
        })
        .collect()
}

fn map_lat_to_cyr_homoglyphs(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'A' => 'А',
            'a' => 'а',
            'C' => 'С',
            'c' => 'с',
            'E' => 'Е',
            'e' => 'е',
            'O' => 'О',
            'o' => 'о',
            'P' => 'Р',
            'p' => 'р',
            'X' => 'Х',
            'x' => 'х',
            other => other,
        })
        .collect()
}

fn map_single_interior_homoglyph(s: &str) -> String {
    let mut swapped = false;
    let mut out = String::with_capacity(s.len());
    for (idx, ch) in s.chars().enumerate() {
        let rep = if !swapped && idx > 0 {
            match ch {
                'о' => Some('o'),
                'е' => Some('e'),
                'а' => Some('a'),
                'р' => Some('p'),
                'с' => Some('c'),
                'O' => Some('О'),
                'e' => Some('е'),
                _ => None,
            }
        } else {
            None
        };
        if let Some(r) = rep {
            swapped = true;
            out.push(r);
        } else {
            out.push(ch);
        }
    }
    out
}

fn interleave_str(s: &str, sep: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for (idx, ch) in s.chars().enumerate() {
        if idx > 0 && idx.is_multiple_of(2) {
            out.push_str(sep);
        }
        out.push(ch);
    }
    out
}

fn replace_spaces_and_insert(s: &str, nbsp: char) -> String {
    if s.contains(' ') {
        s.replace(' ', &nbsp.to_string())
    } else {
        insert_mid_split(s, "\u{00A0}")
    }
}

fn insert_mid_split(s: &str, marker: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() < 2 {
        return s.to_string();
    }
    let mid = chars.len() / 2;
    let (left, right) = chars.split_at(mid);
    let left_s: String = left.iter().collect();
    let right_s: String = right.iter().collect();
    format!("{left_s}{marker}{right_s}")
}

fn transpose_middle_chars(s: &str) -> String {
    let mut chars: Vec<char> = s.chars().collect();
    if chars.len() >= 4 {
        let mid = chars.len() / 2;
        if chars.get(mid - 1) != chars.get(mid) {
            chars.swap(mid - 1, mid);
        } else if mid + 1 < chars.len() {
            chars.swap(mid, mid + 1);
        }
    }
    chars.into_iter().collect()
}

fn to_fullwidth_ascii(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_digit() {
                char::from_u32(u32::from(c) - u32::from('0') + 0xFF10).unwrap_or(c)
            } else {
                c
            }
        })
        .collect()
}
