//! Strict ITU-T T.61 (`TeletexString`, ASN.1 tag `0x14`) validation and Unicode decoding.

use super::der::crypto_error;
use crate::ProxyError;

fn map_t61_g2_single(b: u8) -> Option<char> {
    match b {
        0xa1 => Some('\u{00a1}'), 0xa2 => Some('\u{00a2}'), 0xa3 => Some('\u{00a3}'),
        0xa4 => Some('$'),        0xa5 => Some('\u{00a5}'), 0xa6 => Some('#'),
        0xa7 => Some('\u{00a7}'), 0xa8 => Some('\u{00a4}'), 0xab => Some('\u{00ab}'),
        0xb0 => Some('\u{00b0}'), 0xb1 => Some('\u{00b1}'), 0xb2 => Some('\u{00b2}'),
        0xb3 => Some('\u{00b3}'), 0xb4 => Some('\u{00d7}'), 0xb5 => Some('\u{00b5}'),
        0xb6 => Some('\u{00b6}'), 0xb7 => Some('\u{00b7}'), 0xb8 => Some('\u{00f7}'),
        0xbb => Some('\u{00bb}'), 0xbc => Some('\u{00bc}'), 0xbd => Some('\u{00bd}'),
        0xbe => Some('\u{00be}'), 0xbf => Some('\u{00bf}'),
        0xe0 => Some('\u{2126}'), 0xe1 => Some('\u{00c6}'), 0xe2 => Some('\u{00d0}'),
        0xe3 => Some('\u{00aa}'), 0xe4 => Some('\u{0126}'), 0xe6 => Some('\u{0132}'),
        0xe7 => Some('\u{013f}'), 0xe8 => Some('\u{0141}'), 0xe9 => Some('\u{00d8}'),
        0xea => Some('\u{0152}'), 0xeb => Some('\u{00ba}'), 0xec => Some('\u{00de}'),
        0xed => Some('\u{0166}'), 0xee => Some('\u{014a}'), 0xef => Some('\u{0149}'),
        0xf0 => Some('\u{0138}'), 0xf1 => Some('\u{00e6}'), 0xf2 => Some('\u{0111}'),
        0xf3 => Some('\u{00f0}'), 0xf4 => Some('\u{0127}'), 0xf5 => Some('\u{0131}'),
        0xf6 => Some('\u{0133}'), 0xf7 => Some('\u{0140}'), 0xf8 => Some('\u{0142}'),
        0xf9 => Some('\u{00f8}'), 0xfa => Some('\u{0153}'), 0xfb => Some('\u{00df}'),
        0xfc => Some('\u{00fe}'), 0xfd => Some('\u{0167}'), 0xfe => Some('\u{014b}'),
        _ => None,
    }
}

fn map_t61_diacritic(mark: u8, base: u8) -> Option<char> {
    if base == b' ' {
        return match mark {
            0xc1 => Some('`'),        0xc2 => Some('\u{00b4}'), 0xc3 => Some('^'),
            0xc4 => Some('~'),        0xc5 => Some('\u{00af}'), 0xc6 => Some('\u{02d8}'),
            0xc7 => Some('\u{02d9}'), 0xc8 => Some('\u{00a8}'), 0xca => Some('\u{02da}'),
            0xcb => Some('\u{00b8}'), 0xcd => Some('\u{02dd}'), 0xce => Some('\u{02db}'),
            0xcf => Some('\u{02c7}'), _ => None,
        };
    }
    match (mark, base) {
        (0xc1, b'A') => Some('\u{00c0}'), (0xc1, b'E') => Some('\u{00c8}'),
        (0xc1, b'I') => Some('\u{00cc}'), (0xc1, b'O') => Some('\u{00d2}'),
        (0xc1, b'U') => Some('\u{00d9}'), (0xc1, b'a') => Some('\u{00e0}'),
        (0xc1, b'e') => Some('\u{00e8}'), (0xc1, b'i') => Some('\u{00ec}'),
        (0xc1, b'o') => Some('\u{00f2}'), (0xc1, b'u') => Some('\u{00f9}'),
        (0xc2, b'A') => Some('\u{00c1}'), (0xc2, b'C') => Some('\u{0106}'),
        (0xc2, b'E') => Some('\u{00c9}'), (0xc2, b'I') => Some('\u{00cd}'),
        (0xc2, b'L') => Some('\u{0139}'), (0xc2, b'N') => Some('\u{0143}'),
        (0xc2, b'O') => Some('\u{00d3}'), (0xc2, b'R') => Some('\u{0154}'),
        (0xc2, b'S') => Some('\u{015a}'), (0xc2, b'U') => Some('\u{00da}'),
        (0xc2, b'Y') => Some('\u{00dd}'), (0xc2, b'Z') => Some('\u{0179}'),
        (0xc2, b'a') => Some('\u{00e1}'), (0xc2, b'c') => Some('\u{0107}'),
        (0xc2, b'e') => Some('\u{00e9}'), (0xc2, b'g') => Some('\u{01f5}'),
        (0xc2, b'i') => Some('\u{00ed}'), (0xc2, b'l') => Some('\u{013a}'),
        (0xc2, b'n') => Some('\u{0144}'), (0xc2, b'o') => Some('\u{00f3}'),
        (0xc2, b'r') => Some('\u{0155}'), (0xc2, b's') => Some('\u{015b}'),
        (0xc2, b'u') => Some('\u{00fa}'), (0xc2, b'y') => Some('\u{00fd}'),
        (0xc2, b'z') => Some('\u{017a}'),
        (0xc3, b'A') => Some('\u{00c2}'), (0xc3, b'C') => Some('\u{0108}'),
        (0xc3, b'E') => Some('\u{00ca}'), (0xc3, b'G') => Some('\u{011c}'),
        (0xc3, b'H') => Some('\u{0124}'), (0xc3, b'I') => Some('\u{00ce}'),
        (0xc3, b'J') => Some('\u{0134}'), (0xc3, b'O') => Some('\u{00d4}'),
        (0xc3, b'S') => Some('\u{015c}'), (0xc3, b'U') => Some('\u{00db}'),
        (0xc3, b'W') => Some('\u{0174}'), (0xc3, b'Y') => Some('\u{0176}'),
        (0xc3, b'a') => Some('\u{00e2}'), (0xc3, b'c') => Some('\u{0109}'),
        (0xc3, b'e') => Some('\u{00ea}'), (0xc3, b'g') => Some('\u{011d}'),
        (0xc3, b'h') => Some('\u{0125}'), (0xc3, b'i') => Some('\u{00ee}'),
        (0xc3, b'j') => Some('\u{0135}'), (0xc3, b'o') => Some('\u{00f4}'),
        (0xc3, b's') => Some('\u{015d}'), (0xc3, b'u') => Some('\u{00fb}'),
        (0xc3, b'w') => Some('\u{0175}'), (0xc3, b'y') => Some('\u{0177}'),
        (0xc4, b'A') => Some('\u{00c3}'), (0xc4, b'I') => Some('\u{0128}'),
        (0xc4, b'N') => Some('\u{00d1}'), (0xc4, b'O') => Some('\u{00d5}'),
        (0xc4, b'U') => Some('\u{0168}'), (0xc4, b'a') => Some('\u{00e3}'),
        (0xc4, b'i') => Some('\u{0129}'), (0xc4, b'n') => Some('\u{00f1}'),
        (0xc4, b'o') => Some('\u{00f5}'), (0xc4, b'u') => Some('\u{0169}'),
        (0xc5, b'A') => Some('\u{0100}'), (0xc5, b'E') => Some('\u{0112}'),
        (0xc5, b'I') => Some('\u{012a}'), (0xc5, b'O') => Some('\u{014c}'),
        (0xc5, b'U') => Some('\u{016a}'), (0xc5, b'a') => Some('\u{0101}'),
        (0xc5, b'e') => Some('\u{0113}'), (0xc5, b'i') => Some('\u{012b}'),
        (0xc5, b'o') => Some('\u{014d}'), (0xc5, b'u') => Some('\u{016b}'),
        (0xc6, b'A') => Some('\u{0102}'), (0xc6, b'G') => Some('\u{011e}'),
        (0xc6, b'U') => Some('\u{016c}'), (0xc6, b'a') => Some('\u{0103}'),
        (0xc6, b'g') => Some('\u{011f}'), (0xc6, b'u') => Some('\u{016d}'),
        (0xc7, b'C') => Some('\u{010a}'), (0xc7, b'E') => Some('\u{0116}'),
        (0xc7, b'G') => Some('\u{0120}'), (0xc7, b'I') => Some('\u{0130}'),
        (0xc7, b'Z') => Some('\u{017b}'), (0xc7, b'c') => Some('\u{010b}'),
        (0xc7, b'e') => Some('\u{0117}'), (0xc7, b'g') => Some('\u{0121}'),
        (0xc7, b'z') => Some('\u{017c}'),
        (0xc8, b'A') => Some('\u{00c4}'), (0xc8, b'E') => Some('\u{00cb}'),
        (0xc8, b'I') => Some('\u{00cf}'), (0xc8, b'O') => Some('\u{00d6}'),
        (0xc8, b'U') => Some('\u{00dc}'), (0xc8, b'Y') => Some('\u{0178}'),
        (0xc8, b'a') => Some('\u{00e4}'), (0xc8, b'e') => Some('\u{00eb}'),
        (0xc8, b'i') => Some('\u{00ef}'), (0xc8, b'o') => Some('\u{00f6}'),
        (0xc8, b'u') => Some('\u{00fc}'), (0xc8, b'y') => Some('\u{00ff}'),
        (0xca, b'A') => Some('\u{00c5}'), (0xca, b'U') => Some('\u{016e}'),
        (0xca, b'a') => Some('\u{00e5}'), (0xca, b'u') => Some('\u{016f}'),
        (0xcb, b'C') => Some('\u{00c7}'), (0xcb, b'G') => Some('\u{0122}'),
        (0xcb, b'K') => Some('\u{0136}'), (0xcb, b'L') => Some('\u{013b}'),
        (0xcb, b'N') => Some('\u{0145}'), (0xcb, b'R') => Some('\u{0156}'),
        (0xcb, b'S') => Some('\u{015e}'), (0xcb, b'T') => Some('\u{0162}'),
        (0xcb, b'c') => Some('\u{00e7}'), (0xcb, b'g') => Some('\u{0123}'),
        (0xcb, b'k') => Some('\u{0137}'),
        (0xcb, b'l') => Some('\u{013c}'), (0xcb, b'n') => Some('\u{0146}'),
        (0xcb, b'r') => Some('\u{0157}'), (0xcb, b's') => Some('\u{015f}'),
        (0xcb, b't') => Some('\u{0163}'),
        (0xcd, b'O') => Some('\u{0150}'), (0xcd, b'U') => Some('\u{0170}'),
        (0xcd, b'o') => Some('\u{0151}'), (0xcd, b'u') => Some('\u{0171}'),
        (0xce, b'A') => Some('\u{0104}'), (0xce, b'E') => Some('\u{0118}'),
        (0xce, b'I') => Some('\u{012e}'), (0xce, b'U') => Some('\u{0172}'),
        (0xce, b'a') => Some('\u{0105}'), (0xce, b'e') => Some('\u{0119}'),
        (0xce, b'i') => Some('\u{012f}'), (0xce, b'u') => Some('\u{0173}'),
        (0xcf, b'C') => Some('\u{010c}'), (0xcf, b'D') => Some('\u{010e}'),
        (0xcf, b'E') => Some('\u{011a}'), (0xcf, b'L') => Some('\u{013d}'),
        (0xcf, b'N') => Some('\u{0147}'), (0xcf, b'R') => Some('\u{0158}'),
        (0xcf, b'S') => Some('\u{0160}'), (0xcf, b'T') => Some('\u{0164}'),
        (0xcf, b'Z') => Some('\u{017d}'), (0xcf, b'c') => Some('\u{010d}'),
        (0xcf, b'd') => Some('\u{010f}'), (0xcf, b'e') => Some('\u{011b}'),
        (0xcf, b'l') => Some('\u{013e}'), (0xcf, b'n') => Some('\u{0148}'),
        (0xcf, b'r') => Some('\u{0159}'), (0xcf, b's') => Some('\u{0161}'),
        (0xcf, b't') => Some('\u{0165}'), (0xcf, b'z') => Some('\u{017e}'),
        _ => None,
    }
}

fn consume_csi(mut bytes: &[u8]) -> Option<&[u8]> {
    // ITU-T T.61 Annex D / ISO 6429 CSI: parameter bytes (0x30..=0x3f)*, intermediate (0x20..=0x2f)*, final (0x40..=0x7e).
    while let Some((&next, tail)) = bytes.split_first() {
        if !(0x30..=0x3f).contains(&next) {
            break;
        }
        bytes = tail;
    }
    while let Some((&next, tail)) = bytes.split_first() {
        if !(0x20..=0x2f).contains(&next) {
            break;
        }
        bytes = tail;
    }
    let (&fin, tail) = bytes.split_first()?;
    (0x40..=0x7e).contains(&fin).then_some(tail)
}

/// Strictly validate and decode an ITU-T T.61 (`TeletexString`) octet slice into Unicode.
/// Rejects unassigned G0/G2 octets, lone/malformed ISO 2022 `ESC`/`CSI` escapes, and dangling
/// or invalid non-spacing diacritics (`0xc1..=0xcf`).
pub(crate) fn decode_t61_string(mut bytes: &[u8]) -> Option<String> {
    let mut out = String::with_capacity(bytes.len());
    while let Some((&b, rest)) = bytes.split_first() {
        bytes = rest;
        match b {
            0x23 | 0x24 | 0x5c | 0x5e | 0x60 | 0x7b | 0x7d | 0x7e => return None,
            0x20..=0x7e => out.push(char::from(b)),
            0x0a | 0x0c | 0x0d => out.push(char::from(b)),
            0x08 | 0x0e | 0x0f | 0x19 | 0x1d | 0x8b | 0x8c => (),
            0x1b => {
                if let Some(after_csi) = bytes.strip_prefix(&[0x5b]) {
                    bytes = consume_csi(after_csi)?;
                    continue;
                }
                while let Some((&next, tail)) = bytes.split_first() {
                    if !(0x20..=0x2f).contains(&next) {
                        break;
                    }
                    bytes = tail;
                }
                let (&fin, tail) = bytes.split_first()?;
                if !(0x30..=0x7e).contains(&fin) {
                    return None;
                }
                bytes = tail;
            }
            0x9b => bytes = consume_csi(bytes)?,
            0xc1..=0xcf => {
                let (&base, tail) = bytes.split_first()?;
                out.push(map_t61_diacritic(b, base)?);
                bytes = tail;
            }
            _ => out.push(map_t61_g2_single(b)?),
        }
    }
    Some(out)
}

pub(crate) fn validate_t61_range(bytes: &[u8], min: usize, max: usize) -> Result<(), ProxyError> {
    let decoded = decode_t61_string(bytes).ok_or_else(crypto_error)?;
    (min..=max)
        .contains(&decoded.chars().count())
        .then_some(())
        .ok_or_else(crypto_error)
}
