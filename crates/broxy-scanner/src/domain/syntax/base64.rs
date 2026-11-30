//! Strict standard Base64. Each final quantum also proves that its unused bits are zero.

fn sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Validate at most one padded final quantum and deliver decoded bytes without
/// materializing a second copy of a potentially large binary asset.
pub(super) fn decode(input: &[u8], mut consume: impl FnMut(&[u8])) -> Option<usize> {
    let (quads, rem) = input.as_chunks::<4>();
    if !rem.is_empty() {
        return None;
    }
    let (last, body) = quads.split_last()?;
    for &[a, b, c, d] in body {
        let (a, b, c, d) = (sextet(a)?, sextet(b)?, sextet(c)?, sextet(d)?);
        consume(&[a << 2 | b >> 4, b << 4 | c >> 2, c << 6 | d]);
    }
    let [a, b, c, d] = *last;
    let (a, b) = (sextet(a)?, sextet(b)?);
    let first = a << 2 | b >> 4;
    let extra = match (c, d) {
        (b'=', b'=') if b & 15 == 0 => {
            consume(&[first]);
            1
        }
        (c, b'=') => {
            let c = sextet(c)?;
            if c & 3 != 0 {
                return None;
            }
            consume(&[first, b << 4 | c >> 2]);
            2
        }
        (c, d) => {
            let (c, d) = (sextet(c)?, sextet(d)?);
            consume(&[first, b << 4 | c >> 2, c << 6 | d]);
            3
        }
    };
    Some(body.len() * 3 + extra)
}
