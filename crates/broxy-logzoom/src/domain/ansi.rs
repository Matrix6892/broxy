//! Single-pass ANSI escape sequence stripper (CSI, OSC, and 2-byte ESC codes).

/// Removes ANSI terminal escape sequences from `input` without regex overhead.
#[must_use]
pub fn strip_ansi(input: &str) -> String {
    if !input.as_bytes().contains(&0x1b) {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    while let Some(&byte) = bytes.get(idx) {
        if byte != 0x1b {
            out.push(byte);
            idx += 1;
            continue;
        }
        idx = skip_escape(bytes, idx);
    }
    String::from_utf8(out).unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned())
}

fn skip_escape(bytes: &[u8], esc_pos: usize) -> usize {
    let Some(&next) = bytes.get(esc_pos + 1) else {
        return bytes.len();
    };
    match next {
        b'[' => skip_csi(bytes, esc_pos + 2),
        b']' => skip_osc(bytes, esc_pos + 2),
        _ => (esc_pos + 2).min(bytes.len()),
    }
}

fn skip_csi(bytes: &[u8], mut pos: usize) -> usize {
    while let Some(&b) = bytes.get(pos) {
        pos += 1;
        if (0x40..=0x7e).contains(&b) {
            break;
        }
    }
    pos
}

fn skip_osc(bytes: &[u8], mut pos: usize) -> usize {
    while let Some(&b) = bytes.get(pos) {
        if b == 0x07 {
            return pos + 1;
        }
        if b == 0x1b && bytes.get(pos + 1) == Some(&b'\\') {
            return pos + 2;
        }
        pos += 1;
    }
    bytes.len()
}
