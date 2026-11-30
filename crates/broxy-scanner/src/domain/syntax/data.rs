//! Bounded image-data decoding. A credential prefix taints its encoded block and the
//! remaining payload. Looking ahead across a quartet-aligned cut also covers split prefixes.
use super::{BLOCK, Resume, Rules, Syntax, base64, delimiter_at};
use broxy_vault::RefKind;

const PUBLIC_IMAGES: &[&str] = &["svg+xml", "png", "jpeg", "jpg", "gif", "webp", "x-icon"];

#[derive(Clone, Copy)]
pub(in crate::domain) enum Media {
    Image,
    Other,
    Sensitive,
}

fn delimiter(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '"' | '\'' | ',' | ';' | '<' | '>' | ')' | '}' | ']' | '|' | '`'
        )
}

/// Return the body offset and media type without interpreting encoded bytes.
fn header(text: &str) -> Option<(usize, Media)> {
    let len = text
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'+'))
        .count();
    let (ty, sub) = text.get(..len)?.split_once('/')?;
    let marker = ";base64,";
    if !text.get(len..len + marker.len())?.eq_ignore_ascii_case(marker) {
        return None;
    }
    let media =
        if ty.eq_ignore_ascii_case("image") && PUBLIC_IMAGES.iter().any(|m| sub.eq_ignore_ascii_case(m)) {
            Media::Image
        } else if ty.eq_ignore_ascii_case("application") && sub.eq_ignore_ascii_case("x-pkcs12") {
            Media::Sensitive
        } else {
            Media::Other
        };
    Some((len + marker.len(), media))
}

pub(super) fn recognize(
    text: &str,
    start: usize,
    media: usize,
    rules: &Rules,
    handles: &[(usize, usize)],
    syntax: &mut Syntax,
) -> Option<usize> {
    let (offset, kind) = header(text.get(media..)?)?;
    let body = media + offset;
    syntax.breaks.push((start, body));
    Some(payload(text, start, body, kind, rules, handles, syntax))
}

/// The field grammar uses exactly the same header and terminator for unquoted assignments.
pub(in crate::domain) fn extent(text: &str, start: usize, handles: &[(usize, usize)]) -> Option<usize> {
    let value = text.get(start..)?;
    if !value.get(..5)?.eq_ignore_ascii_case("data:") {
        return None;
    }
    let (offset, _) = header(value.get(5..)?)?;
    Some(delimiter_at(text, start + 5 + offset, handles, delimiter))
}

pub(super) fn payload(
    text: &str,
    mut context: usize,
    mut at: usize,
    mut media: Media,
    rules: &Rules,
    handles: &[(usize, usize)],
    syntax: &mut Syntax,
) -> usize {
    let first = syntax.cuts.len();
    let start = context;
    let end = delimiter_at(text, at, handles, delimiter);
    while at < end {
        let stop = text.floor_char_boundary((at + BLOCK).min(end));
        let (chunk, tail) = text[at..end].split_at(stop - at);
        let bytes = chunk.as_bytes();
        let overlap = rules.prefix_overlap().div_ceil(3) * 4;
        let ahead = tail.as_bytes();
        let look = ahead.get(..overlap.min(ahead.len()) / 4 * 4).unwrap_or_default();
        let validity = if matches!(media, Media::Sensitive) {
            None
        } else {
            classify(bytes, look, stop < end, rules)
        };
        match (media, validity) {
            (Media::Sensitive, _) | (_, Some(true)) => {
                syntax.claim(context, at..stop, RefKind::Secret);
                media = Media::Sensitive;
            }
            (Media::Image, Some(false)) => {
                syntax.public.push((context, stop));
                syntax.breaks.push((at, stop));
            }
            (Media::Image, None) => media = Media::Other,
            (Media::Other, None | Some(false)) => {}
        }
        syntax.unit(context, stop, Resume::Data(media));
        if stop < end {
            syntax.breaks.push((stop, stop));
        }
        context = stop;
        at = stop;
    }
    if first < syntax.cuts.len() {
        syntax.data_units.push((start, first..syntax.cuts.len()));
    }
    end
}

fn classify(bytes: &[u8], look: &[u8], more: bool, rules: &Rules) -> Option<bool> {
    if rules.credential_before(bytes, bytes.len()) {
        return Some(true);
    }
    if more && bytes.ends_with(b"=") {
        return None;
    }
    let mut decoded = Vec::with_capacity(bytes.len() + look.len());
    base64::decode(bytes, |part| decoded.extend_from_slice(part))?;
    let next = decoded.len();
    // A malformed following block must not invalidate a credential in this block.
    let _ = base64::decode(look, |part| decoded.extend_from_slice(part));
    if rules.credential_before(&decoded, next) {
        return Some(true);
    }
    if look.is_empty() {
        return Some(false);
    }
    let overlap = bytes.len().saturating_sub(rules.prefix_overlap());
    let suffix = bytes.get(overlap..)?;
    let mut joined = suffix.to_vec();
    joined.extend_from_slice(look);
    Some(rules.credential_before(&joined, suffix.len()))
}
