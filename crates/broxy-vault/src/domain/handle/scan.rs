//! Handle scanning and metadata compaction over UTF-8 text.

use super::{HANDLE_PREFIX, HANDLE_SUFFIX, MAX_HANDLE_BYTES, RefHandle, RefKind};

/// Byte span of a parsed handle inside an arbitrary UTF-8 string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandleSpan {
    pub start: usize,
    pub end: usize,
    pub handle: RefHandle,
}

/// Yields validated handles in source order without retaining a list.
pub fn iter_handles(text: &str) -> impl Iterator<Item = HandleSpan> + '_ {
    let mut cursor = 0;
    std::iter::from_fn(move || {
        while let Some(offset) = text.get(cursor..)?.find(HANDLE_PREFIX) {
            let start = cursor + offset;
            cursor = start + HANDLE_PREFIX.len();
            let limit = text
                .floor_char_boundary(text.len().min(start.saturating_add(MAX_HANDLE_BYTES)));
            if let Some(close) = text.get(cursor..limit)?.find(HANDLE_SUFFIX) {
                let end = cursor + close + HANDLE_SUFFIX.len();
                if let Ok(handle) = RefHandle::parse(text.get(start..end)?) {
                    cursor = end;
                    return Some(HandleSpan { start, end, handle });
                }
            }
        }
        None
    })
}

/// Collect all valid handles in left-to-right order.
#[must_use]
pub fn extract_handles(text: &str) -> Vec<HandleSpan> {
    iter_handles(text).collect()
}

/// Returns true if `text` contains at least one sealed handle (`Tainted` or `ScopedPii`).
#[must_use]
pub fn is_tainted_text(text: &str) -> bool {
    iter_handles(text).any(|span| span.handle.is_tainted())
}

/// Strip even caller-supplied passport metadata before posting text to an agent.
pub fn compact_handles(text: String, mut observe: impl FnMut(RefKind)) -> String {
    let mut out = String::new();
    let mut cursor = 0;
    for span in iter_handles(&text) {
        let kind = span.handle.kind();
        observe(kind);
        if kind.allows_passport_preview() && span.handle.as_str().contains('|') {
            out.push_str(&text[cursor..span.start]);
            out.push_str("{{ref:");
            out.push_str(&span.handle.lookup_key());
            out.push_str("}}");
            cursor = span.end;
        }
    }
    if cursor == 0 {
        return text;
    }
    out.push_str(&text[cursor..]);
    out
}
