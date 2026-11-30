//! A bounded header recognizer shared by whole scans and stream continuation.
pub(super) const BEGIN: &str = "-----BEGIN ";
const DASHES: &str = "-----";

pub(super) enum Header {
    Partial { start: usize },
    Confirmed { start: usize, body: usize, footer: String },
}

pub(super) fn header_from(text: &str, mut cursor: usize) -> Option<Header> {
    while let Some(relative) = text[cursor..].find(BEGIN) {
        let start = cursor + relative;
        let label = start + BEGIN.len();
        let limit = text.floor_char_boundary((label + 64).min(text.len()));
        let window = &text[label..limit];
        if let Some(dash) = window.find(DASHES) {
            let name = &window[..dash];
            if name.contains("PRIVATE KEY") && !name.contains(['\n', '\r']) {
                return Some(Header::Confirmed {
                    start, body: label + dash + DASHES.len(), footer: format!("-----END {name}-----"),
                });
            }
            cursor = label + dash;
        } else if text.len() - label <= 64 {
            return Some(Header::Partial { start });
        } else {
            cursor = label;
        }
    }
    None
}

pub(super) fn open_header(text: &str) -> Option<Header> {
    let mut cursor = 0;
    loop {
        let header = header_from(text, cursor)?;
        if let Header::Confirmed { body, ref footer, .. } = header
            && let Some(end) = text[body..].find(footer)
        {
            cursor = body + end + footer.len();
        } else {
            return Some(header);
        }
    }
}
