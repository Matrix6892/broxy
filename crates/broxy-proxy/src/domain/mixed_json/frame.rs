//! Pure JSON framing and private-field detection for embedded documents.

use std::ops::Range;

use serde_json::value::RawValue;

use crate::domain::{error::ProxyError, json_walk::is_sensitive_field};

/// The first embedded JSON value need not share its boundaries with a log line or read.
pub enum JsonFrame {
    Text,
    Pending(usize),
    Complete(Range<usize>),
}

/// Return a complete document, wait for a later read, or pass through ordinary text.
/// An unfinished credential field must never be downgraded to unstructured log text.
pub fn json_frame(text: &str, eof: bool) -> Result<JsonFrame, ProxyError> {
    let mut resume = 0;
    for (start, _) in text.match_indices(['{', '[']) {
        if start < resume {
            continue;
        }
        let Some(tail) = text.get(start..) else {
            break;
        };
        let mut items = serde_json::Deserializer::from_str(tail).into_iter::<&RawValue>();
        match items.next() {
            Some(Ok(raw)) => return Ok(JsonFrame::Complete(start..start + raw.get().len())),
            Some(Err(e)) if !eof && e.is_eof() => return Ok(JsonFrame::Pending(start)),
            Some(Err(e)) => {
                let fragment = damaged_prefix(tail, &e);
                let trimmed = tail.get(1..).unwrap_or("").trim_start();
                let looks_json = (tail.starts_with('{')
                    && trimmed.starts_with('"')
                    && fragment.contains(':'))
                    || (tail.starts_with('[') && trimmed.starts_with('{'));
                let inspect = if looks_json {
                    balanced_container(tail)
                } else {
                    fragment
                };
                if inspect.contains(':') && private_fragment(inspect) {
                    return Err(ProxyError::InvalidHttp(
                        "broken JSON with a private field".into(),
                    ));
                }
                resume = start + fragment.len().saturating_sub(1);
            }
            None => break,
        }
    }
    Ok(JsonFrame::Text)
}

/// A syntax error ends this candidate. Don't reparse the same invalid nested arrays
/// from every opening bracket. The error byte itself can start the next record.
pub(super) fn damaged_prefix<'a>(text: &'a str, problem: &serde_json::Error) -> &'a str {
    if problem.is_eof() {
        return text;
    }
    let prior: usize = text
        .split_inclusive('\n')
        .take(problem.line().saturating_sub(1))
        .map(str::len)
        .sum();
    let end = text.floor_char_boundary(prior.saturating_add(problem.column()));
    text.get(..end).unwrap_or(text)
}

fn balanced_container(tail: &str) -> &str {
    let mut depth = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    for (i, b) in tail.bytes().enumerate() {
        if escaped {
            escaped = false;
        } else if b == b'\\' && quoted {
            escaped = true;
        } else if b == b'"' {
            quoted = !quoted;
        } else if !quoted {
            match b {
                b'{' | b'[' => depth += 1,
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return tail.get(..=i).unwrap_or(tail);
                    }
                }
                _ => {}
            }
        }
    }
    tail
}

fn private_fragment(text: &str) -> bool {
    text.split(':').any(|part| {
        let Some(head) = part.trim_end().strip_suffix('"') else {
            return false;
        };
        let Some((_, raw)) = head.rsplit_once('"') else {
            return false;
        };
        let key = if raw.contains('\\') {
            serde_json::from_str::<String>(&format!("\"{raw}\"")).ok()
        } else {
            None
        };
        let name = key.as_deref().unwrap_or(raw);
        is_sensitive_field(name) || broxy_scanner::domain::fingerprint::identity_key(name)
    })
}
