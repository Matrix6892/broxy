//! A complete JSON document carries field roles even inside a tool result.
//! Attached JSON in logs retains field roles across line and transport boundaries.
//! An incomplete JSON credential is rejected before reaching the text scanner.
use broxy_scanner::{redact_text, ScanPolicy, ScannerEngine};
use broxy_vault::{RefHandle, RefKind, Vault};
use crate::{domain::json_walk::{JsonFieldRole, is_sensitive_field, redact_json_body}, ProxyError};
use serde_json::value::RawValue;

#[derive(Clone, Copy)]
pub enum Surface {
    Local,
    Provider,
}

/// The first embedded JSON value need not share its boundaries with a log line or read.
pub enum JsonFrame {
    Text,
    Pending(usize),
    Complete(std::ops::Range<usize>),
}

/// A syntax error ends this candidate. Don't reparse the same invalid nested arrays
/// from every opening bracket. The error byte itself can start the next record.
fn damaged_prefix<'a>(text: &'a str, problem: &serde_json::Error) -> &'a str {
    if problem.is_eof() { return text; }
    let prior: usize = text.split_inclusive('\n').take(problem.line().saturating_sub(1)).map(str::len).sum();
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
        let Some(head) = part.trim_end().strip_suffix('"') else { return false };
        let Some((_, raw)) = head.rsplit_once('"') else { return false };
        let key = if raw.contains('\\') {
            serde_json::from_str::<String>(&format!("\"{raw}\"")).ok()
        } else { None };
        let name = key.as_deref().unwrap_or(raw);
        is_sensitive_field(name) || broxy_scanner::domain::fingerprint::identity_key(name)
    })
}

/// Return a complete document, wait for a later read, or pass through ordinary text.
/// An unfinished credential field must never be downgraded to unstructured log text.
pub fn json_frame(text: &str, eof: bool) -> Result<JsonFrame, ProxyError> {
    let mut resume = 0;
    for (start, _) in text.match_indices(['{', '[']) {
        if start < resume { continue; }
        let Some(tail) = text.get(start..) else { break };
        let mut items = serde_json::Deserializer::from_str(tail).into_iter::<&RawValue>();
        match items.next() {
            Some(Ok(raw)) => return Ok(JsonFrame::Complete(start..start + raw.get().len())),
            Some(Err(e)) if !eof && e.is_eof() => return Ok(JsonFrame::Pending(start)),
            Some(Err(e)) => {
                let fragment = damaged_prefix(tail, &e);
                let trimmed = tail.get(1..).unwrap_or("").trim_start();
                let looks_json = (tail.starts_with('{') && trimmed.starts_with('"') && fragment.contains(':'))
                    || (tail.starts_with('[') && trimmed.starts_with('{'));
                let inspect = if looks_json { balanced_container(tail) } else { fragment };
                if inspect.contains(':') && private_fragment(inspect) {
                    return Err(ProxyError::InvalidHttp("broken JSON with a private field".into()));
                }
                resume = start + fragment.len().saturating_sub(1);
            }
            None => break,
        }
    }
    Ok(JsonFrame::Text)
}

impl Surface {
    pub fn content(self, engine: &ScannerEngine, policy: &ScanPolicy, vault: &mut Vault,
        text: &str, now: u64) -> Result<String, ProxyError> {
        self.value(engine, policy, vault, text, now, 0)
    }

    fn redact_plain(self, engine: &ScannerEngine, policy: &ScanPolicy, vault: &mut Vault,
        text: &str, now: u64) -> Result<String, ProxyError> {
        let masked = redact_text(engine, policy, vault, text, now)?;
        Ok(match self {
            Self::Provider if masked.contains('|') => broxy_vault::compact_handles(masked, |_| {}),
            Self::Local | Self::Provider => masked,
        })
    }

    fn value(self, engine: &ScannerEngine, policy: &ScanPolicy, vault: &mut Vault,
        text: &str, now: u64, depth: u8) -> Result<String, ProxyError> {
        let plain;
        let mut rest = if text.contains('\x1b') {
            plain = broxy_logzoom::strip_ansi(text);
            plain.as_str()
        } else { text };
        let mut out = String::new();
        let mut plain_gap = false;
        while let JsonFrame::Complete(span) = json_frame(rest, true)? {
            let (prefix, tail) = rest.split_at(span.start);
            let (doc, suffix) = tail.split_at(span.len());
            let masked = self.document_str(engine, policy, vault, doc, now, depth)?;
            if out.is_empty() && prefix.is_empty() && suffix.is_empty() { return Ok(masked); }
            plain_gap |= prefix.bytes().any(|b| !b.is_ascii_whitespace());
            out.push_str(prefix);
            out.push_str(&masked);
            rest = suffix;
        }
        // Quoted credentials and PEMs can span JSON-shaped text such as [].
        if out.is_empty() { return self.redact_plain(engine, policy, vault, rest, now); }
        out.push_str(rest);
        if !plain_gap && rest.bytes().all(|b| b.is_ascii_whitespace()) {
            return Ok(out);
        }
        self.redact_plain(engine, policy, vault, &out, now)
    }

    fn document_str(self, engine: &ScannerEngine, policy: &ScanPolicy, vault: &mut Vault,
        json: &str, now: u64, depth: u8) -> Result<String, ProxyError> {
        if depth >= 4 {
            return Err(ProxyError::InvalidHttp("too many embedded JSON documents".into()));
        }
        let bytes = self.document(engine, policy, vault, json.as_bytes(), now, depth + 1)?;
        String::from_utf8(bytes)
            .map_err(|_| ProxyError::InvalidHttp("invalid JSON encoding".into()))
    }

    pub(super) fn document(self, engine: &ScannerEngine, policy: &ScanPolicy, vault: &mut Vault,
        body: &[u8], now: u64, depth: u8) -> Result<Vec<u8>, ProxyError> {
        redact_json_body(body, &mut |role, text| {
            let seal = match role {
                JsonFieldRole::PrivateIdentity => policy.fingerprint.is_enabled(),
                JsonFieldRole::SensitiveCredential => true,
                JsonFieldRole::GeneralText => false,
            };
            if !seal { return self.value(engine, policy, vault, text, now, depth); }
            if let Ok(handle) = RefHandle::parse(text)
                && handle.is_tainted() && vault.contains_live(&handle, now)
            {
                return Ok(text.to_owned());
            }
            let handle = vault.put(RefKind::Secret, text.as_bytes(), now)?;
            Ok(handle.as_str().to_owned())
        })
    }
}
