//! A complete JSON document carries field roles even inside a tool result.
//! Attached JSON in logs retains field roles across line and transport boundaries.
//! An incomplete JSON credential is rejected before reaching the text scanner.
use broxy_scanner::{redact_text, ScanPolicy, ScannerEngine};
use broxy_vault::{RefHandle, RefKind, Vault};
use crate::{domain::json_walk::{JsonFieldRole, redact_json_body}, ProxyError};

pub use crate::domain::mixed_json::{JsonFrame, json_frame};

mod recovery;
pub use recovery::MixedRedaction;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Surface {
    Local,
    Provider,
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
