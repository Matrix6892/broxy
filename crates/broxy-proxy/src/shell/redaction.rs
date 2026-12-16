//! A complete JSON document carries field roles even inside a tool result.
//! Plain logs and incomplete fragments still use the text scanner.
use broxy_scanner::{redact_text, ScanPolicy, ScannerEngine};
use broxy_vault::{RefHandle, RefKind, Vault};
use crate::{domain::json_walk::{JsonFieldRole, redact_json_body}, ProxyError};

#[derive(Clone, Copy)]
pub enum Surface {
    Local,
    Provider,
}

impl Surface {
    pub fn content(self, engine: &ScannerEngine, policy: &ScanPolicy, vault: &mut Vault,
        text: &str, now: u64) -> Result<String, ProxyError> {
        self.value(engine, policy, vault, text, now, 0)
    }

    fn value(self, engine: &ScannerEngine, policy: &ScanPolicy, vault: &mut Vault,
        text: &str, now: u64, depth: u8) -> Result<String, ProxyError> {
        if text.trim_start().starts_with(['{', '['])
            && serde_json::from_str::<&serde_json::value::RawValue>(text).is_ok()
        {
            if depth >= 4 {
                return Err(ProxyError::InvalidHttp("too many embedded JSON documents".into()));
            }
            let bytes = self.document(engine, policy, vault, text.as_bytes(), now, depth + 1)?;
            return String::from_utf8(bytes)
                .map_err(|_| ProxyError::InvalidHttp("invalid JSON encoding".into()));
        }
        let masked = redact_text(engine, policy, vault, text, now)?;
        Ok(match self {
            Self::Provider if masked.contains('|') => broxy_vault::compact_handles(masked, |_| {}),
            Self::Local | Self::Provider => masked,
        })
    }

    pub(super) fn document(self, engine: &ScannerEngine, policy: &ScanPolicy, vault: &mut Vault,
        body: &[u8], now: u64, depth: u8) -> Result<Vec<u8>, ProxyError> {
        redact_json_body(body, &mut |role, text| {
            let seal = match role {
                JsonFieldRole::PrivateIdentity => policy.fingerprint.is_enabled(),
                JsonFieldRole::SensitiveCredential => true,
                JsonFieldRole::GeneralText => false,
            };
            if !seal {
                return self.value(engine, policy, vault, text, now, depth);
            }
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
