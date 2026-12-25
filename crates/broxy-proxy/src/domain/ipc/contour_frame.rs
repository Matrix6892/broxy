//! Owner-only `ru_contour.v1` IPC protocol allowing a trusted local `broxy contour serve`
//! process to share the running `SessionDaemon`'s single authoritative Vault, alias ledger,
//! and atomic `burn` lifecycle WITHOUT exposing any PII rehydration to agent-facing IPC.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// 128-bit owner-only bearer token stored in `<socket>.contour.key` (`0600`), never passed to agents.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ContourToken(String);

impl ContourToken {
    /// Mints a token from 16 bytes of OS entropy (32 lowercase hex characters).
    #[must_use]
    pub fn from_entropy(bytes: [u8; 16]) -> Self {
        const HEX: [char; 16] = [
            '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
        ];
        let mut out = String::with_capacity(32);
        for b in bytes {
            if let Some(&hi) = HEX.get(usize::from(b >> 4)) {
                out.push(hi);
            }
            if let Some(&lo) = HEX.get(usize::from(b & 0x0f)) {
                out.push(lo);
            }
        }
        Self(out)
    }

    /// Parses and validates a 32-char lowercase hex contour bearer token.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let trimmed = raw.trim();
        let ok = trimmed.len() == 32
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if ok {
            Ok(Self(trimmed.to_owned()))
        } else {
            Err("invalid contour bearer token")
        }
    }

    /// Constant-time comparison against another token.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        let a = self.0.as_bytes();
        let b = other.0.as_bytes();
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (x, y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ContourToken {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<ContourToken> for String {
    fn from(value: ContourToken) -> Self {
        value.0.clone()
    }
}

impl Drop for ContourToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for ContourToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ContourToken([REDACTED])")
    }
}

/// Privileged local contour RPC operation authenticated by [`ContourToken`].
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ContourRpcOp {
    RedactJson { body: String },
    RedactText { body: String },
    RehydrateForSink { sink: String, text: String },
    AuditJson,
}

/// Wire frame on the Unix socket distinguished by `contour_token` (disjoint from `IpcRequest`).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContourRpcFrame {
    pub contour_token: ContourToken,
    pub call: ContourRpcOp,
}

/// Wire reply for [`ContourRpcFrame`].
#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ContourRpcReply {
    Ok { payload: String },
    Error { message: String },
}
