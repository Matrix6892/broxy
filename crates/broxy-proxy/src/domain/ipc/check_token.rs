//! Narrow validated `check-only` bearer token (`bxc:<32 lowercase hex>`) authorized
//! exclusively for anti-oracle [`super::IpcRequest::CheckVaultLeaks`] inside Git hooks.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

pub const CHECK_TOKEN_PREFIX: &str = "bxc:";
pub const CHECK_TOKEN_HEX_LEN: usize = 32;

/// Validated, zeroizing `check-only` token disjoint from [`broxy_vault::SessionId`].
#[derive(Clone, PartialEq, Eq)]
pub struct CheckToken(Zeroizing<String>);

impl std::hash::Hash for CheckToken {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.as_bytes().hash(state);
    }
}

impl CheckToken {
    /// Parses and validates a `bxc:<32 lowercase hex>` check token.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        if is_valid_check_token(raw) {
            Ok(Self(Zeroizing::new(raw.to_owned())))
        } else {
            Err("invalid check token format")
        }
    }

    /// Formats 16 CSPRNG bytes into a validated [`CheckToken`].
    #[must_use]
    pub fn from_entropy(raw: [u8; 16]) -> Self {
        let mut out = String::with_capacity(CHECK_TOKEN_PREFIX.len() + CHECK_TOKEN_HEX_LEN);
        out.push_str(CHECK_TOKEN_PREFIX);
        for byte in raw {
            out.push(hex_nibble(byte >> 4));
            out.push(hex_nibble(byte & 0x0f));
        }
        Self(Zeroizing::new(out))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for CheckToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CheckToken([REDACTED])")
    }
}

impl Serialize for CheckToken {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for CheckToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = Zeroizing::new(String::deserialize(deserializer)?);
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Wire frame exclusively accepting a validated [`CheckToken`] for vault leak checks.
/// By type construction, a check token can never invoke any other IPC operation.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CheckTokenFrame {
    pub check_token: CheckToken,
    pub text: String,
}

impl Drop for CheckTokenFrame {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}

impl fmt::Debug for CheckTokenFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CheckTokenFrame([REDACTED])")
    }
}

/// Validates that `raw` has the exact `bxc:<32 lowercase hex>` wire format.
#[must_use]
pub fn is_valid_check_token(raw: &str) -> bool {
    raw.strip_prefix(CHECK_TOKEN_PREFIX).is_some_and(|hex| {
        hex.len() == CHECK_TOKEN_HEX_LEN
            && hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => char::from(b'0' + n),
        10..=15 => char::from(b'a' + (n - 10)),
        _ => '0',
    }
}
