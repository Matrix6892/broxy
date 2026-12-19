//! Narrow `check-only` bearer token (`bxc_<32 hex>`) authorized exclusively for
//! anti-oracle [`super::IpcRequest::CheckVaultLeaks`] inside Git hooks spawned by `broxy run`.

use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroize;

pub const CHECK_TOKEN_PREFIX: &str = "bxc:";
pub const CHECK_TOKEN_HEX_LEN: usize = 32;

/// Wire frame exclusively accepting a `check_token` for vault leak checks.
/// By type construction, a check token can never invoke any other IPC operation.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CheckTokenFrame {
    pub check_token: String,
    pub text: String,
}

impl Drop for CheckTokenFrame {
    fn drop(&mut self) {
        self.check_token.zeroize();
        self.text.zeroize();
    }
}

impl fmt::Debug for CheckTokenFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CheckTokenFrame([REDACTED])")
    }
}

/// Validates that `raw` has the exact `bxc_<32 lowercase hex>` wire format.
#[must_use]
pub fn is_valid_check_token(raw: &str) -> bool {
    raw.strip_prefix(CHECK_TOKEN_PREFIX).is_some_and(|hex| {
        hex.len() == CHECK_TOKEN_HEX_LEN
            && hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// Formats 16 CSPRNG bytes into a `bxc:<32 lowercase hex>` check-only token.
#[must_use]
pub fn format_check_token(raw: [u8; 16]) -> String {
    let mut out = String::with_capacity(CHECK_TOKEN_PREFIX.len() + CHECK_TOKEN_HEX_LEN);
    out.push_str(CHECK_TOKEN_PREFIX);
    for byte in raw {
        out.push(hex_nibble(byte >> 4));
        out.push(hex_nibble(byte & 0x0f));
    }
    out
}

fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => char::from(b'0' + n),
        10..=15 => char::from(b'a' + (n - 10)),
        _ => '0',
    }
}
