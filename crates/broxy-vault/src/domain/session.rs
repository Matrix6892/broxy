//! A session ID is a bearer token. Use a freshly minted ID for each independent client.

/// Session tokens must pass validation or be minted from entropy.
///
/// ```compile_fail,E0423
/// use broxy_vault::SessionId;
/// let _ = SessionId(String::new());
/// ```
///
/// A validated token cannot be edited in place.
///
/// ```compile_fail,E0616
/// fn alter(mut id: broxy_vault::SessionId) { id.0.clear(); }
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SessionId(String);

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub enum SessionScope {
    #[default]
    DefaultLegacy,
    Scoped(SessionId),
}

impl SessionId {
    pub fn parse(value: &str) -> Result<Self, InvalidSessionId> {
        if !(1..=128).contains(&value.len())
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(InvalidSessionId);
        }
        Ok(Self(value.to_owned()))
    }
    pub(crate) fn from_entropy(bytes: [u8; 16]) -> Self {
        Self(super::salt::encode_lower_hex(&bytes))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidSessionId;

impl std::fmt::Display for InvalidSessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "invalid session ID (expected 1..128 ASCII letters, digits, underscores or hyphens)",
        )
    }
}

impl std::error::Error for InvalidSessionId {}

impl std::fmt::Debug for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionId([REDACTED])")
    }
}

impl Drop for SessionId {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}
