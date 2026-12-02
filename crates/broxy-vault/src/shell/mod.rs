//! Effectful OS adapters for Broxy vault (`mlock`, `getrandom`, clock).

pub mod mlock;
pub mod vault;

impl crate::SessionId {
    pub fn mint() -> Result<Self, crate::VaultError> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes)
            .map_err(|err| crate::VaultError::EntropyUnavailable(err.to_string()))?;
        Ok(Self::from_entropy(bytes))
    }
}
