//! Validated value types for strictly append-only session micro-token aliasing.

use std::fmt;

use broxy_vault::{RefHandle, RefKind};
use serde::{Deserialize, Serialize};

use super::error::WireOptError;

/// Semantic category for monotonic typed micro-tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AliasKind {
    /// ООО / corporate legal entity (`@O1`, `@O2`, ...).
    Company,
    /// Индивидуальный предприниматель (`@I1`, `@I2`, ...).
    Proprietor,
    /// ФизЛицо (`@P1`, `@P2`, ...).
    Person,
    /// Пациент (`@M1`, `@M2`, ...).
    Patient,
    /// РасчетныйСчет (`@A1`, `@A2`, ...).
    BankAccount,
    /// SHA-256 / Hash / UUID (`@H1`, `@H2`, ...).
    Hash,
}

impl AliasKind {
    /// Single ASCII prefix letter rendered after `@`.
    #[must_use]
    pub const fn prefix(self) -> char {
        match self {
            Self::Company => 'O',
            Self::Proprietor => 'I',
            Self::Person => 'P',
            Self::Patient => 'M',
            Self::BankAccount => 'A',
            Self::Hash => 'H',
        }
    }

    /// Russian domain label matching the System-Prompt Primer.
    #[must_use]
    pub const fn label_ru(self) -> &'static str {
        match self {
            Self::Company => "ООО",
            Self::Proprietor => "ИП",
            Self::Person => "ФизЛицо",
            Self::Patient => "Пациент",
            Self::BankAccount => "РасчетныйСчет",
            Self::Hash => "Hash/UUID",
        }
    }

    /// Parses a single prefix letter into an [`AliasKind`].
    #[must_use]
    pub const fn from_prefix(ch: char) -> Option<Self> {
        match ch {
            'O' => Some(Self::Company),
            'I' => Some(Self::Proprietor),
            'P' => Some(Self::Person),
            'M' => Some(Self::Patient),
            'A' => Some(Self::BankAccount),
            'H' => Some(Self::Hash),
            _ => None,
        }
    }

    pub(super) const fn slot(self) -> usize {
        match self {
            Self::Company => 0,
            Self::Proprietor => 1,
            Self::Person => 2,
            Self::Patient => 3,
            Self::BankAccount => 4,
            Self::Hash => 5,
        }
    }
}

/// Validated typed micro-token (`@<O|I|P|M|A|H><n>` with `n >= 1`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct MicroToken {
    kind: AliasKind,
    index: u32,
    rendered: String,
}

impl MicroToken {
    /// Builds a validated micro-token for `kind` and positive `index`.
    pub fn new(kind: AliasKind, index: u32) -> Result<Self, WireOptError> {
        if index == 0 {
            return Err(WireOptError::InvalidMicroToken(format!("@{}{index}", kind.prefix())));
        }
        let rendered = format!("@{}{index}", kind.prefix());
        Ok(Self {
            kind,
            index,
            rendered,
        })
    }

    /// Parses a raw micro-token string.
    pub fn parse(raw: &str) -> Result<Self, WireOptError> {
        let body = raw
            .strip_prefix('@')
            .ok_or_else(|| WireOptError::InvalidMicroToken(raw.to_string()))?;
        let mut chars = body.chars();
        let prefix = chars
            .next()
            .ok_or_else(|| WireOptError::InvalidMicroToken(raw.to_string()))?;
        let kind = AliasKind::from_prefix(prefix).ok_or(WireOptError::UnknownAliasPrefix(prefix))?;
        let digits = chars.as_str();
        if digits.is_empty()
            || digits.starts_with('0')
            || !digits.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(WireOptError::InvalidMicroToken(raw.to_string()));
        }
        let index: u32 = digits
            .parse()
            .map_err(|_| WireOptError::InvalidMicroToken(raw.to_string()))?;
        Self::new(kind, index)
    }

    #[must_use]
    pub const fn kind(&self) -> AliasKind {
        self.kind
    }

    #[must_use]
    pub const fn index(&self) -> u32 {
        self.index
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.rendered
    }
}

impl fmt::Display for MicroToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.rendered)
    }
}

impl TryFrom<String> for MicroToken {
    type Error = WireOptError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<MicroToken> for String {
    fn from(value: MicroToken) -> Self {
        value.rendered
    }
}

/// Validated canonical Broxy handle stripped of optional passport metadata (`{{ref:<tag>_<hex>}}`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalRef {
    handle: RefHandle,
}

impl CanonicalRef {
    /// Normalizes a validated [`RefHandle`] to canonical metadata-free form.
    pub fn from_handle(handle: &RefHandle) -> Result<Self, WireOptError> {
        let canonical = format!("{{{{ref:{}}}}}", handle.lookup_key());
        Ok(Self {
            handle: RefHandle::parse(&canonical)?,
        })
    }

    /// Parses a raw `{{ref:...}}` handle and strips any optional passport preview metadata.
    pub fn parse(raw: &str) -> Result<Self, WireOptError> {
        let parsed = RefHandle::parse(raw)?;
        Self::from_handle(&parsed)
    }

    #[must_use]
    pub fn lookup_key(&self) -> String {
        self.handle.lookup_key()
    }

    #[must_use]
    pub fn kind(&self) -> RefKind {
        self.handle.kind()
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.handle.as_str()
    }
}

/// Immutable append-only ledger entry recording when a binding was first introduced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasBinding {
    pub token: MicroToken,
    pub target: CanonicalRef,
    pub turn_assigned: u32,
}
