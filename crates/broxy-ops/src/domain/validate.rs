//! Deterministic syntax validation for JSON, YAML, TOML, and SQL.

use super::error::OpsError;
use super::sql::validate_sql;
use core::fmt;
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

struct SyntaxCheck;
struct SyntaxVisitor;
impl<'de> Deserialize<'de> for SyntaxCheck {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(SyntaxVisitor)
    }
}
impl<'de> Visitor<'de> for SyntaxVisitor {
    type Value = SyntaxCheck;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("structured value") }
    fn visit_bool<E>(self, _: bool) -> Result<SyntaxCheck, E> { Ok(SyntaxCheck) }
    fn visit_i64<E>(self, _: i64) -> Result<SyntaxCheck, E> { Ok(SyntaxCheck) }
    fn visit_u64<E>(self, _: u64) -> Result<SyntaxCheck, E> { Ok(SyntaxCheck) }
    fn visit_f64<E>(self, _: f64) -> Result<SyntaxCheck, E> { Ok(SyntaxCheck) }
    fn visit_str<E>(self, _: &str) -> Result<SyntaxCheck, E> { Ok(SyntaxCheck) }
    fn visit_bytes<E>(self, _: &[u8]) -> Result<SyntaxCheck, E> { Ok(SyntaxCheck) }
    fn visit_unit<E>(self) -> Result<SyntaxCheck, E> { Ok(SyntaxCheck) }
    fn visit_none<E>(self) -> Result<SyntaxCheck, E> { Ok(SyntaxCheck) }
    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<SyntaxCheck, D::Error> { SyntaxCheck::deserialize(d) }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<SyntaxCheck, A::Error> {
        while seq.next_element::<SyntaxCheck>()?.is_some() {}
        Ok(SyntaxCheck)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<SyntaxCheck, A::Error> {
        while map.next_entry::<SyntaxCheck, SyntaxCheck>()?.is_some() {}
        Ok(SyntaxCheck)
    }
}

/// Supported structured syntax formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatKind {
    Json,
    Yaml,
    Toml,
    Sql,
}

impl FormatKind {
    /// Parses a case-insensitive format name (`json`, `yaml`/`yml`, `toml`, `sql`).
    pub fn parse(raw: &str) -> Result<Self, OpsError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "yaml" | "yml" => Ok(Self::Yaml),
            "toml" => Ok(Self::Toml),
            "sql" => Ok(Self::Sql),
            other => Err(OpsError::UnknownFormat(other.to_string())),
        }
    }
}

/// Structured syntax validation result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationReport {
    Valid { format: FormatKind },
    Invalid { format: FormatKind, error: String },
}

impl ValidationReport {
    /// Returns true if the document was syntactically valid.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        matches!(self, Self::Valid { .. })
    }
}

/// Validates `input` according to `format`.
/// JSON accepts a single leading UTF-8 BOM and reports serde_json's recursion limit.
#[must_use]
pub fn validate_syntax(format: FormatKind, input: &str) -> ValidationReport {
    let check = match format {
        FormatKind::Json => serde_json::from_str::<SyntaxCheck>(
            input.strip_prefix('\u{feff}').unwrap_or(input),
        )
        .map(|_| ())
        .map_err(|err| err.to_string()),
        FormatKind::Toml => toml::from_str::<SyntaxCheck>(input)
            .map(|_| ())
            .map_err(|err| err.to_string()),
        FormatKind::Yaml => super::yaml::validate(input),
        FormatKind::Sql => validate_sql(input),
    };
    match check {
        Ok(()) => ValidationReport::Valid { format },
        Err(error) => ValidationReport::Invalid { format, error },
    }
}
