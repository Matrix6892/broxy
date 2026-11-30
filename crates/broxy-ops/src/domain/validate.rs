//! Deterministic syntax validation for JSON, YAML, TOML, and SQL.

use super::error::OpsError;
use super::sql::validate_sql;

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
        FormatKind::Json => serde_json::from_str::<serde_json::Value>(
            input.strip_prefix('\u{feff}').unwrap_or(input),
        )
        .map(|_| ())
        .map_err(|err| err.to_string()),
        FormatKind::Toml => toml::from_str::<toml::Value>(input)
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
