//! Zero-config 5-tier security lattice classifier for 1C OData, MIS/FHIR, and SQL schemas.
mod edmx;
mod lexicon;
mod rules;

use crate::domain::error::ContourError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use edmx::parse_odata_metadata;

/// Ordered 5-tier security lattice (`StructuralSafe` < ... < `DirectPii`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityClass {
    StructuralSafe,
    Commercial,
    QuasiId,
    FreeTextDanger,
    DirectPii,
}

/// Concrete boundary enforcement action derived from `SecurityClass` and `ClassificationPolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionAction {
    PreserveVerbatim,
    MaskCommercial,
    GeneralizeQuasi,
    RouteGate2Slm,
    DropFreeText,
    MaskSemanticToken,
}

/// Deterministic rule explaining why a field received its `SecurityClass`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassificationRule {
    DirectPiiIdentifier,
    DirectPiiContactOrBank,
    FreeTextNarrative,
    QuasiIdentifierDemographic,
    QuasiIdentifierTemporalOrGeo,
    CommercialPricingOrCounterparty,
    StructuralCodeOrLedger,
    StructuralMetadataFlag,
    UnknownTextFailClosed,
    UnknownBinaryRedacted,
    UnknownNonTextConservative,
}

/// Origin of the inspected schema metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaSource {
    OneCOData,
    SqlInformationSchema,
    MisFhir,
}

/// Normalized logical type of a column or property.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldType {
    String { max_len: Option<u32> },
    Text,
    Integer,
    Decimal,
    Boolean,
    Date,
    DateTime,
    Guid,
    Binary,
    Enum,
    Unknown,
}

impl FieldType {
    /// Parses 1C EDMX (`Edm.*`), SQL (`varchar`, `numeric`, ...), or FHIR type names.
    pub fn from_type_name(raw: &str, max_len: Option<u32>) -> Self {
        let lower = raw.trim().to_ascii_lowercase();
        let base = lower
            .split('(')
            .next()
            .map_or(lower.as_str(), str::trim);
        match base {
            "edm.string" | "varchar" | "nvarchar" | "character varying" | "char" | "nchar"
            | "string" => Self::String { max_len },
            "text" | "ntext" | "clob" | "longtext" | "markdown" => Self::Text,
            "edm.int16" | "edm.int32" | "edm.int64" | "edm.byte" | "int" | "integer" | "bigint"
            | "smallint" | "int4" | "int8" => Self::Integer,
            "edm.decimal" | "edm.double" | "edm.single" | "numeric" | "decimal" | "money"
            | "float" | "double precision" | "real" => Self::Decimal,
            "edm.boolean" | "bool" | "boolean" | "bit" => Self::Boolean,
            "edm.date" | "date" => Self::Date,
            "edm.datetime" | "edm.datetimeoffset" | "timestamp" | "timestamptz" | "datetime"
            | "datetime2" | "timestamp without time zone" | "timestamp with time zone" => {
                Self::DateTime
            }
            "edm.guid" | "uuid" | "uniqueidentifier" => Self::Guid,
            "edm.binary" | "bytea" | "varbinary" | "blob" => Self::Binary,
            "enum" | "code" | "coding" => Self::Enum,
            _ => Self::Unknown,
        }
    }
}

/// Policy knobs controlling how commercial secrets and free-text fields are handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassificationPolicy {
    pub protect_commercial: bool,
    pub strict_drop_free_text: bool,
    pub fail_closed_unknown_strings: bool,
}

impl ClassificationPolicy {
    /// Default enterprise profile: protects commercial data, routes free text to Gate 2 SLM,
    /// and fails closed on unrecognized string columns.
    pub const fn standard() -> Self {
        Self {
            protect_commercial: true,
            strict_drop_free_text: false,
            fail_closed_unknown_strings: true,
        }
    }

    /// High-compliance profile (152-FZ / 323-FZ MIS): drops free-text danger zones entirely.
    pub const fn high_compliance() -> Self {
        Self {
            protect_commercial: true,
            strict_drop_free_text: true,
            fail_closed_unknown_strings: true,
        }
    }
}

#[derive(Deserialize)]
struct RawFieldDescriptor {
    name: String,
    field_type: FieldType,
    #[serde(default)]
    nullable: bool,
}

/// Validated column or OData property descriptor (rejects empty names and NUL bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawFieldDescriptor")]
pub struct FieldDescriptor {
    name: String,
    field_type: FieldType,
    nullable: bool,
}

impl TryFrom<RawFieldDescriptor> for FieldDescriptor {
    type Error = ContourError;

    fn try_from(raw: RawFieldDescriptor) -> Result<Self, Self::Error> {
        Self::new(raw.name, raw.field_type, raw.nullable)
    }
}

impl FieldDescriptor {
    pub fn new(
        name: impl Into<String>,
        field_type: FieldType,
        nullable: bool,
    ) -> Result<Self, ContourError> {
        let name = name.into();
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            return Err(ContourError::InvalidDescriptor(
                "field name must be non-empty and NUL-free".into(),
            ));
        }
        Ok(Self {
            name: trimmed.to_owned(),
            field_type,
            nullable,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub const fn field_type(&self) -> FieldType {
        self.field_type
    }

    pub const fn nullable(&self) -> bool {
        self.nullable
    }
}

/// Validated entity / table schema descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitySchema {
    pub name: String,
    pub source: SchemaSource,
    pub fields: Vec<FieldDescriptor>,
}

/// Classification outcome for a single field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldClassification {
    pub entity: String,
    pub field: String,
    pub class: SecurityClass,
    pub action: RedactionAction,
    pub rule: ClassificationRule,
    pub matched_token: Option<String>,
}

/// Aggregated classification report for one or more entities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaReport {
    pub entity_count: usize,
    pub field_count: usize,
    pub counts_by_class: BTreeMap<SecurityClass, usize>,
    pub classifications: Vec<FieldClassification>,
}

/// Classifies a single field into the 5-tier lattice with a deterministic rule explanation.
pub fn classify_field(
    entity_name: &str,
    field: &FieldDescriptor,
    policy: ClassificationPolicy,
) -> FieldClassification {
    let (class, rule, matched_token) = rules::evaluate(entity_name, field, policy);
    let action = resolve_action(class, policy);
    FieldClassification {
        entity: entity_name.to_owned(),
        field: field.name().to_owned(),
        class,
        action,
        rule,
        matched_token,
    }
}

/// Classifies all fields of a single entity.
pub fn classify_entity(
    entity: &EntitySchema,
    policy: ClassificationPolicy,
) -> Vec<FieldClassification> {
    entity
        .fields
        .iter()
        .map(|field| classify_field(&entity.name, field, policy))
        .collect()
}

/// Classifies a complete schema snapshot and produces counts per security tier.
pub fn classify_schema(entities: &[EntitySchema], policy: ClassificationPolicy) -> SchemaReport {
    let mut counts_by_class: BTreeMap<SecurityClass, usize> = BTreeMap::new();
    let mut classifications = Vec::new();
    for entity in entities {
        for item in classify_entity(entity, policy) {
            *counts_by_class.entry(item.class).or_insert(0) += 1;
            classifications.push(item);
        }
    }
    SchemaReport {
        entity_count: entities.len(),
        field_count: classifications.len(),
        counts_by_class,
        classifications,
    }
}

const fn resolve_action(class: SecurityClass, policy: ClassificationPolicy) -> RedactionAction {
    match class {
        SecurityClass::DirectPii => RedactionAction::MaskSemanticToken,
        SecurityClass::FreeTextDanger => {
            if policy.strict_drop_free_text {
                RedactionAction::DropFreeText
            } else {
                RedactionAction::RouteGate2Slm
            }
        }
        SecurityClass::QuasiId => RedactionAction::GeneralizeQuasi,
        SecurityClass::Commercial => {
            if policy.protect_commercial {
                RedactionAction::MaskCommercial
            } else {
                RedactionAction::PreserveVerbatim
            }
        }
        SecurityClass::StructuralSafe => RedactionAction::PreserveVerbatim,
    }
}
