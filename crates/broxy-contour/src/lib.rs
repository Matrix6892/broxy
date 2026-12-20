//! Universal dual-boundary data contour for 1C, MIS (1C/PostgreSQL/MSSQL/FHIR),
//! and arbitrary SQL databases:
//! - Zero-config 5-tier schema classification (`domain::schema`),
//! - Typed linear-approval Action Guard for 1C OData and SQL (`domain::action_guard`),
//! - Exact integer-kopeck reconciliation and tabular projection (`domain::reconcile`).

pub mod domain;
pub mod shell;

pub use domain::action_guard::{
    ActionGuard, ActionViolation, ApprovedODataAction, ApprovedSqlQuery, CanonicalODataCall,
    DraftNode, GuardProfile, ODataOperation, ODataPolicy, ODataRequest, RowBudget, SqlGuardPolicy,
};
pub use domain::error::ContourError;
pub use domain::reconcile::{
    Anomaly, AnomalyKind, CounterpartyRollup, Kopecks, LedgerEntry, LedgerSide,
    ReconcileConfig, ReconciliationDigest, VatRate, reconcile_ledgers,
};
pub use domain::schema::{
    ClassificationPolicy, ClassificationRule, EntitySchema, FieldClassification, FieldDescriptor,
    FieldType, RedactionAction, SchemaReport, SchemaSource, SecurityClass, classify_entity,
    classify_field, classify_schema, parse_odata_metadata,
};
