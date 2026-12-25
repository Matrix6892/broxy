//! Typed input and output records for local exact accounting reconciliation.
use crate::domain::error::ContourError;
use crate::domain::reconcile::money::{Kopecks, VatRate};
use serde::{Deserialize, Serialize};

/// Which ledger an entry originated from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LedgerSide {
    Internal1C,
    ExternalCounterparty,
}

#[derive(Deserialize)]
struct RawLedgerEntry {
    counterparty_raw: String,
    doc_number: String,
    day_offset: i32,
    account_code: String,
    amount_kopecks: Kopecks,
    vat_rate: VatRate,
    vat_kopecks: Kopecks,
}

/// Validated accounting ledger entry for local reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawLedgerEntry")]
pub struct LedgerEntry {
    pub counterparty_raw: String,
    pub doc_number: String,
    pub day_offset: i32,
    pub account_code: String,
    pub amount_kopecks: Kopecks,
    pub vat_rate: VatRate,
    pub vat_kopecks: Kopecks,
}

impl TryFrom<RawLedgerEntry> for LedgerEntry {
    type Error = ContourError;

    fn try_from(raw: RawLedgerEntry) -> Result<Self, Self::Error> {
        Self::new(
            raw.counterparty_raw,
            raw.doc_number,
            raw.day_offset,
            raw.account_code,
            raw.amount_kopecks,
            raw.vat_rate,
            raw.vat_kopecks,
        )
    }
}

impl LedgerEntry {
    pub fn new(
        counterparty_raw: impl Into<String>,
        doc_number: impl Into<String>,
        day_offset: i32,
        account_code: impl Into<String>,
        amount_kopecks: Kopecks,
        vat_rate: VatRate,
        vat_kopecks: Kopecks,
    ) -> Result<Self, ContourError> {
        let counterparty_raw = counterparty_raw.into();
        let doc_number = doc_number.into();
        let account_code = account_code.into();
        check_non_empty(&counterparty_raw, "counterparty")?;
        check_non_empty(&doc_number, "doc_number")?;
        check_non_empty(&account_code, "account_code")?;
        Ok(Self {
            counterparty_raw,
            doc_number,
            day_offset,
            account_code,
            amount_kopecks,
            vat_rate,
            vat_kopecks,
        })
    }
}

fn check_non_empty(value: &str, label: &str) -> Result<(), ContourError> {
    if value.trim().is_empty() || value.contains('\0') {
        return Err(ContourError::InvalidReconcileInput(format!(
            "{label} must be non-empty and NUL-free"
        )));
    }
    Ok(())
}

#[derive(Deserialize)]
struct RawReconcileConfig {
    session_salt: u64,
    max_anomalies: usize,
    vat_tolerance_kopecks: i64,
}

/// Configuration for local exact reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawReconcileConfig")]
pub struct ReconcileConfig {
    pub session_salt: u64,
    pub max_anomalies: usize,
    pub vat_tolerance_kopecks: i64,
}

impl TryFrom<RawReconcileConfig> for ReconcileConfig {
    type Error = ContourError;

    fn try_from(raw: RawReconcileConfig) -> Result<Self, Self::Error> {
        Self::new(
            raw.session_salt,
            raw.max_anomalies,
            raw.vat_tolerance_kopecks,
        )
    }
}

impl ReconcileConfig {
    pub fn new(
        session_salt: u64,
        max_anomalies: usize,
        vat_tolerance_kopecks: i64,
    ) -> Result<Self, ContourError> {
        if max_anomalies == 0 {
            return Err(ContourError::InvalidReconcileInput(
                "max_anomalies must be >= 1".into(),
            ));
        }
        if vat_tolerance_kopecks < 0 {
            return Err(ContourError::InvalidReconcileInput(
                "vat_tolerance_kopecks must be >= 0".into(),
            ));
        }
        Ok(Self {
            session_salt,
            max_anomalies,
            vat_tolerance_kopecks,
        })
    }
}

/// Deterministic discrepancy class produced by local Rust reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AnomalyKind {
    AmountMismatch {
        internal_kopecks: i64,
        external_kopecks: i64,
        delta_kopecks: i64,
    },
    VatMismatch {
        side: LedgerSide,
        expected_vat_kopecks: i64,
        actual_vat_kopecks: i64,
        vat_rate: VatRate,
    },
    MissingInExternal {
        internal_kopecks: i64,
    },
    MissingInInternal {
        external_kopecks: i64,
    },
    DuplicateEntry {
        side: LedgerSide,
        count: usize,
        total_kopecks: i64,
    },
    DateSkew {
        internal_day: i32,
        external_day: i32,
        skew_days: i32,
    },
}

/// One anonymized discrepancy record referencing only semantic entity IDs (`cp_*`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anomaly {
    pub counterparty_id: String,
    pub doc_number: String,
    pub account_code: String,
    pub impact_kopecks: i64,
    pub kind: AnomalyKind,
}

/// Per-counterparty rollup (emitted only when delta != 0 or anomalies exist).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterpartyRollup {
    pub counterparty_id: String,
    pub internal_total_kopecks: i64,
    pub external_total_kopecks: i64,
    pub net_delta_kopecks: i64,
    pub anomaly_count: usize,
}

/// Compact anonymized reconciliation digest safe to send to a frontier cloud LLM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationDigest {
    pub schema: String,
    pub internal_rows: usize,
    pub external_rows: usize,
    pub matched_rows: usize,
    pub internal_total_kopecks: i64,
    pub external_total_kopecks: i64,
    pub net_delta_kopecks: i64,
    pub total_anomalies: usize,
    pub omitted_anomalies: usize,
    pub anomalies: Vec<Anomaly>,
    pub counterparty_rollups: Vec<CounterpartyRollup>,
}
