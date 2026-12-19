//! Zero-Trace 152-FZ Compliance Audit Event Model.
//!
//! Proves to an RF IB/DPO auditor *which classes* of 152-FZ PII were intercepted,
//! pseudonymized, resolved to authorized local sinks, or blocked — while making it
//! structurally impossible to serialize a single byte of raw PII, prompt text, or file paths.

use std::collections::BTreeMap;

use broxy_vault::{SinkId, VaultError};
use serde::{Deserialize, Serialize};

use crate::domain::error::RuPiiError;
use crate::domain::types::{PiiCategory152Fz, RuEntityKind};

/// Schema version of Zero-Trace 152-FZ compliance audit records.
pub const AUDIT_SCHEMA_VERSION: u8 = 1;

/// Coarse UTC day coordinate (`YYYYMMDD`, e.g. `20261219`) preventing sub-second event linkage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct AuditDay(u32);

impl AuditDay {
    /// Constructs a validated coarse UTC day coordinate (`2000-01-01`..=`2999-12-31`).
    pub fn from_ymd(year: u16, month: u8, day: u8) -> Result<Self, RuPiiError> {
        let valid = (2000..=2999).contains(&year)
            && (1..=12).contains(&month)
            && (1..=31).contains(&day);
        let packed = u32::from(year) * 10_000 + u32::from(month) * 100 + u32::from(day);
        if !valid {
            return Err(RuPiiError::InvalidAuditDay(packed));
        }
        Ok(Self(packed))
    }

    /// Raw packed `YYYYMMDD` integer.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for AuditDay {
    type Error = RuPiiError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        let year = u16::try_from(value / 10_000).map_err(|_| RuPiiError::InvalidAuditDay(value))?;
        let month = u8::try_from((value / 100) % 100).map_err(|_| RuPiiError::InvalidAuditDay(value))?;
        let day = u8::try_from(value % 100).map_err(|_| RuPiiError::InvalidAuditDay(value))?;
        Self::from_ymd(year, month, day)
    }
}

impl From<AuditDay> for u32 {
    fn from(value: AuditDay) -> Self {
        value.0
    }
}

/// Serde-checked wrapper around [`broxy_vault::SinkId`] enforcing identical parse invariants
/// on deserialization (`Проверяемый Deserialize`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AuditSinkId(SinkId);

impl AuditSinkId {
    /// Wraps an already-validated [`SinkId`].
    #[must_use]
    pub const fn new(sink: SinkId) -> Self {
        Self(sink)
    }

    /// Borrows the underlying [`SinkId`].
    #[must_use]
    pub const fn as_sink_id(&self) -> &SinkId {
        &self.0
    }
}

impl TryFrom<String> for AuditSinkId {
    type Error = VaultError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        SinkId::parse(&value).map(Self)
    }
}

impl From<AuditSinkId> for String {
    fn from(value: AuditSinkId) -> Self {
        value.0.as_str().to_owned()
    }
}

/// Security boundary disposition recorded in Zero-Trace 152-FZ audit logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    /// Intercepted and replaced with a `SemanticToken` before cloud LLM egress.
    PseudonymizedForCloud,
    /// Hard-blocked at boundary (e.g. Git diff leak, strict medical no-cloud policy).
    BlockedAtBoundary,
    /// Locally rehydrated by consuming a valid linear `ScopedResolveCap` for an authorized sink.
    ResolvedForLocalSink,
    /// Unauthorized or mismatched sink resolution attempt denied and audited.
    SinkResolutionDenied,
}

/// One Zero-Trace 152-FZ compliance audit record. Contains zero raw PII, zero prompts, zero paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZeroTraceAuditEvent {
    pub schema_version: u8,
    pub day_utc: AuditDay,
    pub action: AuditAction,
    pub category_152fz: PiiCategory152Fz,
    pub entity_kind: RuEntityKind,
    pub sink: Option<AuditSinkId>,
    pub count: u32,
}

type AuditBucketKey = (
    AuditDay,
    AuditAction,
    PiiCategory152Fz,
    RuEntityKind,
    Option<AuditSinkId>,
);

/// In-memory Zero-Trace compliance ledger aggregating daily class counts without storing PII.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AuditLedger {
    buckets: BTreeMap<AuditBucketKey, u32>,
}

impl AuditLedger {
    /// Creates an empty audit ledger.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buckets: BTreeMap::new(),
        }
    }

    /// Records `count` occurrences of a regulated entity disposition on coarse UTC `day`.
    pub fn record(
        &mut self,
        day: AuditDay,
        action: AuditAction,
        kind: RuEntityKind,
        sink: Option<SinkId>,
        count: u32,
    ) {
        if count == 0 {
            return;
        }
        let key = (
            day,
            action,
            kind.category_152fz(),
            kind,
            sink.map(AuditSinkId::new),
        );
        let entry = self.buckets.entry(key).or_insert(0);
        *entry = entry.saturating_add(count);
    }

    /// Materializes deterministic, sorted Zero-Trace compliance events ready for DPO export.
    #[must_use]
    pub fn snapshot(&self) -> Vec<ZeroTraceAuditEvent> {
        self.buckets
            .iter()
            .map(
                |((day_utc, action, category_152fz, entity_kind, sink), &count)| {
                    ZeroTraceAuditEvent {
                        schema_version: AUDIT_SCHEMA_VERSION,
                        day_utc: *day_utc,
                        action: *action,
                        category_152fz: *category_152fz,
                        entity_kind: *entity_kind,
                        sink: sink.clone(),
                        count,
                    }
                },
            )
            .collect()
    }

    /// Total count recorded for a given action across all days and categories.
    #[must_use]
    pub fn total_for_action(&self, action: AuditAction) -> u64 {
        self.buckets
            .iter()
            .filter(|((_, a, _, _, _), _)| *a == action)
            .map(|(_, &c)| u64::from(c))
            .sum()
    }
}
