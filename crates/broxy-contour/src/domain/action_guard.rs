//! Linear-approval Action Guard for 1C OData / HTTP operations and SQL queries.
mod draft_json;
mod odata;
mod odata_wire;
mod sql;
mod sql_lex;

use crate::domain::error::ContourError;
use serde::{Deserialize, Serialize};

pub use draft_json::DraftNode;
pub use odata::{ODataOperation, ODataPolicy, ODataRequest};
pub use odata_wire::CanonicalODataCall;
pub use sql::SqlGuardPolicy;

/// Autonomous agent capability profile (Armored Lock: no full-write/post profile exists).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardProfile {
    ReadOnly,
    DraftOnly,
}

#[derive(Deserialize)]
struct RawRowBudget(u32);

/// Validated non-zero row budget (`1..=10_000`) preventing mass table dumps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "RawRowBudget")]
pub struct RowBudget(u32);

impl TryFrom<RawRowBudget> for RowBudget {
    type Error = ContourError;

    fn try_from(raw: RawRowBudget) -> Result<Self, Self::Error> {
        Self::new(raw.0)
    }
}

impl RowBudget {
    pub const MAX_ALLOWED: u32 = 10_000;
    pub const DEFAULT_SAFE: Self = Self(500);

    pub fn new(max_rows: u32) -> Result<Self, ContourError> {
        if max_rows == 0 || max_rows > Self::MAX_ALLOWED {
            return Err(ContourError::InvalidDescriptor(format!(
                "row budget must be in 1..={}, got {max_rows}",
                Self::MAX_ALLOWED
            )));
        }
        Ok(Self(max_rows))
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

/// Specific policy violation emitted when an OData or SQL action is blocked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionViolation {
    ReadOnlyProfileForbidsDraft,
    PostForbidden,
    DeleteForbidden,
    PrivilegeEscalationForbidden,
    PaymentExecutionForbidden,
    RawExecutionForbidden,
    InvalidEntityName(String),
    EntityNotDraftable(String),
    RowBudgetMissing,
    RowBudgetExceeded { requested: u32, max_allowed: u32 },
    InvalidDraftPayload(String),
    PostedFlagForbidden(String),
    SqlSyntaxError(String),
    SqlStackedQueryForbidden,
    SqlWriteOrDdlForbidden(String),
    SqlLockingClauseForbidden,
    SqlDangerousFunctionForbidden(String),
    SqlSelectStarForbidden,
    SqlMustStartWithSelect,
}

/// One-shot linear approval token for an inspected 1C OData operation.
///
/// Callers cannot forge this token outside `ActionGuard`.
///
/// ```compile_fail,E0451
/// use broxy_contour::{ApprovedODataAction, ODataOperation};
/// let _ = ApprovedODataAction {
///     operation: ODataOperation::PostDocument { entity: "a".into(), key: "1".into() },
///     draft_ast: None,
/// };
/// ```
///
/// Callers cannot mutate approved contents.
///
/// ```compile_fail,E0616
/// use broxy_contour::ApprovedODataAction;
/// fn tamper(mut a: ApprovedODataAction) { let _ = &mut a.operation; }
/// ```
///
/// Approval cannot be cloned.
///
/// ```compile_fail,E0599
/// use broxy_contour::ApprovedODataAction;
/// fn dup(a: ApprovedODataAction) { let _ = a.clone(); }
/// ```
///
/// Consuming the token twice fails move checking.
///
/// ```compile_fail,E0382
/// use broxy_contour::ApprovedODataAction;
/// fn twice(a: ApprovedODataAction) {
///     let _ = a.into_operation();
///     let _ = a.into_operation();
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct ApprovedODataAction {
    operation: ODataOperation,
    draft_ast: Option<DraftNode>,
}

impl ApprovedODataAction {
    pub(crate) const fn new(operation: ODataOperation, draft_ast: Option<DraftNode>) -> Self {
        Self {
            operation,
            draft_ast,
        }
    }

    /// Consumes the linear approval and returns the checked operation.
    pub fn into_operation(self) -> ODataOperation {
        self.operation
    }

    /// Consumes the linear approval, rehydrates string leaves safely inside the validated AST,
    /// and returns a single canonical HTTP call without touching raw unparsed request bytes.
    pub fn synthesize_call<E>(
        self,
        rehydrate_str: impl FnMut(&str) -> Result<String, E>,
        on_ser_err: impl FnMut(String) -> E,
    ) -> Result<CanonicalODataCall, E> {
        odata_wire::synthesize_canonical_call(
            self.operation,
            self.draft_ast,
            rehydrate_str,
            on_ser_err,
        )
    }
}

/// One-shot linear approval token for an inspected read-only SQL query.
///
/// Callers cannot forge this token outside `ActionGuard`.
///
/// ```compile_fail,E0451
/// use broxy_contour::ApprovedSqlQuery;
/// let _ = ApprovedSqlQuery { sql: "DROP TABLE users".into(), row_limit: 1 };
/// ```
///
/// Callers cannot mutate the approved SQL string.
///
/// ```compile_fail,E0616
/// use broxy_contour::ApprovedSqlQuery;
/// fn tamper(mut q: ApprovedSqlQuery) { q.sql.clear(); }
/// ```
///
/// Approval cannot be cloned.
///
/// ```compile_fail,E0599
/// use broxy_contour::ApprovedSqlQuery;
/// fn dup(q: ApprovedSqlQuery) { let _ = q.clone(); }
/// ```
///
/// Consuming the token twice fails move checking.
///
/// ```compile_fail,E0382
/// use broxy_contour::ApprovedSqlQuery;
/// fn twice(q: ApprovedSqlQuery) {
///     let _ = q.into_parts();
///     let _ = q.into_parts();
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct ApprovedSqlQuery {
    sql: String,
    row_limit: u32,
}

impl ApprovedSqlQuery {
    pub(crate) const fn new(sql: String, row_limit: u32) -> Self {
        Self { sql, row_limit }
    }

    /// Consumes the linear approval and returns `(sql, verified_row_limit)`.
    pub fn into_parts(self) -> (String, u32) {
        (self.sql, self.row_limit)
    }

    /// Consumes the linear approval and returns only the SQL string.
    pub fn into_sql(self) -> String {
        self.sql
    }
}

/// Facade combining 1C OData and SQL read/draft guards under one policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionGuard {
    odata_policy: ODataPolicy,
    sql_policy: SqlGuardPolicy,
}

impl ActionGuard {
    pub const fn new(odata_policy: ODataPolicy, sql_policy: SqlGuardPolicy) -> Self {
        Self {
            odata_policy,
            sql_policy,
        }
    }

    pub fn read_only(max_rows: RowBudget) -> Self {
        Self {
            odata_policy: ODataPolicy::new(GuardProfile::ReadOnly, max_rows),
            sql_policy: SqlGuardPolicy::strict(max_rows),
        }
    }

    pub fn draft_only(max_rows: RowBudget) -> Self {
        Self {
            odata_policy: ODataPolicy::new(GuardProfile::DraftOnly, max_rows),
            sql_policy: SqlGuardPolicy::strict(max_rows),
        }
    }

    pub fn authorize_odata(
        &self,
        op: ODataOperation,
    ) -> Result<ApprovedODataAction, Vec<ActionViolation>> {
        odata::authorize(&self.odata_policy, op)
    }

    pub fn authorize_odata_request(
        &self,
        req: &ODataRequest,
    ) -> Result<ApprovedODataAction, Vec<ActionViolation>> {
        let op = req.to_operation();
        self.authorize_odata(op)
    }

    pub fn authorize_sql(&self, query: &str) -> Result<ApprovedSqlQuery, Vec<ActionViolation>> {
        sql::authorize(&self.sql_policy, query)
    }
}
