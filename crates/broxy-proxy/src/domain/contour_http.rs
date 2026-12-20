//! Pure Sans-I/O HTTP-to-ActionGuard adapter and local-perimeter validation for the
//! bidirectional 1C / MIS / SQL Data-Plane Contour Gateway (`broxy contour serve`).
//!
//! Delegates OData wire parsing directly to `broxy_contour::ODataRequest` (single source of
//! truth — zero duplicate query parsing) and enforces RFC-1918 / loopback perimeter pinning.

use broxy_contour::{
    ActionGuard, ActionViolation, ApprovedODataAction, ApprovedSqlQuery, GuardProfile,
    ODataRequest, RowBudget,
};
use serde::Deserialize;

use crate::domain::http::HttpRequest;

/// Authorized contour request holding a linear single-use capability token.
#[derive(Debug)]
pub enum AuthorizedContourCall {
    OData(ApprovedODataAction),
    Sql(ApprovedSqlQuery),
    Metadata,
    Reconcile { body: String },
    AuditStatus,
    Primer,
}

/// Fail-closed rejection from the contour HTTP Action Guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContourRejection {
    pub status: u16,
    pub reason: String,
}

impl ContourRejection {
    fn forbidden(msg: impl Into<String>) -> Self {
        Self {
            status: 403,
            reason: msg.into(),
        }
    }

    fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: 400,
            reason: msg.into(),
        }
    }
}

/// Configuration for the HTTP contour Action Guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContourGuardConfig {
    pub profile: GuardProfile,
    pub max_rows: RowBudget,
}

impl Default for ContourGuardConfig {
    fn default() -> Self {
        Self {
            profile: GuardProfile::DraftOnly,
            max_rows: RowBudget::DEFAULT_SAFE,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSqlBody {
    sql: String,
}

/// Pure IPv4 local-perimeter predicate (loopback `127/8`, RFC-1918 private LAN, link-local `169.254/16`).
/// Prevents SSRF / accidental plaintext rehydration toward public internet destinations (`P0-06`).
#[must_use]
pub const fn is_local_perimeter_ipv4([a, b, _, _]: [u8; 4]) -> bool {
    a == 127 || a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) || (a == 169 && b == 254)
}

/// Pure IPv6 local-perimeter predicate (loopback `::1`, IPv4-mapped local, ULA `fc00::/7`, link-local `fe80::/10`).
#[must_use]
pub const fn is_local_perimeter_ipv6([s0, s1, s2, s3, s4, s5, s6, s7]: [u16; 8]) -> bool {
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0xffff {
        let [a, b] = s6.to_be_bytes();
        let [c, d] = s7.to_be_bytes();
        return is_local_perimeter_ipv4([a, b, c, d]);
    }
    let loopback = s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 && s6 == 0 && s7 == 1;
    loopback || (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfe80
}

/// Classifies an incoming local HTTP request from an AI agent and enforces `ActionGuard`
/// before any rehydration or upstream forwarding to 1C / MIS / SQL can occur.
pub fn authorize_http_request(
    req: &HttpRequest,
    cfg: &ContourGuardConfig,
) -> Result<AuthorizedContourCall, ContourRejection> {
    let path_only = req.path.split('?').next().unwrap_or(&req.path);
    if req.method == "GET" && path_only == "/_broxy/audit" {
        return Ok(AuthorizedContourCall::AuditStatus);
    }
    if req.method == "GET" && path_only == "/_broxy/primer" {
        return Ok(AuthorizedContourCall::Primer);
    }
    if req.method == "GET" && (path_only == "/$metadata" || path_only.ends_with("/$metadata")) {
        return Ok(AuthorizedContourCall::Metadata);
    }
    if req.method == "POST" && path_only == "/_broxy/reconcile" {
        let body = std::str::from_utf8(&req.body)
            .map_err(|_| ContourRejection::bad_request("reconcile body must be UTF-8 JSON"))?
            .to_owned();
        return Ok(AuthorizedContourCall::Reconcile { body });
    }
    let guard = match cfg.profile {
        GuardProfile::ReadOnly => ActionGuard::read_only(cfg.max_rows),
        GuardProfile::DraftOnly => ActionGuard::draft_only(cfg.max_rows),
    };
    if req.method == "POST" && path_only == "/_sql" {
        let body = std::str::from_utf8(&req.body)
            .map_err(|_| ContourRejection::bad_request("SQL body must be UTF-8 JSON"))?;
        let parsed: RawSqlBody = serde_json::from_str(body)
            .map_err(|e| ContourRejection::bad_request(format!("invalid /_sql JSON: {e}")))?;
        let approved = guard
            .authorize_sql(&parsed.sql)
            .map_err(|v| ContourRejection::forbidden(format_violations(&v)))?;
        return Ok(AuthorizedContourCall::Sql(approved));
    }

    let body = if req.body.is_empty() {
        None
    } else {
        Some(
            std::str::from_utf8(&req.body)
                .map_err(|_| ContourRejection::bad_request("OData body must be UTF-8 JSON"))?
                .to_owned(),
        )
    };
    let odata_req = ODataRequest {
        method: req.method.clone(),
        path: req.path.clone(),
        body,
    };
    let approved = guard
        .authorize_odata_request(&odata_req)
        .map_err(|v| ContourRejection::forbidden(format_violations(&v)))?;
    Ok(AuthorizedContourCall::OData(approved))
}

fn format_violations(v: &[ActionViolation]) -> String {
    format!("contour action guard blocked request: {v:?}")
}
