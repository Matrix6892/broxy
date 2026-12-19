//! Pure Sans-I/O HTTP-to-ActionGuard adapter for the bidirectional 1C / MIS / SQL
//! Data-Plane Contour Gateway (`broxy contour serve`).

use broxy_contour::{
    ActionGuard, ActionViolation, ApprovedODataAction, ApprovedSqlQuery, GuardProfile,
    ODataOperation, RowBudget,
};
use serde::Deserialize;

use crate::domain::http::HttpRequest;

/// Authorized contour request holding a linear single-use capability token.
#[derive(Debug)]
pub enum AuthorizedContourCall {
    OData(ApprovedODataAction),
    Sql {
        approved: ApprovedSqlQuery,
        raw_sql: String,
    },
    Metadata,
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

/// Classifies an incoming local HTTP request from an AI agent and enforces `ActionGuard`
/// before any rehydration or upstream forwarding to 1C / MIS / SQL can occur.
pub fn authorize_http_request(
    req: &HttpRequest,
    cfg: &ContourGuardConfig,
) -> Result<AuthorizedContourCall, ContourRejection> {
    let (path, query) = match req.path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (req.path.as_str(), None),
    };
    if req.method == "GET" && path == "/_broxy/audit" {
        return Ok(AuthorizedContourCall::AuditStatus);
    }
    if req.method == "GET" && path == "/_broxy/primer" {
        return Ok(AuthorizedContourCall::Primer);
    }
    if req.method == "GET" && (path == "/$metadata" || path.ends_with("/$metadata")) {
        return Ok(AuthorizedContourCall::Metadata);
    }
    let guard = match cfg.profile {
        GuardProfile::ReadOnly => ActionGuard::read_only(cfg.max_rows),
        GuardProfile::DraftOnly => ActionGuard::draft_only(cfg.max_rows),
    };
    if req.method == "POST" && path == "/_sql" {
        let body = std::str::from_utf8(&req.body)
            .map_err(|_| ContourRejection::bad_request("SQL body must be UTF-8 JSON"))?;
        let parsed: RawSqlBody = serde_json::from_str(body)
            .map_err(|e| ContourRejection::bad_request(format!("invalid /_sql JSON: {e}")))?;
        let approved = guard
            .authorize_sql(&parsed.sql)
            .map_err(|v| ContourRejection::forbidden(format_violations(&v)))?;
        return Ok(AuthorizedContourCall::Sql {
            approved,
            raw_sql: parsed.sql,
        });
    }

    let op = parse_odata_operation(&req.method, path, query, &req.body)?;
    let approved = guard
        .authorize_odata(op)
        .map_err(|v| ContourRejection::forbidden(format_violations(&v)))?;
    Ok(AuthorizedContourCall::OData(approved))
}

fn parse_odata_operation(
    method: &str,
    path: &str,
    query: Option<&str>,
    body: &[u8],
) -> Result<ODataOperation, ContourRejection> {
    let trimmed = path.trim_start_matches('/');
    let segment = trimmed
        .strip_prefix("odata/standard.odata/")
        .unwrap_or(trimmed);
    if segment.is_empty() {
        return Err(ContourRejection::bad_request("missing OData entity path"));
    }

    if let Some((entity_part, action)) = segment.split_once(")/") {
        let (entity, key) = split_entity_key(entity_part);
        if action.eq_ignore_ascii_case("Post") || action.eq_ignore_ascii_case("Провести") {
            return Ok(ODataOperation::PostDocument { entity, key });
        }
        return Ok(ODataOperation::ExecuteRaw {
            method: method.to_owned(),
            path: path.to_owned(),
        });
    }

    let (entity, key) = split_entity_key(segment);
    match method {
        "GET" => {
            let parsed = parse_odata_query(query)?;
            Ok(ODataOperation::ReadEntity {
                entity,
                top: parsed.top,
                filter: parsed.filter,
                select: parsed.select,
            })
        }
        "POST" => {
            let payload_json = std::str::from_utf8(body)
                .map_err(|_| ContourRejection::bad_request("OData POST body must be UTF-8 JSON"))?
                .to_owned();
            Ok(ODataOperation::CreateDraft {
                entity,
                payload_json,
            })
        }
        "DELETE" => Ok(ODataOperation::DeleteEntity { entity, key }),
        _ => Ok(ODataOperation::ExecuteRaw {
            method: method.to_owned(),
            path: path.to_owned(),
        }),
    }
}

fn split_entity_key(raw: &str) -> (String, String) {
    match raw.split_once('(') {
        Some((ent, rest)) => (ent.to_owned(), rest.trim_end_matches(')').to_owned()),
        None => (raw.to_owned(), String::new()),
    }
}

struct ODataQuery {
    top: Option<u32>,
    filter: Option<String>,
    select: Vec<String>,
}

fn parse_odata_query(query: Option<&str>) -> Result<ODataQuery, ContourRejection> {
    let mut top = None;
    let mut filter = None;
    let mut select = Vec::new();
    let Some(q) = query else {
        return Ok(ODataQuery {
            top,
            filter,
            select,
        });
    };
    for pair in q.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k.eq_ignore_ascii_case("$top") {
            let n = v
                .parse::<u32>()
                .map_err(|_| ContourRejection::bad_request("invalid $top integer"))?;
            top = Some(n);
        } else if k.eq_ignore_ascii_case("$filter") {
            filter = Some(v.to_owned());
        } else if k.eq_ignore_ascii_case("$select") {
            select.extend(
                v.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            );
        }
    }
    Ok(ODataQuery {
        top,
        filter,
        select,
    })
}

fn format_violations(v: &[ActionViolation]) -> String {
    format!("contour action guard blocked request: {v:?}")
}
