//! 1C OData / HTTP action guard with `ReadOnly` / `DraftOnly` profiles and structural JSON checks.
use crate::domain::action_guard::draft_json::DraftNode;
use crate::domain::action_guard::{ActionViolation, ApprovedODataAction, GuardProfile, RowBudget};
use serde::{Deserialize, Serialize};

const MAX_DRAFT_PAYLOAD_BYTES: usize = 64 * 1024;
const MAX_JSON_DEPTH: usize = 32;

const FORBIDDEN_ENTITIES: &[&str] = &[
    "пользовател",
    "правадоступа",
    "роли",
    "платежноепоручениенаисполнение",
    "bankpaymentexecute",
    "users",
    "permissions",
    "roles",
    "credentials",
    "secrets",
];

const DRAFTABLE_PREFIXES: &[&str] = &[
    "Document_",
    "ReconciliationRequest",
    "ClinicalDraftNote",
    "Draft_",
];

const FORBIDDEN_TRUTHY_KEYS: &[&str] = &[
    "posted",
    "проведен",
    "deletionmark",
    "пометкаудаления",
    "approved",
    "утвержден",
    "signed",
    "подписан",
    "executepayment",
    "квыполнению",
];

/// Policy governing 1C OData / HTTP operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ODataPolicy {
    pub profile: GuardProfile,
    pub max_rows: RowBudget,
    pub require_explicit_posted_false_for_documents: bool,
}

impl ODataPolicy {
    pub const fn new(profile: GuardProfile, max_rows: RowBudget) -> Self {
        Self {
            profile,
            max_rows,
            require_explicit_posted_false_for_documents: true,
        }
    }
}

/// Typed 1C OData / business-system operation submitted for authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ODataOperation {
    ReadEntity {
        entity: String,
        top: Option<u32>,
        filter: Option<String>,
        select: Vec<String>,
    },
    CreateDraft {
        entity: String,
        payload_json: String,
    },
    PostDocument {
        entity: String,
        key: String,
    },
    DeleteEntity {
        entity: String,
        key: String,
    },
    UpdatePermissions {
        target: String,
        role: String,
    },
    BankPaymentExecute {
        payment_ref: String,
    },
    ExecuteRaw {
        method: String,
        path: String,
    },
}

/// Raw HTTP-shaped OData request parsed into a typed `ODataOperation` before authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ODataRequest {
    pub method: String,
    pub path: String,
    pub body: Option<String>,
}

impl ODataRequest {
    pub fn to_operation(&self) -> ODataOperation {
        let method = self.method.trim().to_ascii_uppercase();
        let trimmed_path = self.path.trim();
        let lower_path = trimmed_path.to_ascii_lowercase();
        if lower_path.contains("$batch") || lower_path.contains("..") || lower_path.contains("%2e") {
            return ODataOperation::ExecuteRaw {
                method,
                path: trimmed_path.to_owned(),
            };
        }
        if lower_path.contains("/post(") || lower_path.ends_with("/post") {
            return ODataOperation::PostDocument {
                entity: extract_entity(trimmed_path),
                key: String::new(),
            };
        }
        if lower_path.contains("bankpaymentexecute") {
            return ODataOperation::BankPaymentExecute {
                payment_ref: trimmed_path.to_owned(),
            };
        }
        match method.as_str() {
            "GET" => parse_get_request(trimmed_path),
            "POST" => ODataOperation::CreateDraft {
                entity: extract_entity(trimmed_path),
                payload_json: self.body.clone().unwrap_or_default(),
            },
            "DELETE" => ODataOperation::DeleteEntity {
                entity: extract_entity(trimmed_path),
                key: String::new(),
            },
            _ => ODataOperation::ExecuteRaw {
                method,
                path: trimmed_path.to_owned(),
            },
        }
    }
}

pub(super) fn authorize(
    policy: &ODataPolicy,
    op: ODataOperation,
) -> Result<ApprovedODataAction, Vec<ActionViolation>> {
    let mut violations = Vec::new();
    match &op {
        ODataOperation::ReadEntity {
            entity,
            top,
            filter,
            select,
        } => {
            validate_entity_name(entity, &mut violations);
            validate_top(*top, policy.max_rows, &mut violations);
            if let Some(expr) = filter
                && expr.contains('\0')
            {
                violations.push(ActionViolation::InvalidEntityName(
                    "NUL byte in $filter".into(),
                ));
            }
            for field in select {
                if field.trim().is_empty() || field.contains('\0') {
                    violations.push(ActionViolation::InvalidEntityName(
                        "invalid $select field".into(),
                    ));
                }
            }
        }
        ODataOperation::CreateDraft {
            entity,
            payload_json,
        } => {
            validate_draft(policy, entity, payload_json, &mut violations);
        }
        ODataOperation::PostDocument { .. } => violations.push(ActionViolation::PostForbidden),
        ODataOperation::DeleteEntity { .. } => violations.push(ActionViolation::DeleteForbidden),
        ODataOperation::UpdatePermissions { .. } => {
            violations.push(ActionViolation::PrivilegeEscalationForbidden);
        }
        ODataOperation::BankPaymentExecute { .. } => {
            violations.push(ActionViolation::PaymentExecutionForbidden);
        }
        ODataOperation::ExecuteRaw { .. } => {
            violations.push(ActionViolation::RawExecutionForbidden);
        }
    }

    if violations.is_empty() {
        Ok(ApprovedODataAction::new(op))
    } else {
        Err(violations)
    }
}

fn validate_draft(
    policy: &ODataPolicy,
    entity: &str,
    payload_json: &str,
    violations: &mut Vec<ActionViolation>,
) {
    if policy.profile == GuardProfile::ReadOnly {
        violations.push(ActionViolation::ReadOnlyProfileForbidsDraft);
    }
    validate_entity_name(entity, violations);
    let lower = entity.to_lowercase();
    if FORBIDDEN_ENTITIES.iter().any(|bad| lower.contains(bad)) {
        violations.push(ActionViolation::PrivilegeEscalationForbidden);
    }
    if !DRAFTABLE_PREFIXES
        .iter()
        .any(|prefix| entity.starts_with(prefix))
    {
        violations.push(ActionViolation::EntityNotDraftable(entity.to_owned()));
    }
    if payload_json.len() > MAX_DRAFT_PAYLOAD_BYTES {
        violations.push(ActionViolation::InvalidDraftPayload(
            "draft payload exceeds 64 KiB".into(),
        ));
        return;
    }
    let parsed: DraftNode = match serde_json::from_str(payload_json) {
        Ok(val) => val,
        Err(err) => {
            violations.push(ActionViolation::InvalidDraftPayload(err.to_string()));
            return;
        }
    };
    let DraftNode::Object(ref root_entries) = parsed else {
        violations.push(ActionViolation::InvalidDraftPayload(
            "draft JSON root must be an object".into(),
        ));
        return;
    };
    if policy.require_explicit_posted_false_for_documents && entity.starts_with("Document_") {
        let has_explicit_false = root_entries.iter().any(|(k, v)| {
            let lk = k.to_lowercase();
            (lk == "posted" || lk == "проведен") && matches!(v, DraftNode::Bool(false))
        });
        if !has_explicit_false {
            violations.push(ActionViolation::PostedFlagForbidden(
                "1C Document_* draft must explicitly set Posted=false".into(),
            ));
        }
    }
    inspect_draft_node(&parsed, 0, violations);
}

fn inspect_draft_node(node: &DraftNode, depth: usize, violations: &mut Vec<ActionViolation>) {
    if depth > MAX_JSON_DEPTH {
        violations.push(ActionViolation::InvalidDraftPayload(
            "draft JSON exceeds nesting depth limit".into(),
        ));
        return;
    }
    match node {
        DraftNode::Object(entries) => {
            for (key, child) in entries {
                let compact: String = key
                    .to_lowercase()
                    .chars()
                    .filter(|c| c.is_alphanumeric())
                    .collect();
                if FORBIDDEN_TRUTHY_KEYS.contains(&compact.as_str())
                    && !matches!(child, DraftNode::Bool(false))
                {
                    violations.push(ActionViolation::PostedFlagForbidden(format!(
                        "forbidden flag `{key}` must be boolean false"
                    )));
                }
                inspect_draft_node(child, depth + 1, violations);
            }
        }
        DraftNode::Array(items) => {
            for item in items {
                inspect_draft_node(item, depth + 1, violations);
            }
        }
        DraftNode::Bool(_) | DraftNode::Scalar => {}
    }
}

fn validate_entity_name(entity: &str, violations: &mut Vec<ActionViolation>) {
    let valid = !entity.is_empty()
        && entity.len() <= 128
        && !entity.contains("..")
        && !entity.contains('/')
        && !entity.contains('?')
        && !entity.contains('$')
        && entity
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '.');
    if !valid {
        violations.push(ActionViolation::InvalidEntityName(entity.to_owned()));
    }
}

fn validate_top(top: Option<u32>, max_rows: RowBudget, violations: &mut Vec<ActionViolation>) {
    match top {
        None | Some(0) => violations.push(ActionViolation::RowBudgetMissing),
        Some(n) if n > max_rows.get() => violations.push(ActionViolation::RowBudgetExceeded {
            requested: n,
            max_allowed: max_rows.get(),
        }),
        Some(_) => {}
    }
}

fn extract_entity(path: &str) -> String {
    let without_query = path.split('?').next().unwrap_or(path);
    let trimmed = without_query.trim_start_matches('/');
    let segment = trimmed
        .strip_prefix("odata/standard.odata/")
        .unwrap_or(trimmed);
    segment.split('(').next().unwrap_or(segment).to_owned()
}

fn parse_get_request(path: &str) -> ODataOperation {
    let entity = extract_entity(path);
    let mut top = None;
    let mut filter = None;
    let mut select = Vec::new();
    if let Some((_, query)) = path.split_once('?') {
        for pair in query.split('&') {
            if let Some((key, val)) = pair.split_once('=') {
                match key {
                    "$top" => top = val.parse::<u32>().ok(),
                    "$filter" => filter = Some(val.to_owned()),
                    "$select" => {
                        select = val
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect();
                    }
                    _ => {}
                }
            }
        }
    }
    ODataOperation::ReadEntity {
        entity,
        top,
        filter,
        select,
    }
}
