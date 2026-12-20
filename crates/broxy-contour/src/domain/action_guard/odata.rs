//! 1C OData / HTTP action guard with `ReadOnly` / `DraftOnly` profiles, entity denylist
//! on both reads and drafts, and typed draft AST authorization.
use crate::domain::action_guard::draft_json::{DraftNode, validate_draft_tree};
use crate::domain::action_guard::odata_wire::{extract_entity, parse_get_request};
use crate::domain::action_guard::{ActionViolation, ApprovedODataAction, GuardProfile, RowBudget};
use serde::{Deserialize, Serialize};

const MAX_DRAFT_PAYLOAD_BYTES: usize = 64 * 1024;

const FORBIDDEN_ENTITIES: &[&str] = &[
    "пользовател",
    "правадоступа",
    "роли",
    "парол",
    "платежноепоручениенаисполнение",
    "bankpaymentexecute",
    "users",
    "permissions",
    "roles",
    "credentials",
    "secrets",
    "tokens",
];

const DRAFTABLE_PREFIXES: &[&str] = &[
    "Document_",
    "ReconciliationRequest",
    "ClinicalDraftNote",
    "Draft_",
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
        if lower_path.contains("$batch")
            || lower_path.contains("..")
            || lower_path.contains("%2e")
            || lower_path.contains("%25")
        {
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
            "POST" => {
                if trimmed_path.contains('?') {
                    return ODataOperation::ExecuteRaw {
                        method,
                        path: trimmed_path.to_owned(),
                    };
                }
                ODataOperation::CreateDraft {
                    entity: extract_entity(trimmed_path),
                    payload_json: self.body.clone().unwrap_or_default(),
                }
            }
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
    let mut parsed_draft: Option<DraftNode> = None;
    match &op {
        ODataOperation::ReadEntity {
            entity,
            top,
            filter,
            select,
        } => {
            validate_entity_name(entity, &mut violations);
            check_forbidden_entity(entity, &mut violations);
            validate_top(*top, policy.max_rows, &mut violations);
            if let Some(expr) = filter
                && (expr.contains('\0') || expr.contains('\r') || expr.contains('\n'))
            {
                violations.push(ActionViolation::InvalidEntityName(
                    "control char in $filter".into(),
                ));
            }
            for field in select {
                if !is_safe_field_ident(field) {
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
            parsed_draft = validate_draft(policy, entity, payload_json, &mut violations);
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
        Ok(ApprovedODataAction::new(op, parsed_draft))
    } else {
        Err(violations)
    }
}

fn validate_draft(
    policy: &ODataPolicy,
    entity: &str,
    payload_json: &str,
    violations: &mut Vec<ActionViolation>,
) -> Option<DraftNode> {
    if policy.profile == GuardProfile::ReadOnly {
        violations.push(ActionViolation::ReadOnlyProfileForbidsDraft);
    }
    validate_entity_name(entity, violations);
    check_forbidden_entity(entity, violations);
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
        return None;
    }
    let parsed: DraftNode = match serde_json::from_str(payload_json) {
        Ok(val) => val,
        Err(err) => {
            violations.push(ActionViolation::InvalidDraftPayload(err.to_string()));
            return None;
        }
    };
    validate_draft_tree(
        &parsed,
        entity,
        policy.require_explicit_posted_false_for_documents,
        violations,
    );
    Some(parsed)
}

fn check_forbidden_entity(entity: &str, violations: &mut Vec<ActionViolation>) {
    let lower = entity.to_lowercase();
    if FORBIDDEN_ENTITIES.iter().any(|bad| lower.contains(bad)) {
        violations.push(ActionViolation::PrivilegeEscalationForbidden);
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

fn is_safe_field_ident(field: &str) -> bool {
    !field.is_empty()
        && field.len() <= 128
        && field.chars().all(|c| c.is_alphanumeric() || c == '_')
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
