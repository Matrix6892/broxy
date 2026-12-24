//! Deterministic local organizer projecting allowlist `VaultItemMeta` to
//! `broxy_gate2d::domain::vault::plan()`.

use crate::domain::hibp::HibpStatus;
use crate::domain::types::{
    AccountClass, AgeBucket, LocalItemId, SiteStatus, StrengthBucket, VaultItemMeta,
};
use broxy_gate2d::domain::vault::{Action, Suggestion, plan};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt;

/// Error returned when invoking `broxy_gate2d::domain::vault::plan`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrganizerError {
    ServiceGroupOverflow,
    SerializeFailed,
    Gate2dPlanRejected(&'static str),
}

impl fmt::Display for OrganizerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ServiceGroupOverflow => f.write_str("service group counter overflow"),
            Self::SerializeFailed => f.write_str("failed to serialize allowlist metadata"),
            Self::Gate2dPlanRejected(reason) => write!(f, "gate2d plan rejected input: {reason}"),
        }
    }
}

impl std::error::Error for OrganizerError {}

#[derive(Serialize)]
struct Gate2dPlanRow {
    account: &'static str,
    priority: &'static str,
    site: &'static str,
    handle: String,
    service_group: Option<u32>,
}

/// Explicit remediation/verification urgency ordered strictly so `HibpStatus::Unavailable`
/// (`VerifyHibp`) always ranks strictly above `HibpStatus::Clean` (`Routine`) and never
/// masquerades as a verified clean credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PriorityUrgency {
    Routine,
    VerifyHibp,
    RotateOld,
    RotateWeak,
    RotateCompromised,
}

/// Summary statistics computed from `broxy_gate2d::domain::vault::plan` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OrganizerSummary {
    pub total_items: usize,
    pub keep: usize,
    pub check_site: usize,
    pub human_review: usize,
    pub prepare_pending: usize,
    pub hibp_unavailable: usize,
    pub items_with_duplicates: usize,
    pub items_with_related: usize,
    pub service_groups: usize,
    pub folder_counts: BTreeMap<String, usize>,
}

/// Complete allowlist organizer output combining per-item suggestions with aggregate counts.
#[derive(Serialize)]
pub struct OrganizerOutput {
    pub summary: OrganizerSummary,
    pub items: Vec<OrganizedItem>,
}

/// Single organized item pairing non-secret `item_id` + `etld_plus_one` with gate2d `Suggestion`.
#[derive(Serialize)]
pub struct OrganizedItem {
    pub item_id: LocalItemId,
    pub handle: String,
    pub etld_plus_one: Option<String>,
    pub reuse_group: u64,
    pub hibp_status: HibpStatus,
    pub urgency: PriorityUrgency,
    pub suggestion: Suggestion,
}

/// Projects `VaultItemMeta` into the strict 5-field allowlist JSON expected by
/// `broxy_gate2d::domain::vault::plan()` and returns the deterministic plan.
pub fn run_organizer(meta: &[VaultItemMeta]) -> Result<OrganizerOutput, OrganizerError> {
    let mut domain_groups: BTreeMap<&str, u32> = BTreeMap::new();
    let mut rows = Vec::with_capacity(meta.len());

    for item in meta {
        let service_group = match item.etld_plus_one.as_deref() {
            Some(domain) => {
                let next = u32::try_from(domain_groups.len())
                    .map_err(|_| OrganizerError::ServiceGroupOverflow)?;
                let id = *domain_groups.entry(domain).or_insert(next);
                Some(id)
            }
            None => None,
        };
        rows.push(Gate2dPlanRow {
            account: map_account(item.account_class),
            priority: map_priority(item.hibp_status, item.strength_bucket, item.age_bucket),
            site: map_site(item.site_status),
            handle: item.handle.as_str().to_owned(),
            service_group,
        });
    }

    let json = serde_json::to_vec(&rows).map_err(|_| OrganizerError::SerializeFailed)?;
    let suggestions = plan(&json).map_err(OrganizerError::Gate2dPlanRejected)?;

    let mut summary = OrganizerSummary {
        total_items: suggestions.len(),
        keep: 0,
        check_site: 0,
        human_review: 0,
        prepare_pending: 0,
        hibp_unavailable: 0,
        items_with_duplicates: 0,
        items_with_related: 0,
        service_groups: domain_groups.len(),
        folder_counts: BTreeMap::new(),
    };

    let mut items = Vec::with_capacity(suggestions.len());
    for (item_meta, mut suggestion) in meta.iter().zip(suggestions) {
        let urgency = map_urgency(
            item_meta.hibp_status,
            item_meta.strength_bucket,
            item_meta.age_bucket,
        );
        if item_meta.hibp_status == HibpStatus::Unavailable {
            summary.hibp_unavailable += 1;
            if suggestion.action == Action::Keep {
                suggestion.action = Action::HumanReview;
                suggestion.note = "Проверка HIBP недоступна. Повторите проверку вручную.";
            }
        }
        match suggestion.action {
            Action::Keep => summary.keep += 1,
            Action::CheckSite => summary.check_site += 1,
            Action::HumanReview => summary.human_review += 1,
            Action::PreparePending => summary.prepare_pending += 1,
        }
        if suggestion.duplicates > 0 {
            summary.items_with_duplicates += 1;
        }
        if suggestion.related > 0 {
            summary.items_with_related += 1;
        }
        *summary
            .folder_counts
            .entry(suggestion.folder.to_owned())
            .or_insert(0) += 1;
        items.push(OrganizedItem {
            item_id: item_meta.item_id.clone(),
            handle: item_meta.handle.as_str().to_owned(),
            etld_plus_one: item_meta.etld_plus_one.clone(),
            reuse_group: item_meta.reuse_group,
            hibp_status: item_meta.hibp_status,
            urgency,
            suggestion,
        });
    }

    Ok(OrganizerOutput { summary, items })
}

const fn map_account(class: AccountClass) -> &'static str {
    match class {
        AccountClass::Standard => "standard",
        AccountClass::Bank => "bank",
        AccountClass::Government => "government",
        AccountClass::SecondFactor => "second_factor",
    }
}

const fn map_site(status: SiteStatus) -> &'static str {
    match status {
        SiteStatus::Live => "live",
        SiteStatus::Redirect => "redirect",
        SiteStatus::Dead => "dead",
        SiteStatus::Unknown => "unknown",
    }
}

/// Computes explicit remediation urgency, guaranteeing `HibpStatus::Unavailable` (`VerifyHibp`)
/// strictly outranks `HibpStatus::Clean` (`Routine`).
#[must_use]
pub const fn map_urgency(
    hibp: HibpStatus,
    strength: StrengthBucket,
    age: AgeBucket,
) -> PriorityUrgency {
    match hibp {
        HibpStatus::Breached { .. } => PriorityUrgency::RotateCompromised,
        HibpStatus::Unavailable => match strength {
            StrengthBucket::VeryWeak | StrengthBucket::Weak => PriorityUrgency::RotateWeak,
            StrengthBucket::Fair | StrengthBucket::Strong => match age {
                AgeBucket::Old => PriorityUrgency::RotateOld,
                AgeBucket::Fresh | AgeBucket::Aging | AgeBucket::Unknown => {
                    PriorityUrgency::VerifyHibp
                }
            },
        },
        HibpStatus::Unchecked | HibpStatus::Clean => match strength {
            StrengthBucket::VeryWeak | StrengthBucket::Weak => PriorityUrgency::RotateWeak,
            StrengthBucket::Fair | StrengthBucket::Strong => match age {
                AgeBucket::Old => PriorityUrgency::RotateOld,
                AgeBucket::Fresh | AgeBucket::Aging | AgeBucket::Unknown => {
                    PriorityUrgency::Routine
                }
            },
        },
    }
}

const fn map_priority(hibp: HibpStatus, strength: StrengthBucket, age: AgeBucket) -> &'static str {
    match map_urgency(hibp, strength, age) {
        PriorityUrgency::RotateCompromised => "compromised",
        PriorityUrgency::RotateWeak => "weak",
        PriorityUrgency::RotateOld => "old",
        PriorityUrgency::VerifyHibp | PriorityUrgency::Routine => "routine",
    }
}
