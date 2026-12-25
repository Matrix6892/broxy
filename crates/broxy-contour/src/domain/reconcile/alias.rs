//! Deterministic session-salted semantic entity aliaser (`cp_01_<hex4>`).
//! Preserves referential integrity inside one reconciliation digest without
//! leaking raw counterparty names, INNs, or cross-session fingerprints.
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Maps raw counterparty strings to deterministic session-scoped aliases.
#[derive(Debug, Default)]
pub(super) struct EntityAliaser {
    salt: u64,
    assigned: BTreeMap<String, String>,
}

impl EntityAliaser {
    pub(super) const fn new(salt: u64) -> Self {
        Self {
            salt,
            assigned: BTreeMap::new(),
        }
    }

    pub(super) fn alias(&mut self, raw: &str) -> String {
        let normalized = normalize_entity_key(raw);
        if let Some(existing) = self.assigned.get(&normalized) {
            return existing.clone();
        }
        let seq = self.assigned.len() + 1;
        let tag = salted_tag(self.salt, &normalized);
        let token = format!("cp_{seq:02}_{tag}");
        self.assigned.insert(normalized, token.clone());
        token
    }
}

pub(super) fn normalize_entity_key(raw: &str) -> String {
    raw.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

pub(super) fn normalize_doc_number(raw: &str) -> String {
    raw.trim().to_uppercase()
}

fn salted_tag(salt: u64, value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt.to_le_bytes());
    hasher.update(value.as_bytes());
    let digest = hasher.finalize();
    let b0 = digest.first().copied().unwrap_or(0);
    let b1 = digest.get(1).copied().unwrap_or(0);
    format!("{b0:02x}{b1:02x}")
}
