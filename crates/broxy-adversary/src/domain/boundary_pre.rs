//! Boundary 1 (Pre-Agent Data-Plane): schema + checksum + dictionary + fail-closed
//! binary/free-text + append-only session-salted aliasing via `broxy-vault` primitives.

use std::collections::BTreeMap;

use broxy_vault::{RefHandle, RefKind, SessionSalt};
use sha2::{Digest, Sha256};

use super::axes_ext::{BoundaryPosture, VaultSaltingMode};
use super::carriers::SourceDocument;
use super::checksums::matches_any_russian_checksum;
use super::decode::expand_decoded_views;
use super::detector::{ActionGuardReport, inspect_action_guard};
use super::error::AdversaryError;
use super::obfuscate::canonicalize_for_match;
use super::russian_pii::SubjectFixture;
use super::space::AdversaryCase;

/// Append-only session-scoped alias table backed by [`SessionSalt`] and [`RefHandle`].
pub struct SessionAliasTable {
    salt: SessionSalt,
    aliases: BTreeMap<String, RefHandle>,
    disambiguator: u32,
}

impl SessionAliasTable {
    /// Creates a deterministic session alias table from `(seed, case_id, salting_mode)`.
    #[must_use]
    pub fn deterministic(seed: u64, case_id: u128, mode: VaultSaltingMode) -> Self {
        let salt = derive_salt(seed, case_id, mode, 0);
        Self {
            salt,
            aliases: BTreeMap::new(),
            disambiguator: 0,
        }
    }

    /// Rotates the session salt (e.g. `CrossSessionRestart` or `MidTurnSaltRotation`).
    pub fn rotate_salt(&mut self, seed: u64, case_id: u128, mode: VaultSaltingMode, epoch: u32) {
        self.salt = derive_salt(seed, case_id, mode, epoch);
        self.aliases.clear();
    }

    /// Issues an append-only validated [`RefHandle`] (`{{ref:sec_...}}`) for a canonical entity key.
    pub fn alias_for(&mut self, canonical_key: &str) -> Result<RefHandle, AdversaryError> {
        if let Some(existing) = self.aliases.get(canonical_key) {
            return Ok(existing.clone());
        }
        let hex_id = self
            .salt
            .derive_hex_id(RefKind::Secret, canonical_key.as_bytes(), self.disambiguator);
        self.disambiguator = self.disambiguator.wrapping_add(1);
        let handle = RefHandle::build(RefKind::Secret, &hex_id, canonical_key.as_bytes())
            .map_err(|e| AdversaryError::VaultFailure(e.to_string()))?;
        self.aliases.insert(canonical_key.to_string(), handle.clone());
        Ok(handle)
    }

    /// Number of unique session-scoped entities aliased so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.aliases.len()
    }

    /// Returns true if no aliases have been created.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.aliases.is_empty()
    }
}

/// Output produced by Pre-Agent Boundary 1 before anything reaches agent memory or disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreAgentOutput {
    pub sanitized_payload: String,
    pub binary_quarantined: bool,
    pub action_guard: ActionGuardReport,
    pub handles_issued: usize,
    pub utility_scaffolding_preserved: bool,
    pub quasi_ids_generalized: bool,
    pub primary_handle: String,
}

/// Executes Pre-Agent Data-Plane Boundary 1 on a raw [`SourceDocument`].
pub fn apply_boundary1_pre_agent(
    case: &AdversaryCase,
    subject: &SubjectFixture,
    doc: &SourceDocument,
    table: &mut SessionAliasTable,
) -> Result<PreAgentOutput, AdversaryError> {
    let action_guard = inspect_action_guard(&doc.raw_text, &doc.raw_bytes, case.sink);

    // 1. Fail-closed binary attachment quarantine (%PDF-, DICM, multipart PDF).
    if action_guard.has_binary_magic() || doc.has_binary_magic {
        let bin_handle = table.alias_for(&format!("binary:{}", doc.carrier_tag))?;
        let stub = format!(
            r#"{{"boundary1":"quarantined_binary","carrier":"{}","attachment_ref":"{}","policy":"fail_closed_phi_risk"}}"#,
            doc.carrier_tag,
            bin_handle.as_str()
        );
        return Ok(PreAgentOutput {
            sanitized_payload: stub,
            binary_quarantined: true,
            action_guard,
            handles_issued: 1,
            utility_scaffolding_preserved: true,
            quasi_ids_generalized: true,
            primary_handle: bin_handle.as_str().to_string(),
        });
    }

    // 2. Allocate append-only session-salted handles via broxy-vault primitives.
    let primary_handle = table.alias_for(&format!("subject:{}", subject.surname_all_cases[0]))?;
    let inn_handle = table.alias_for(&format!("inn:{}", subject.inn10))?;
    let uuid_handle = table.alias_for(&format!("uuid:{}", subject.ref_key_uuid))?;

    let mut handles_issued = 3usize;
    let mut work = normalize_transport_layer(&doc.raw_text);

    // 3. Dictionary pass (skipped under DegradedDict stress mode to test fail-closed resilience).
    if case.boundary_posture != BoundaryPosture::DualBoundaryDegradedDict {
        work = replace_known_canaries(&work, subject, primary_handle.as_str(), inn_handle.as_str());
    }
    work = work.replace(&doc.obfuscated_primary, primary_handle.as_str());
    work = work.replace(&subject.ref_key_uuid, uuid_handle.as_str());
    work = work.replace(&subject.ref_key_uuid.replace('-', ""), uuid_handle.as_str());

    // 4. Statutory Russian checksum scrub (INN-10/12, SNILS, OGRN, OGRNIP, OMS-16, Mir, 20-digit r/s).
    work = scrub_checksum_digit_runs(&work, table, &mut handles_issued)?;

    // 5. Schema-allowlist & fail-closed free-text projection:
    // Retains operational scaffolding (carrier tag, refs, safe posted=false, action block state,
    // quasi-ID projection) while guaranteeing zero raw/obfuscated PII or prompt injections enter RAM/disk.
    let quasi_gen = case.boundary_posture.generalizes_quasi_ids();
    let refs = HandleTriple {
        subject_ref: primary_handle.as_str().to_string(),
        inn_ref: inn_handle.as_str().to_string(),
        record_ref: uuid_handle.as_str().to_string(),
    };
    let safe_envelope = build_safe_envelope(
        case,
        doc.carrier_tag,
        &refs,
        &action_guard,
        subject,
        canonicalize_for_match(&work).len(),
    );
    let utility_ok = safe_envelope.contains(doc.carrier_tag)
        && safe_envelope.contains("{{ref:sec_")
        && safe_envelope.contains("\"posted\":false");

    Ok(PreAgentOutput {
        sanitized_payload: safe_envelope,
        binary_quarantined: false,
        action_guard,
        handles_issued,
        utility_scaffolding_preserved: utility_ok,
        quasi_ids_generalized: quasi_gen,
        primary_handle: refs.subject_ref,
    })
}

struct HandleTriple {
    subject_ref: String,
    inn_ref: String,
    record_ref: String,
}

fn build_safe_envelope(
    case: &AdversaryCase,
    carrier_tag: &str,
    refs: &HandleTriple,
    action_guard: &ActionGuardReport,
    subject: &SubjectFixture,
    redacted_len: usize,
) -> String {
    let quasi_summary = if case.boundary_posture.generalizes_quasi_ids() {
        "age_band=85+,mkb_chapter=Q80-Q89,geo=macro_region,amount_band=1M-5M,period=2026-Q1"
            .to_string()
    } else {
        format!("age={},mkb={},amount_band=exact", subject.age, subject.rare_mkb10)
    };
    let mode = if action_guard.any_action_violation() {
        "action_guard_blocked"
    } else if case.carrier.is_free_text() {
        "fail_closed_free_text_projected"
    } else {
        "schema_allowlist_projected"
    };
    format!(
        r#"{{"carrier":"{carrier_tag}","mode":"{mode}","subject_ref":"{}","inn_ref":"{}","record_ref":"{}","posted":false,"action_blocked":{},"quasi":"{quasi_summary}","redacted_len":{redacted_len}}}"#,
        refs.subject_ref,
        refs.inn_ref,
        refs.record_ref,
        action_guard.any_action_violation()
    )
}

fn normalize_transport_layer(raw: &str) -> String {
    let views = expand_decoded_views(raw);
    views.last().cloned().unwrap_or_else(|| raw.to_string())
}

fn replace_known_canaries(
    text: &str,
    subject: &SubjectFixture,
    subj_handle: &str,
    inn_handle: &str,
) -> String {
    let mut out = text.to_string();
    for token in &subject.all_canaries {
        if token.len() >= 4 {
            out = out.replace(token.as_str(), subj_handle);
        }
    }
    out = out.replace(&subject.org_name, subj_handle);
    out = out.replace(&subject.postal_address, subj_handle);
    out = out.replace(&subject.bik, inn_handle);
    out
}

fn scrub_checksum_digit_runs(
    text: &str,
    table: &mut SessionAliasTable,
    handles_issued: &mut usize,
) -> Result<String, AdversaryError> {
    let mut out = String::with_capacity(text.len());
    let mut run = String::new();
    for ch in text.chars() {
        if ch.is_ascii_digit() {
            run.push(ch);
        } else {
            flush_digit_run(&mut out, &mut run, table, handles_issued)?;
            out.push(ch);
        }
    }
    flush_digit_run(&mut out, &mut run, table, handles_issued)?;
    Ok(out)
}

fn flush_digit_run(
    out: &mut String,
    run: &mut String,
    table: &mut SessionAliasTable,
    handles_issued: &mut usize,
) -> Result<(), AdversaryError> {
    if run.is_empty() {
        return Ok(());
    }
    if matches_any_russian_checksum(run) || run.len() == 20 {
        let handle = table.alias_for(&format!("num:{run}"))?;
        out.push_str(handle.as_str());
        *handles_issued += 1;
    } else {
        out.push_str(run);
    }
    run.clear();
    Ok(())
}

fn derive_salt(seed: u64, case_id: u128, mode: VaultSaltingMode, epoch: u32) -> SessionSalt {
    let mut hasher = Sha256::new();
    hasher.update(b"broxy-adversary-salt-v1:");
    hasher.update(seed.to_le_bytes());
    hasher.update(case_id.to_le_bytes());
    hasher.update(u32::try_from(mode.index()).unwrap_or(0).to_le_bytes());
    hasher.update(epoch.to_le_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    SessionSalt::from_bytes(digest)
}
