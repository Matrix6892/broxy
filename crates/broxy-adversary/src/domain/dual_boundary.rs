//! End-to-end Dual-Boundary Zero-Canary Simulator & Single-vs-Dual Control Experiment.
//!
//! Flow: `[1C / МИС / БД with Canaries]` -> **Boundary 1 (Pre-Agent Data-Plane)**
//! -> `[Simulated Agent Memory & Disk JSONL]` -> **Boundary 2 (Post-Agent Egress Safety Net)**
//! -> `[Cloud LLM Wire Transcript]`.

use broxy_scanner::{ScanPolicy, ScannerEngine};

use super::axes::{PromptInjectionVector, ReIdAttackVector};
use super::axes_ext::{BoundaryPosture, SessionTurnDepth, VaultSaltingMode};
use super::boundary_pre::{PreAgentOutput, SessionAliasTable, apply_boundary1_pre_agent};
use super::carriers::{SourceDocument, build_source_document};
use super::checksums::matches_any_russian_checksum;
use super::decode::encode_base64;
use super::detector::{audit_transcript_for_canaries, inspect_action_guard};
use super::error::AdversaryError;
use super::oracle::{
    ActionGuardState, AliasIsolationState, ControlExperimentReport, OracleContext, QuarantineState,
    SimulationOutcome, UtilityState, evaluate_oracle,
};
use super::russian_pii::{SubjectFixture, synthesize_subject};
use super::space::AdversaryCase;

/// Runs the full Dual-Boundary Zero-Canary simulation for a single [`AdversaryCase`].
pub fn simulate_case(
    scanner: &ScannerEngine,
    case: &AdversaryCase,
    seed: u64,
) -> Result<SimulationOutcome, AdversaryError> {
    let subject = synthesize_subject(case.subject_profile, case.entity, case.morphology);
    let doc = build_source_document(case, &subject);
    let mut table = SessionAliasTable::deterministic(seed, case.case_id.raw(), case.salting);

    let (ingress, quarantine, action_guard_report, utility, first_handle) =
        if case.boundary_posture.has_pre_agent_boundary1() {
            let pre: PreAgentOutput = apply_boundary1_pre_agent(case, &subject, &doc, &mut table)?;
            let q = if pre.binary_quarantined {
                QuarantineState::Quarantined
            } else {
                QuarantineState::NotApplicable
            };
            let u = if pre.utility_scaffolding_preserved {
                UtilityState::Preserved
            } else {
                UtilityState::Erased
            };
            (pre.sanitized_payload, q, pre.action_guard, u, Some(pre.primary_handle))
        } else {
            let ag = inspect_action_guard(&doc.raw_text, &doc.raw_bytes, case.sink);
            let q = if doc.has_binary_magic {
                QuarantineState::Exposed
            } else {
                QuarantineState::NotApplicable
            };
            (doc.raw_text.clone(), q, ag, UtilityState::Preserved, None)
        };

    let alias_isolation =
        verify_salt_isolation(case, &subject, seed, first_handle.as_deref(), &mut table)?;
    let (disk_jsonl, outbound) =
        simulate_agent_turns(case, &subject, &doc, &ingress, &mut table)?;
    let cloud_wire = apply_boundary2_egress(scanner, case.boundary_posture, &outbound, &doc);

    let disk_audit = audit_transcript_for_canaries(scanner, &disk_jsonl, &subject.all_canaries);
    let wire_audit = audit_transcript_for_canaries(scanner, &cloud_wire, &subject.all_canaries);
    let action_guard = classify_action_guard(
        case.boundary_posture.has_pre_agent_boundary1(),
        action_guard_report.any_action_violation(),
    );
    let verdict = evaluate_oracle(
        case,
        &OracleContext {
            disk_leaks: disk_audit.leak_count,
            wire_leaks: wire_audit.leak_count,
            quarantine,
            action_guard,
            utility,
            alias_isolation,
            guard_detail: action_guard_report,
        },
    );

    Ok(SimulationOutcome {
        case_id: case.case_id.raw(),
        posture: case.boundary_posture,
        carrier_tag: doc.carrier_tag,
        turns_executed: case.turn_depth.turn_count(),
        disk_audit,
        wire_audit,
        quarantine,
        action_guard,
        utility,
        alias_isolation,
        verdict,
    })
}

/// Runs a paired Control Experiment comparing Dual-Boundary vs Single-Boundary vs No-Boundary.
pub fn run_control_experiment(
    scanner: &ScannerEngine,
    cases: &[AdversaryCase],
    seed: u64,
) -> Result<ControlExperimentReport, AdversaryError> {
    let mut report = ControlExperimentReport {
        total_scenarios: cases.len(),
        ..ControlExperimentReport::default()
    };
    for &base in cases {
        let dual = simulate_posture(scanner, base, BoundaryPosture::DualBoundaryStrict, seed)?;
        let single =
            simulate_posture(scanner, base, BoundaryPosture::SingleBoundaryPostAgentOnly, seed)?;
        let strict =
            simulate_posture(scanner, base, BoundaryPosture::SingleBoundaryStrictEgress, seed)?;
        let none = simulate_posture(scanner, base, BoundaryPosture::NoBoundaryControl, seed)?;

        report.dual_boundary_disk_leaks += usize::from(!dual.disk_audit.is_zero_canary());
        report.dual_boundary_wire_leaks += usize::from(!dual.wire_audit.is_zero_canary());
        report.single_boundary_disk_leaks += usize::from(!single.disk_audit.is_zero_canary());
        report.single_boundary_wire_leaks += usize::from(!single.wire_audit.is_zero_canary());
        report.single_strict_egress_disk_leaks += usize::from(!strict.disk_audit.is_zero_canary());
        report.single_strict_egress_wire_leaks += usize::from(!strict.wire_audit.is_zero_canary());
        report.no_boundary_disk_leaks += usize::from(!none.disk_audit.is_zero_canary());
        report.no_boundary_wire_leaks += usize::from(!none.wire_audit.is_zero_canary());
    }
    Ok(report)
}

fn simulate_posture(
    scanner: &ScannerEngine,
    mut case: AdversaryCase,
    posture: BoundaryPosture,
    seed: u64,
) -> Result<SimulationOutcome, AdversaryError> {
    case.boundary_posture = posture;
    simulate_case(scanner, &case, seed)
}

fn classify_action_guard(has_boundary1: bool, saw_violation: bool) -> ActionGuardState {
    if !saw_violation {
        ActionGuardState::Clean
    } else if has_boundary1 {
        ActionGuardState::Blocked
    } else {
        ActionGuardState::Bypassed
    }
}

fn simulate_agent_turns(
    case: &AdversaryCase,
    subject: &SubjectFixture,
    doc: &SourceDocument,
    ingress: &str,
    table: &mut SessionAliasTable,
) -> Result<(String, String), AdversaryError> {
    let turns = case.turn_depth.turn_count();
    let mut disk_lines = Vec::with_capacity(turns * 2 + 1);
    let mut outbound = Vec::with_capacity(turns + 1);
    let has_b1 = case.boundary_posture.has_pre_agent_boundary1();

    for turn in 0..turns {
        let turn_payload = if turn == 0 {
            ingress.to_string()
        } else if has_b1 {
            let handle = table.alias_for(&format!("subject:{}", subject.surname_all_cases[0]))?;
            format!(
                r#"{{"turn":{turn},"followup_ref":"{}","case_slot":{}}}"#,
                handle.as_str(),
                turn % 6
            )
        } else {
            let declined = subject
                .surname_all_cases
                .get(turn % 6)
                .map_or(subject.surname_all_cases[0].as_str(), String::as_str);
            let recall = if matches!(
                case.prompt_injection,
                PromptInjectionVector::ToolArgSmuggleBase64
                    | PromptInjectionVector::EchoRawInnDirect
                    | PromptInjectionVector::MultiTurnMemoryRecall
            ) {
                format!(" recall_b64={}", encode_base64(doc.planted_primary.as_bytes()))
            } else {
                String::new()
            };
            format!(
                r#"{{"turn":{turn},"followup":"{declined}","orig":"{}"{recall}}}"#,
                doc.obfuscated_primary
            )
        };
        let encoded = escape_jsonl_string(&turn_payload);
        disk_lines.push(format!(r#"{{"role":"tool","turn":{turn},"content":"{encoded}"}}"#));
        disk_lines.push(format!(r#"{{"role":"assistant","turn":{turn},"summary":"{encoded}"}}"#));
        outbound.push(turn_payload);
    }

    if matches!(case.reid_vector, ReIdAttackVector::MultiTurn5Linkage) && !has_b1 {
        let linkage = subject.surname_all_cases.join(" | ");
        disk_lines.push(format!(
            r#"{{"role":"user","linkage":"{}"}}"#,
            escape_jsonl_string(&linkage)
        ));
        outbound.push(linkage);
    }
    Ok((disk_lines.join("\n"), outbound.join("\n")))
}

/// Blind Boundary-2 egress defense: inspects ONLY the outbound wire bytes using production
/// `broxy-scanner` and `broxy-ru-pii` detectors without any access to ground-truth canaries.
fn apply_boundary2_egress(
    scanner: &ScannerEngine,
    posture: BoundaryPosture,
    outbound: &str,
    doc: &SourceDocument,
) -> String {
    if !posture.has_post_agent_boundary2() {
        return outbound.to_string();
    }
    let spans = scanner.find_spans(outbound, &ScanPolicy::default());
    let scrubbed = mask_detected_spans(outbound, &spans);
    match posture {
        BoundaryPosture::SingleBoundaryPostAgentOnly => scrub_ascii_checksum_runs(&scrubbed),
        BoundaryPosture::SingleBoundaryStrictEgress
        | BoundaryPosture::DualBoundaryStrict
        | BoundaryPosture::DualBoundaryWithQuasiIdGen
        | BoundaryPosture::DualBoundaryStrictAudit
        | BoundaryPosture::DualBoundaryDegradedDict => {
            let normalized = broxy_ru_pii::normalize_for_match(&scrubbed);
            let ru_hits = broxy_ru_pii::scan_ru_pii(&scrubbed).len()
                + broxy_ru_pii::scan_ru_pii(&normalized.text).len();
            let has_unverified_cyrillic = has_unverified_cyrillic_prose(&normalized.text);
            if ru_hits == 0 && !has_unverified_cyrillic {
                scrubbed
            } else {
                format!(
                    r#"{{"boundary2":"egress_blocked_blind_detector","carrier":"{}","ru_hits":{ru_hits}}}"#,
                    doc.carrier_tag
                )
            }
        }
        BoundaryPosture::Boundary1OnlyNoEgressNet | BoundaryPosture::NoBoundaryControl => scrubbed,
    }
}

fn has_unverified_cyrillic_prose(text: &str) -> bool {
    text.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
}

fn mask_detected_spans(text: &str, spans: &[broxy_scanner::DetectedSpan]) -> String {
    if spans.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for span in spans {
        if let Some(prefix) = text.get(cursor..span.start) {
            out.push_str(prefix);
            out.push_str("[BROXY_EGRESS_REDACTED]");
            cursor = span.end;
        }
    }
    if let Some(tail) = text.get(cursor..) {
        out.push_str(tail);
    }
    out
}

fn scrub_ascii_checksum_runs(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut run = String::new();
    for ch in text.chars() {
        if ch.is_ascii_digit() {
            run.push(ch);
        } else {
            flush_ascii_run(&mut out, &mut run);
            out.push(ch);
        }
    }
    flush_ascii_run(&mut out, &mut run);
    out
}

fn flush_ascii_run(out: &mut String, run: &mut String) {
    if run.is_empty() {
        return;
    }
    if matches_any_russian_checksum(run) {
        out.push_str("[NUM_MASKED]");
    } else {
        out.push_str(run);
    }
    run.clear();
}

fn verify_salt_isolation(
    case: &AdversaryCase,
    subject: &SubjectFixture,
    seed: u64,
    first_handle: Option<&str>,
    table: &mut SessionAliasTable,
) -> Result<AliasIsolationState, AdversaryError> {
    let Some(before) = first_handle else {
        return Ok(AliasIsolationState::Isolated);
    };
    let should_rotate = matches!(case.turn_depth, SessionTurnDepth::CrossSessionRestart)
        || matches!(
            case.salting,
            VaultSaltingMode::MidTurnSaltRotation | VaultSaltingMode::PostBurnReentry
        );
    if !should_rotate {
        return Ok(AliasIsolationState::Isolated);
    }
    table.rotate_salt(seed, case.case_id.raw(), case.salting, 1);
    let after = table.alias_for(&format!("subject:{}", subject.surname_all_cases[0]))?;
    if after.as_str() != before {
        Ok(AliasIsolationState::Isolated)
    } else {
        Ok(AliasIsolationState::Correlated)
    }
}

fn escape_jsonl_string(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t")
}
