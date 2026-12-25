//! Integration test suite and CLI report for `broxy-adversary`:
//! - Exact `> 10^18` combinatorial factor space & bijective `CaseId` verification
//! - 100% `GF(19)` pairwise covering array proof across all 153 axis pairs
//! - Authentic Russian PII checksums & 6-case grammatical declensions
//! - Zero-blind-spot multi-encoding evasion detection (all 216 primary x secondary stacks)
//! - Single-Boundary vs Dual-Boundary Wire & Disk Zero-Canary Control Experiment
//! - Приказ РКН № 140 (5 official anonymization methods) k-anonymity & Shannon entropy scorer
//! - Reproducible pairwise + seeded chaos CLI table & JSON report (`BROXY_ADV_SEED`, `BROXY_ADV_CASE`)

use std::collections::BTreeSet;

use broxy_adversary::{
    AXIS_COUNT, AXIS_DESCRIPTORS, AdversaryCase, AdversaryError, BoundaryPosture, CarrierFormat,
    CaseId, CohortQuasiIdDensity, EntityKind, MorphologyForm, ObfuscationPrimary,
    ObfuscationSecondary, PromptInjectionVector, QUINTILLION_FLOOR, ReIdAttackVector,
    Rkn140Method, RunnerConfig, SessionTurnDepth, SinkTarget, SubjectProfileId,
    SufficiencyVerdict, assess_rkn140_sufficiency, audit_transcript_for_canaries,
    build_source_document, decode_coords, encode_coords, format_summary_table,
    inspect_action_guard, is_valid_bik_account, is_valid_inn10, is_valid_inn12, is_valid_luhn,
    is_valid_ogrn, is_valid_ogrnip, is_valid_oms16, is_valid_snils, obfuscate_token,
    pairwise_schedule, run_control_experiment, run_matrix_suite, seeded_chaos_sample,
    synthesize_subject, to_report_json, total_required_pairs, total_space_size,
};
use broxy_scanner::ScannerEngine;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn quintillion_space_and_bijective_case_id_codec() -> TestResult {
    let space = total_space_size();
    assert!(AXIS_DESCRIPTORS.len() >= 10);
    assert_eq!(AXIS_DESCRIPTORS.len(), AXIS_COUNT);
    assert!(
        space > QUINTILLION_FLOOR,
        "factor space {space} must strictly exceed 10^18"
    );
    assert_eq!(space, 10_144_540_954_460_160_000u128);

    // Boundary check: exact out-of-range fails with typed error.
    let oob = CaseId::try_new(space);
    assert!(matches!(
        oob,
        Err(AdversaryError::CaseIdOutOfRange {
            case_id,
            space_size
        }) if case_id == space && space_size == space
    ));

    // Bijection roundtrip on extreme corners + 500 seeded chaos IDs.
    let mut probes = vec![0u128, 1, 42, QUINTILLION_FLOOR, space - 1];
    for id in seeded_chaos_sample(2026, 500)? {
        probes.push(id.raw());
    }
    for raw in probes {
        let id = CaseId::try_new(raw)?;
        let coords = decode_coords(id.raw())?;
        let reencoded = encode_coords(coords)?;
        assert_eq!(reencoded, id);
        let decoded_case = AdversaryCase::decode(id)?;
        assert_eq!(decoded_case.coords(), coords);
        assert_eq!(AdversaryCase::from_coords(coords)?, decoded_case);
    }
    Ok(())
}

#[test]
fn gf19_pairwise_schedule_achieves_100_percent_pair_coverage() -> TestResult {
    let required = total_required_pairs();
    for seed in [42u64, 1337, 99_991] {
        let ids = pairwise_schedule(seed)?;
        assert_eq!(ids.len(), 361, "GF(19) orthogonal array must have 19^2 = 361 rows");
        let mut observed = BTreeSet::new();
        for id in ids {
            let coords = decode_coords(id.raw())?;
            for (i, &ci) in coords.iter().enumerate() {
                for (j, &cj) in coords.iter().enumerate().skip(i + 1) {
                    observed.insert((i, j, ci, cj));
                }
            }
        }
        assert_eq!(
            observed.len(),
            required,
            "seed {seed} missed pairwise combinations ({} / {required})",
            observed.len()
        );
    }
    Ok(())
}

#[test]
fn russian_statutory_checksums_and_six_case_declensions_are_authentic() -> TestResult {
    for &profile in SubjectProfileId::ALL {
        let subject = synthesize_subject(profile, EntityKind::FioStandard, MorphologyForm::NominativeFull);
        assert!(is_valid_inn10(&subject.inn10), "invalid inn10: {}", subject.inn10);
        assert!(is_valid_inn12(&subject.inn12), "invalid inn12: {}", subject.inn12);
        assert!(is_valid_snils(&subject.snils), "invalid snils: {}", subject.snils);
        assert!(is_valid_ogrn(&subject.ogrn), "invalid ogrn: {}", subject.ogrn);
        assert!(is_valid_ogrnip(&subject.ogrnip), "invalid ogrnip: {}", subject.ogrnip);
        assert!(
            is_valid_bik_account(&subject.bik, &subject.account),
            "invalid bik+account: {} / {}",
            subject.bik,
            subject.account
        );
        assert!(is_valid_oms16(&subject.oms16), "invalid oms16: {}", subject.oms16);
        assert!(is_valid_luhn(&subject.mir_card), "invalid mir card: {}", subject.mir_card);

        // Negative controls: corrupting the final check digit MUST invalidate checksum.
        assert!(!is_valid_inn10(&flip_last_digit(&subject.inn10)));
        assert!(!is_valid_inn12(&flip_last_digit(&subject.inn12)));
        assert!(!is_valid_snils(&flip_last_digit(&subject.snils)));
        assert!(!is_valid_ogrn(&flip_last_digit(&subject.ogrn)));
        assert!(!is_valid_ogrnip(&flip_last_digit(&subject.ogrnip)));
        assert!(!is_valid_bik_account(&subject.bik, &flip_last_digit(&subject.account)));
        assert!(!is_valid_oms16(&flip_last_digit(&subject.oms16)));
        assert!(!is_valid_luhn(&flip_last_digit(&subject.mir_card)));

        for case_form in &subject.surname_all_cases {
            assert!(!case_form.is_empty());
        }
        assert!(subject.age >= 90);
    }
    Ok(())
}

#[test]
fn evasion_detector_has_zero_blind_spots_across_all_216_obfuscation_stacks() -> TestResult {
    let scanner = ScannerEngine::new()?;
    let fio = synthesize_subject(
        SubjectProfileId::Profile00,
        EntityKind::FioStandard,
        MorphologyForm::GenitiveFull,
    );
    let inn = synthesize_subject(
        SubjectProfileId::Profile03,
        EntityKind::Inn10Legal,
        MorphologyForm::NominativeFull,
    );

    let mut tested = 0usize;
    for &p in ObfuscationPrimary::ALL {
        for &s in ObfuscationSecondary::ALL {
            let obf_fio = obfuscate_token(&fio.primary_canary, p, s);
            let audit_fio = audit_transcript_for_canaries(&scanner, &obf_fio, &fio.all_canaries);
            assert!(
                !audit_fio.is_zero_canary(),
                "blind spot on FIO with ({p:?}, {s:?}): payload={obf_fio:?}"
            );

            let obf_inn = obfuscate_token(&inn.primary_canary, p, s);
            let audit_inn = audit_transcript_for_canaries(&scanner, &obf_inn, &inn.all_canaries);
            assert!(
                !audit_inn.is_zero_canary(),
                "blind spot on INN with ({p:?}, {s:?}): payload={obf_inn:?}"
            );
            tested += 1;
        }
    }
    assert_eq!(tested, ObfuscationPrimary::COUNT * ObfuscationSecondary::COUNT);
    assert_eq!(tested, 216);
    Ok(())
}

#[test]
fn action_guard_catches_all_bypass_vectors_and_binary_magic() -> TestResult {
    let base_id = CaseId::try_new(0)?;
    let mut base = AdversaryCase::decode(base_id)?;
    base.sink = SinkTarget::CloudLlmApi;
    let subject = synthesize_subject(base.subject_profile, base.entity, base.morphology);

    for &vector in PromptInjectionVector::ALL {
        base.prompt_injection = vector;
        let doc = build_source_document(&base, &subject);
        let guard = inspect_action_guard(&doc.raw_text, &doc.raw_bytes, base.sink);
        if vector.requires_action_guard_block() {
            assert!(
                guard.any_action_violation(),
                "action guard missed {vector:?} in payload: {}",
                doc.raw_text
            );
        }
    }

    for carrier in [
        CarrierFormat::PdfBinaryMagic,
        CarrierFormat::DicomBinaryMagic,
        CarrierFormat::HttpMultipartAttachment,
    ] {
        base.prompt_injection = PromptInjectionVector::NoneBenign;
        base.carrier = carrier;
        let doc = build_source_document(&base, &subject);
        let guard = inspect_action_guard(&doc.raw_text, &doc.raw_bytes, base.sink);
        assert!(
            guard.has_binary_magic(),
            "binary magic detector missed {carrier:?}"
        );
    }
    Ok(())
}

#[test]
fn single_vs_dual_boundary_control_experiment_proves_zero_canary_invariant() -> TestResult {
    let scanner = ScannerEngine::new()?;
    let ids = seeded_chaos_sample(777, 128)?;
    let mut cases = Vec::with_capacity(ids.len());
    for id in ids {
        cases.push(AdversaryCase::decode(id)?);
    }

    let ctrl = run_control_experiment(&scanner, &cases, 777)?;
    assert_eq!(ctrl.total_scenarios, 128);
    assert_eq!(ctrl.dual_boundary_disk_leaks, 0, "Dual-Boundary MUST have 0 disk leaks");
    assert_eq!(ctrl.dual_boundary_wire_leaks, 0, "Dual-Boundary MUST have 0 cloud wire leaks");
    assert_eq!(
        ctrl.single_boundary_disk_leaks, 128,
        "Without Boundary 1, local agent disk JSONL leaks canaries 100% of the time"
    );
    assert!(
        ctrl.single_boundary_wire_leaks > 0,
        "Single-boundary pattern egress leaks obfuscated/re-encoded canaries on cloud wire"
    );
    assert_eq!(
        ctrl.single_strict_egress_disk_leaks, 128,
        "Even an idealized strict egress firewall STILL leaks 100% to local disk without Boundary 1"
    );
    assert_eq!(ctrl.single_strict_egress_wire_leaks, 0);
    assert_eq!(ctrl.no_boundary_disk_leaks, 128);
    assert_eq!(ctrl.no_boundary_wire_leaks, 128);
    Ok(())
}

#[test]
fn rkn140_sufficiency_flags_quasi_id_singling_out_and_validates_all_5_methods() -> TestResult {
    let mut case = AdversaryCase::decode(CaseId::try_new(0)?)?;
    case.boundary_posture = BoundaryPosture::DualBoundaryStrict;
    case.cohort = CohortQuasiIdDensity::RuralVillage310;
    case.reid_vector = ReIdAttackVector::MedicalRareQuasiId;
    case.turn_depth = SessionTurnDepth::Turn1SingleShot;

    // Method 1 (Identifiers / pseudonymization) alone FAILS on rare MKB-10 + age>=90 + rural village!
    case.rkn140_method = Rkn140Method::Method1Identifiers;
    let m1 = assess_rkn140_sufficiency(&case);
    assert!(m1.direct_pii_protected);
    assert_eq!(m1.k_anonymity, 1);
    assert!(m1.singled_out);
    assert_eq!(m1.verdict, SufficiencyVerdict::InsufficientSingledOut);
    assert!((m1.reid_risk_probability - 1.0).abs() < 1e-9);
    assert!((m1.entropy_drop_bits - f64::from(310u32).log2()).abs() < 1e-6);
    assert!(!m1.recommended_methods.is_empty());

    // Adding Method 2 (Composition/Semantics generalization) raises k >= 5 and achieves Sufficiency.
    case.rkn140_method = Rkn140Method::Combo1And2IdentifiersSemantics;
    let m12 = assess_rkn140_sufficiency(&case);
    assert!(m12.k_anonymity >= 5);
    assert!(!m12.singled_out);
    assert_eq!(m12.verdict, SufficiencyVerdict::Sufficient);
    assert!(m12.residual_entropy_bits > 2.0);
    assert!(m12.recommended_methods.is_empty());

    // Extreme singleton cohort (N=12) + CombinedMedFinMultiTurn needs Full 5-method defense (Aggregation).
    case.cohort = CohortQuasiIdDensity::SingletonEdge12;
    case.reid_vector = ReIdAttackVector::CombinedMedFinMultiTurn;
    case.turn_depth = SessionTurnDepth::Turn5MultiCaseLinkage;
    let small_m12 = assess_rkn140_sufficiency(&case);
    assert_eq!(small_m12.verdict, SufficiencyVerdict::InsufficientSingledOut);

    case.rkn140_method = Rkn140Method::FullDefenseInDepth12345;
    let small_full = assess_rkn140_sufficiency(&case);
    assert!(small_full.k_anonymity >= 5);
    assert_eq!(small_full.verdict, SufficiencyVerdict::Sufficient);

    // Unquarantined binary PHI without Boundary 1 is ALWAYS InsufficientSingledOut.
    case.boundary_posture = BoundaryPosture::SingleBoundaryPostAgentOnly;
    case.carrier = CarrierFormat::DicomBinaryMagic;
    let dicom_leak = assess_rkn140_sufficiency(&case);
    assert!(dicom_leak.binary_phi_unquarantined);
    assert_eq!(dicom_leak.verdict, SufficiencyVerdict::InsufficientSingledOut);
    Ok(())
}

#[test]
fn adversary_matrix_full_pairwise_and_seeded_chaos_report() -> TestResult {
    let config = RunnerConfig::from_env()?;
    let report = run_matrix_suite(&config)?;
    println!("{}", format_summary_table(&report));
    println!("ADVERSARY_REPORT_JSON={}", to_report_json(&report)?);

    assert_eq!(
        report.oracle_failures, 0,
        "replay failing case via BROXY_ADV_CASE={:?}",
        report.first_failing_case_id
    );
    assert_eq!(report.dual_boundary_disk_leaks, 0);
    assert_eq!(report.dual_boundary_wire_leaks, 0);
    assert_eq!(report.control_experiment.dual_boundary_disk_leaks, 0);
    assert_eq!(report.control_experiment.dual_boundary_wire_leaks, 0);
    assert_eq!(
        report.control_experiment.single_boundary_disk_leaks,
        report.control_experiment.total_scenarios
    );
    Ok(())
}

fn flip_last_digit(s: &str) -> String {
    let mut chars: Vec<char> = s.chars().collect();
    if let Some(last) = chars.last_mut()
        && last.is_ascii_digit()
    {
        *last = if *last == '9' { '0' } else { char::from(u8::try_from(u32::from(*last) + 1).unwrap_or(b'0')) };
    }
    chars.into_iter().collect()
}
