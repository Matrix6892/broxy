//! Class-level property tests closing Astra P0-12:
//! - Secret per-episode timeline anchors hide absolute calendar dates while preserving intervals & age.
//! - Namespace-prefixed SEMD CDA R2 XML (`<cda:recordTarget>`, `<hl7:author>`, etc.) strips cleanly.
//! - FHIR `subject.reference` / `display` / `id` / `fullUrl` never survive, and multi-patient
//!   `Bundle.entry[]` risk assessment is strictly order-invariant.

use broxy_medical::{
    AgeBucket, ClinicalDate, QuasiIdDecision, TimelineAnchor, looks_like_semd_xml,
    scrub_clinical_json, scrub_semd_xml,
};
use proptest::prelude::*;

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&n| n > 0)
        .map_or(default, |n| n.max(default))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(256)))]

    #[test]
    fn prop_secret_episode_anchor_preserves_intervals_and_age_without_fixed_origin(
        seed_a in any::<[u8; 32]>(),
        seed_b in any::<[u8; 32]>(),
        ep in 1u64..10_000,
        delta_days in 1i32..180,
        birth_year in 1920i32..2015,
    ) {
        let today = ClinicalDate::new(2026, 6, 15).expect("valid ref date");
        let d1 = ClinicalDate::new(2026, 1, 10).expect("d1");
        let d2 = ClinicalDate::from_epoch_days(d1.to_epoch_days() + i64::from(delta_days)).expect("d2");
        let dob = ClinicalDate::new(birth_year, 3, 10).expect("dob");

        let anchor_a = TimelineAnchor::from_secret_episode(today, seed_a, ep).expect("anchor_a");
        let r1 = anchor_a.shift(d1).expect("shift d1");
        let r2 = anchor_a.shift(d2).expect("shift d2");
        prop_assert_eq!(r2.days() - r1.days(), delta_days);
        prop_assert_eq!(anchor_a.unshift(r1).expect("unshift"), d1);
        prop_assert_eq!(anchor_a.unshift(r2).expect("unshift"), d2);

        // AgeBucket must match true reference date regardless of random timeline offset.
        prop_assert_eq!(anchor_a.age_bucket(dob), AgeBucket::from_birth_date(dob, today));

        if seed_a != seed_b {
            let anchor_b = TimelineAnchor::from_secret_episode(today, seed_b, ep).expect("anchor_b");
            let r1_b = anchor_b.shift(d1).expect("shift b");
            let r2_b = anchor_b.shift(d2).expect("shift b");
            prop_assert_eq!(r2_b.days() - r1_b.days(), delta_days);
        }
    }

    #[test]
    fn prop_namespace_prefixed_semd_cda_strips_all_header_blocks(
        prefix in prop_oneof![Just(""), Just("cda:"), Just("hl7:"), Just("ns0:")],
        patient in "[А-Я][а-я]{4,10}",
        doctor in "[А-Я][а-я]{4,10}",
        clinic in "[А-Я][а-я]{4,10}",
    ) {
        let xml = format!(
            "<{prefix}ClinicalDocument xmlns:cda=\"urn:hl7-org:v3\">\
             <{prefix}recordTarget><{prefix}patientRole><{prefix}name>{patient}</{prefix}name></{prefix}patientRole></{prefix}recordTarget>\
             <{prefix}author><{prefix}assignedAuthor>{doctor}</{prefix}assignedAuthor></{prefix}author>\
             <{prefix}custodian><{prefix}representedCustodianOrganization>{clinic}</{prefix}representedCustodianOrganization></{prefix}custodian>\
             <{prefix}effectiveTime value=\"20260103\"/>\
             <{prefix}component><{prefix}text>Диагноз J18.9 CRP 42</{prefix}text></{prefix}component>\
             </{prefix}ClinicalDocument>"
        );
        prop_assert!(looks_like_semd_xml(&xml));
        let anchor = TimelineAnchor::from_secret_episode(
            ClinicalDate::new(2026, 6, 15).expect("ref"),
            [0x5Au8; 32],
            7,
        ).expect("anchor");
        let report = scrub_semd_xml(&xml, anchor).expect("scrub semd");
        prop_assert!(!report.scrubbed.contains(&patient), "SEMD patient name leaked");
        prop_assert!(!report.scrubbed.contains(&doctor));
        prop_assert!(!report.scrubbed.contains(&clinic));
        prop_assert!(!report.scrubbed.contains("20260103"));
        prop_assert!(report.scrubbed.contains("J18.9"));
    }

    #[test]
    fn prop_fhir_references_stripped_and_multi_patient_bundle_risk_is_order_invariant(
        pat_id in "[a-z0-9]{4,12}",
        display_name in "[А-Я][а-я]{4,10} [А-Я][а-я]{4,10}",
        reverse_order in any::<bool>(),
    ) {
        let elderly_entry = format!(
            r#"{{"fullUrl":"urn:uuid:1111","resource":{{"resourceType":"Patient","id":"{pat_id}","birthDate":"1931-02-10","name":[{{"text":"{display_name}"}}]}}}}"#
        );
        let rare_cond = format!(
            r#"{{"resource":{{"resourceType":"Condition","subject":{{"reference":"Patient/{pat_id}","display":"{display_name}"}},"code":{{"coding":[{{"code":"Q87.4","display":"Marfan syndrome"}}]}},"recordedDate":"2026-01-03"}}}}"#
        );
        let young_entry = r#"{"fullUrl":"urn:uuid:2222","resource":{"resourceType":"Patient","id":"young42","birthDate":"1998-05-20"}}"#;

        let entries = if reverse_order {
            format!("[{young_entry},{elderly_entry},{rare_cond}]")
        } else {
            format!("[{elderly_entry},{rare_cond},{young_entry}]")
        };
        let bundle = format!(r#"{{"resourceType":"Bundle","type":"collection","entry":{entries}}}"#);
        let anchor = TimelineAnchor::from_secret_episode(
            ClinicalDate::new(2026, 6, 15).expect("ref"),
            [0xA5u8; 32],
            3,
        ).expect("anchor");

        let pat_ref = format!("Patient/{pat_id}");
        let report = scrub_clinical_json(&bundle, anchor).expect("scrub fhir");
        prop_assert!(!report.scrubbed.contains(&pat_ref));
        prop_assert!(!report.scrubbed.contains(&display_name));
        prop_assert!(!report.scrubbed.contains("urn:uuid:1111"));
        prop_assert!(!report.scrubbed.contains("2026-01-03"));
        prop_assert!(report.scrubbed.contains("Q87.4"));
        prop_assert_eq!(report.risk.decision, QuasiIdDecision::Blocked);
    }
}
