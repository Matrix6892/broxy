//! Synthetic Russian clinical corpus tests covering 1C:Medicine JSON, HL7 FHIR R4,
//! SEMD (CDA R2) XML, messy Russian anamnesis, Quasi-ID gating, and lab trajectory digests.

use broxy_medical::{
    AgeBucket, ClinicalDate, MedicalError, QuasiIdDecision, QuasiIdInput, TimelineAnchor,
    assess_quasi_id_risk, digest_from_json, is_rare_icd10, relink_markers, scrub_clinical_json,
    scrub_clinical_text, scrub_semd_xml,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn anchor_2026_02_03() -> Result<TimelineAnchor, MedicalError> {
    Ok(TimelineAnchor::new(ClinicalDate::new(2026, 2, 3)?))
}

#[test]
fn scrubs_1c_medicine_json_and_preserves_clinical_signals() -> TestResult {
    let raw = r#"{
        "Пациент": "Петров Алексей Сергеевич",
        "ДатаРождения": "1983-05-14",
        "ПолисОМС": "7754012345678901",
        "СНИЛС": "123-456-789 01",
        "Паспорт": "45 12 654321",
        "Телефон": "+7 (999) 123-45-67",
        "НомерИБ": "ИБ-2026-8841",
        "ЛечащийВрач": "Смирнова Елена Викторовна",
        "Организация": "ГБУЗ Городская больница № 42",
        "Отделение": "Пульмонология",
        "Палата": "312",
        "ДатаПоступления": "2026-02-03",
        "ДатаАнализа": "2026-02-05",
        "ДатаКТ": "2026-02-10",
        "ДиагнозМКБ10": "J18.9",
        "Сопутствующий": "I10",
        "Витальные": "АД 150/95, SpO2 94%, t 38.4°C, ЧСС 98",
        "Назначения": "Амоксициллин 500 мг 3 р/сут, CRP 84 mg/L ↑↑, Hb 98 g/L ↓"
    }"#;

    let report = scrub_clinical_json(raw, anchor_2026_02_03()?)?;

    assert_eq!(report.age, Some(AgeBucket::Years(42)));
    assert!(report.preservation.is_fully_preserved(), "missing: {:?}", report.preservation);
    assert!(report.scrubbed.contains("J18.9"));
    assert!(report.scrubbed.contains("I10"));
    assert!(report.scrubbed.contains("500 мг"));
    assert!(report.scrubbed.contains("150/95"));
    assert!(report.scrubbed.contains("SpO2 94%"));
    assert!(report.scrubbed.contains("CRP 84"));
    assert!(report.scrubbed.contains("Hb 98"));
    assert!(report.scrubbed.contains("\"T+0d\""));
    assert!(report.scrubbed.contains("\"T+2d\""));
    assert!(report.scrubbed.contains("\"T+7d\""));
    assert!(report.scrubbed.contains("\"42y\""));

    for forbidden in [
        "Петров",
        "7754012345678901",
        "123-456-789 01",
        "45 12 654321",
        "999",
        "ИБ-2026-8841",
        "Смирнова",
        "больница № 42",
        "Пульмонология",
        "312",
        "1983-05-14",
        "2026-02-03",
        "2026-02-05",
        "2026-02-10",
    ] {
        assert!(!report.scrubbed.contains(forbidden), "leaked `{forbidden}` in {}", report.scrubbed);
    }
    assert_eq!(report.risk.decision, QuasiIdDecision::Low);
    Ok(())
}

#[test]
fn scrubs_fhir_r4_bundle_and_blocks_elderly_rare_disease_combo() -> TestResult {
    let raw = r#"{
        "resourceType": "Bundle",
        "entry": [
            {
                "resource": {
                    "resourceType": "Patient",
                    "name": [{"family": "Сидорова", "given": ["Мария"]}],
                    "identifier": [{"system": "urn:oid:oms", "value": "9900112233445566"}],
                    "birthDate": "1931-01-15",
                    "address": [{"city": "п. Верхние Ключи"}],
                    "gender": "female"
                }
            },
            {
                "resource": {
                    "resourceType": "Condition",
                    "code": {"coding": [{"system": "ICD-10", "code": "E75.2"}]},
                    "onsetDateTime": "2026-01-20T09:00:00Z"
                }
            },
            {
                "resource": {
                    "resourceType": "Observation",
                    "code": {"coding": [{"code": "CRP", "display": "CRP"}]},
                    "effectiveDateTime": "2026-02-05T08:15:00+03:00",
                    "valueQuantity": {"value": 84, "unit": "mg/L"},
                    "referenceRange": [{"low": {"value": 0}, "high": {"value": 10}}]
                }
            }
        ]
    }"#;

    let report = scrub_clinical_json(raw, anchor_2026_02_03()?)?;

    assert_eq!(report.age, Some(AgeBucket::NinetyPlus));
    assert!(report.scrubbed.contains(">=90y"));
    assert!(report.scrubbed.contains("E75.2"));
    assert!(report.scrubbed.contains("T-14d"));
    assert!(report.scrubbed.contains("T+2d"));
    assert!(!report.scrubbed.contains("Сидорова"));
    assert!(!report.scrubbed.contains("9900112233445566"));
    assert!(!report.scrubbed.contains("Верхние Ключи"));
    assert!(!report.scrubbed.contains("1931-01-15"));
    // Rare ICD-10 (E75.2) + >=90y + small settlement must fail-closed to Blocked (Tier 1 only).
    assert_eq!(report.risk.decision, QuasiIdDecision::Blocked);
    Ok(())
}

#[test]
fn scrubs_semd_cda_xml_headers_while_preserving_body_and_shifting_times() -> TestResult {
    let xml = r#"<ClinicalDocument>
  <recordTarget>
    <patientRole>
      <id extension="123-456-789 01"/>
      <patient><name><family>Иванов</family><given>Иван</given></name><birthTime value="19830514"/></patient>
    </patientRole>
  </recordTarget>
  <author>
    <time value="20260205"/>
    <assignedAuthor><assignedPerson><name>Ковалёва Н.П.</name></assignedPerson></assignedAuthor>
  </author>
  <custodian>
    <assignedCustodian><representedCustodianOrganization><name>ГБУЗ Поликлиника №7</name></representedCustodianOrganization></assignedCustodian>
  </custodian>
  <legalAuthenticator>
    <assignedEntity><assignedPerson><name>Орлов В.С.</name></assignedPerson></assignedEntity>
  </legalAuthenticator>
  <component>
    <structuredBody>
      <section>
        <effectiveTime value="20260205103000+0300"/>
        <text>Диагноз: E11.9. Назначено: Метформин 1000 мг 2 р/сут. CRP 84 mg/L ↑↑, SpO2 97%.</text>
      </section>
    </structuredBody>
  </component>
</ClinicalDocument>"#;

    let report = scrub_semd_xml(xml, anchor_2026_02_03()?)?;

    assert!(report.preservation.is_fully_preserved(), "missing: {:?}", report.preservation);
    assert!(report.scrubbed.contains("effectiveTime value=\"T+2d\""));
    assert!(report.scrubbed.contains("E11.9"));
    assert!(report.scrubbed.contains("1000 мг"));
    assert!(report.scrubbed.contains("CRP 84"));
    assert!(report.scrubbed.contains("SpO2 97%"));

    for forbidden in ["recordTarget", "Иванов", "123-456-789 01", "Ковалёва", "Поликлиника №7", "Орлов", "20260205"] {
        assert!(!report.scrubbed.contains(forbidden), "leaked `{forbidden}` in {}", report.scrubbed);
    }
    Ok(())
}

#[test]
fn rejects_malformed_unclosed_semd_header_fail_closed() -> TestResult {
    let broken = "<ClinicalDocument><recordTarget><patientRole><name>Иванов</name></ClinicalDocument>";
    let err = scrub_semd_xml(broken, anchor_2026_02_03()?);
    assert!(matches!(err, Err(MedicalError::MalformedXml(_))));
    Ok(())
}

#[test]
fn scrubs_messy_russian_anamnesis_and_relinks_draft_dates() -> TestResult {
    let note = "\
Пациент: Морозова Анна Дмитриевна
ДР: 14.05.1983
ИБ № 4412/26
Полис ОМС: 7754 0123 4567 8901, СНИЛС 321-654-987 12, паспорт 45 10 112233
Телефон: 8(916)555-44-33, email: anna.morozova@example.ru
Лечащий врач: Волков А.И.
Адрес: г. Мытищи, ул. Центральная, д. 5
Место работы: школа № 12, учитель
Анамнез: начало лихорадки 20.01.2026 (t 38.4°C). Поступление 03.02.2026.
Объективно: АД 150/95, SpO2 94%, ЧСС 98. Диагноз: J18.9.
Контрольный CRP 84 mg/L ↑↑ от 05.02.2026. КТ ОГК запланирована на 10.02.2026.
Терапия: Цефтриаксон 1000 мг в/в.";

    let anchor = anchor_2026_02_03()?;
    let report = scrub_clinical_text(note, anchor);

    assert_eq!(report.age, Some(AgeBucket::Years(42)));
    assert!(report.preservation.is_fully_preserved(), "missing: {:?}", report.preservation);
    assert!(report.scrubbed.contains("Age: 42y"));
    assert!(report.scrubbed.contains("T-14d"));
    assert!(report.scrubbed.contains("T+0d"));
    assert!(report.scrubbed.contains("T+2d"));
    assert!(report.scrubbed.contains("T+7d"));
    assert!(report.scrubbed.contains("1000 мг"));
    assert!(report.scrubbed.contains("J18.9"));

    for forbidden in [
        "Морозова",
        "14.05.1983",
        "4412/26",
        "7754 0123 4567 8901",
        "321-654-987 12",
        "45 10 112233",
        "555-44-33",
        "anna.morozova@example.ru",
        "Волков",
        "Мытищи",
        "школа № 12",
        "20.01.2026",
        "03.02.2026",
        "05.02.2026",
        "10.02.2026",
    ] {
        assert!(!report.scrubbed.contains(forbidden), "leaked `{forbidden}` in {}", report.scrubbed);
    }

    let model_draft = "Черновик (проверить врачу): повторить CRP (как на T+2d) и оценить КТ от T+7d; старт жалоб T-14d.";
    let relinked = relink_markers(model_draft, anchor, true);
    assert_eq!(
        relinked,
        "Черновик (проверить врачу): повторить CRP (как на 05.02.2026) и оценить КТ от 10.02.2026; старт жалоб 20.01.2026."
    );
    Ok(())
}

#[test]
fn formats_dense_lab_trajectory_digest_with_high_reduction() -> TestResult {
    let raw_1c_labs = r#"{
        "РезультатыАнализов": [
            {"id": "uuid-111", "lab": "Invitro-Local", "показатель": "CRP", "значение": 31, "единица": "mg/L", "дата": "08.02.2026", "норма_мин": 0, "норма_макс": 10, "crit_high": 50},
            {"id": "uuid-222", "lab": "Invitro-Local", "показатель": "CRP", "значение": 12, "единица": "mg/L", "дата": "03.02.2026", "норма_мин": 0, "норма_макс": 10, "crit_high": 50},
            {"id": "uuid-333", "lab": "Invitro-Local", "показатель": "CRP", "значение": 84, "единица": "mg/L", "дата": "05.02.2026", "норма_мин": 0, "норма_макс": 10, "crit_high": 50},
            {"id": "uuid-444", "lab": "Invitro-Local", "показатель": "Hb", "значение": 98, "единица": "g/L", "дата": "05.02.2026", "норма_мин": 120, "норма_макс": 160},
            {"id": "uuid-555", "lab": "Invitro-Local", "показатель": "WBC", "значение": 8.4, "единица": "10^9/L", "дата": "08.02.2026", "норма_мин": 4, "норма_макс": 9}
        ]
    }"#;

    let digest = digest_from_json(raw_1c_labs, anchor_2026_02_03()?)?;

    assert!(
        digest.text.contains("CRP (mg/L): T+0d 12↑ -> T+2d 84↑↑ -> T+5d 31↑"),
        "unexpected digest:\n{}",
        digest.text
    );
    assert!(digest.text.contains("Hb (g/L): T+2d 98↓"));
    assert!(digest.text.contains("WBC (10^9/L): T+5d 8.4N"));
    assert!(digest.reduction_percent >= 75.0, "expected >=75% reduction, got {}", digest.reduction_percent);
    Ok(())
}

#[test]
fn quasi_id_gate_enforces_low_coarsened_and_blocked_tiers() {
    assert!(is_rare_icd10("E75.2"));
    assert!(!is_rare_icd10("J18.9"));

    let low = assess_quasi_id_risk(&QuasiIdInput {
        age: Some(AgeBucket::Years(42)),
        icd10_codes: vec!["J18.9".to_string()],
        ..QuasiIdInput::default()
    });
    assert_eq!(low.decision, QuasiIdDecision::Low);

    let elderly = assess_quasi_id_risk(&QuasiIdInput {
        age: Some(AgeBucket::NinetyPlus),
        icd10_codes: vec!["J18.9".to_string()],
        ..QuasiIdInput::default()
    });
    assert_eq!(elderly.decision, QuasiIdDecision::Coarsened);

    let residual_date = assess_quasi_id_risk(&QuasiIdInput {
        age: Some(AgeBucket::Years(42)),
        residual_absolute_dates: 1,
        ..QuasiIdInput::default()
    });
    assert_eq!(residual_date.decision, QuasiIdDecision::Blocked);

    let residual_id = assess_quasi_id_risk(&QuasiIdInput {
        age: Some(AgeBucket::Years(42)),
        residual_direct_identifiers: 1,
        ..QuasiIdInput::default()
    });
    assert_eq!(residual_id.decision, QuasiIdDecision::Blocked);
}
