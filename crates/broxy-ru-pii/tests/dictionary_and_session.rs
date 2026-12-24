//! Tests for RAM Aho-Corasick Session Entity Dictionary (Russian declension & initial expansion),
//! session-scoped referential integrity, 1C JSON pseudonymization, authorized local sink
//! rehydration, prompt-injection sink denial, and Zero-Trace 152-FZ audit guarantees.

use broxy_ru_pii::{
    AuditAction, AuditDay, Local1cOData, LocalUserUi, PiiCategory152Fz, RuEntityKind, RuPiiError,
    RuPiiSession, SessionDictionaryBuilder, iter_semantic_tokens,
};
use broxy_vault::{
    SessionSalt, SinkId, SinkPolicy, Vault, VaultConfig, VaultError, is_tainted_text,
};
use serde_json::json;

#[test]
fn aho_corasick_dictionary_catches_russian_declensions_initials_and_preserves_referential_integrity()
-> Result<(), Box<dyn std::error::Error>> {
    let mut builder = SessionDictionaryBuilder::new();
    builder.add_person(RuEntityKind::EmployeeName, "Иванов Иван Иванович")?;
    builder.add_person(RuEntityKind::PatientName, "Петрова Анна Сергеевна")?;
    builder.add_organization("ООО «Северный Вектор»")?;
    builder.add_organization("ИП Смирнов Дмитрий Алексеевич")?;
    let dict = builder.build()?;
    assert!(dict.pattern_count() > 40);

    let sink_1c = SinkId::parse("1c-odata-local")?;
    let vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([0x33; 32]))
        .with_sink_policy(SinkPolicy::from_allowed([sink_1c]));
    let mut session = RuPiiSession::new(vault, dict);
    let day = AuditDay::from_ymd(2026, 12, 19)?;

    let text = concat!(
        "Начислить премию Иванову И.И. (Иванов Иван Иванович). ",
        "Согласовано с Ивановым, копия для И. И. Иванов и Иванова И.И. ",
        "Отдельно: Петровой Анне Сергеевне и ПЕТРОВОЙ А.С. по договору с ООО \"Северный Вектор\" ",
        "и ИП Смирновым Дмитрием Алексеевичем."
    );
    let out = session.pseudonymize_for_cloud(text, 1_000, day)?;

    // Zero raw surname/name/org leakage in cloud-bound text!
    for forbidden in [
        "Иванов",
        "Иванова",
        "Иванову",
        "Ивановым",
        "Петров",
        "Петровой",
        "Анне",
        "Северный Вектор",
        "Смирнов",
        "Смирновым",
    ] {
        assert!(
            !out.text.contains(forbidden),
            "PII leaked into cloud output ({forbidden}): {}",
            out.text
        );
    }

    // Cloud-bound text MUST be recognized as tainted by broxy-vault (blocking stdout/Git/Bash AST).
    assert!(is_tainted_text(&out.text));

    // Session-scoped referential integrity: all 5 inflected/initial mentions of Ivanov share ONE token!
    let employee_tokens: Vec<String> = iter_semantic_tokens(&out.text)
        .filter(|s| s.token.kind() == RuEntityKind::EmployeeName)
        .map(|s| s.token.as_str().to_owned())
        .collect();
    assert_eq!(
        employee_tokens.len(),
        5,
        "expected 5 Ivanov forms, got: {}",
        out.text
    );
    let first = employee_tokens.first().ok_or("missing employee token")?;
    for tok in &employee_tokens {
        assert_eq!(
            tok, first,
            "referential integrity broken across declensions"
        );
        assert!(tok.starts_with("[Сотрудник:{{ref:pii_"));
    }

    // Semantic form preservation: ООО vs ИП vs Пациент remain clearly distinct for LLM reasoning!
    assert!(out.text.contains("[ООО:{{ref:org_"));
    assert!(out.text.contains("[ИП:{{ref:org_"));
    assert!(out.text.contains("[Пациент:{{ref:pat_"));

    // Authorized local 1C OData sink can rehydrate using TypedScopedCap<Local1cOData>.
    let rehydrated = session.rehydrate_for_sink::<Local1cOData>(&out.text, 1_001, day)?;
    assert!(rehydrated.contains("Иванов Иван Иванович"));
    assert!(rehydrated.contains("Петрова Анна Сергеевна"));
    assert!(rehydrated.contains("ООО «Северный Вектор»"));

    // Prompt injection attempting to rehydrate into unauthorized LocalUserUi MUST fail closed!
    let denied = session.rehydrate_for_sink::<LocalUserUi>(&out.text, 1_002, day);
    assert!(matches!(
        denied,
        Err(RuPiiError::Vault(VaultError::SinkNotAuthorized))
    ));

    // Zero-Trace 152-FZ Audit proof: records exact actions & categories with 0 bytes of PII!
    let report = session.audit_report();
    let json_report = serde_json::to_string(&report)?;
    for forbidden in [
        "Иванов",
        "Петров",
        "Северный",
        "Смирнов",
        "{{ref:",
        "ref:pii_",
        "ref:org_",
        "ref:pat_",
    ] {
        assert!(
            !json_report.contains(forbidden),
            "Zero-Trace audit leaked sensitive token {forbidden}: {json_report}"
        );
    }
    assert!(report.iter().any(|e| {
        e.action == AuditAction::PseudonymizedForCloud
            && e.category_152fz == PiiCategory152Fz::SpecialMedical
            && e.entity_kind == RuEntityKind::PatientName
            && e.count == 2
    }));
    assert!(report.iter().any(|e| {
        e.action == AuditAction::SinkResolutionDenied
            && e.sink.as_ref().map(|s| s.as_sink_id().as_str()) == Some("local-user-ui")
    }));
    Ok(())
}

#[test]
fn dictionary_respects_cyrillic_word_boundaries_and_does_not_match_substrings()
-> Result<(), Box<dyn std::error::Error>> {
    let mut builder = SessionDictionaryBuilder::new();
    builder.add_person(RuEntityKind::PersonName, "Иванов Иван Иванович")?;
    let dict = builder.build()?;

    // "Ивановский" is a different word (street/district), must NOT partially match "Иванов"!
    let text = "Адрес склада: Ивановский проезд, но получатель Иванова И.И. подтвердил.";
    let matches = dict.find_matches(text);
    assert_eq!(matches.len(), 1);
    let found = matches.first().ok_or("missing dictionary match")?;
    assert_eq!(
        text.get(found.start..found.end)
            .ok_or("invalid dictionary span")?,
        "Иванова И.И."
    );
    Ok(())
}

#[test]
fn pseudonymizes_1c_odata_json_while_preserving_chart_of_accounts_vat_and_dates()
-> Result<(), Box<dyn std::error::Error>> {
    let mut builder = SessionDictionaryBuilder::new();
    builder.add_person(RuEntityKind::EmployeeName, "Сидоров Пётр Николаевич")?;
    let dict = builder.build()?;

    let vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([0x99; 32]));
    let mut session = RuPiiSession::new(vault, dict);
    let day = AuditDay::from_ymd(2026, 12, 19)?;

    let payload = json!({
        "ВидДокумента": "ПоступлениеТоваровУслуг",
        "ДатаДокумента": "2026-12-19",
        "СчетДт": "60.01",
        "СчетКт": "51",
        "СтавкаНДС": "20%",
        "Контрагент": "ООО «Альфа-Синтетик»",
        "ИНН": "7712345671",
        "Сотрудник": "Сидоров Пётр Николаевич",
        "ДатаРождения": "1985-04-12",
        "Комментарий": "Согласовано с Сидоровым Петром, тел +7 (916) 555-01-11, СНИЛС 001-001-999 65"
    });

    let sanitized = session.pseudonymize_json(&payload, 2_000, day)?;

    // Safe 1C accounting & metadata fields preserved verbatim!
    assert_eq!(
        sanitized.get("ВидДокумента").ok_or("ВидДокумента")?,
        "ПоступлениеТоваровУслуг"
    );
    assert_eq!(
        sanitized.get("ДатаДокумента").ok_or("ДатаДокумента")?,
        "2026-12-19"
    );
    assert_eq!(sanitized.get("СчетДт").ok_or("СчетДт")?, "60.01");
    assert_eq!(sanitized.get("СчетКт").ok_or("СчетКт")?, "51");
    assert_eq!(sanitized.get("СтавкаНДС").ok_or("СтавкаНДС")?, "20%");

    // Classified PII fields & free-text comment PII strictly pseudonymized!
    let dumped = serde_json::to_string(&sanitized)?;
    for secret in [
        "Альфа-Синтетик",
        "7712345671",
        "Сидоров",
        "Сидоровым",
        "1985-04-12",
        "916",
        "001-001-999 65",
    ] {
        assert!(!dumped.contains(secret), "leaked {secret} in {dumped}");
    }
    assert!(
        sanitized
            .get("ДатаРождения")
            .ok_or("ДатаРождения")?
            .as_str()
            .is_some_and(|s| s.starts_with("[ДатаРожд:{{ref:pii_"))
    );
    assert!(
        sanitized
            .get("Контрагент")
            .ok_or("Контрагент")?
            .as_str()
            .is_some_and(|s| s.starts_with("[Организация:{{ref:org_"))
    );
    Ok(())
}

#[test]
fn different_sessions_produce_unlinkable_handles_for_same_entity()
-> Result<(), Box<dyn std::error::Error>> {
    let day = AuditDay::from_ymd(2026, 12, 19)?;
    let mut s1 = RuPiiSession::new(
        Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([0x11; 32])),
        broxy_ru_pii::SessionDictionary::empty(),
    );
    let mut s2 = RuPiiSession::new(
        Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([0x22; 32])),
        broxy_ru_pii::SessionDictionary::empty(),
    );
    let text = "ИНН 7712345671 СНИЛС 001-001-999 65";
    let o1 = s1.pseudonymize_for_cloud(text, 10, day)?;
    let o2 = s2.pseudonymize_for_cloud(text, 10, day)?;
    assert_ne!(o1.text, o2.text, "cross-session salts must prevent linkage");
    Ok(())
}

#[test]
fn seals_numeric_pii_dynamic_keys_and_rejects_spoofed_safe_fields()
-> Result<(), Box<dyn std::error::Error>> {
    let day = AuditDay::from_ymd(2026, 12, 19)?;
    let mut session = RuPiiSession::new(
        Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([0x33; 32])),
        broxy_ru_pii::SessionDictionary::empty(),
    );
    let payload = serde_json::json!({
        "ИНН": 7707083893u64,
        "ключ_7707083893": 1,
        "СтавкаНДС": "ИНН 7707083893",
        "СчетДт": "60.01",
        "raw_numbers": [7707083893u64],
    });
    let sanitized = session.pseudonymize_json(&payload, 10, day)?;
    let dumped = serde_json::to_string(&sanitized)?;
    assert!(
        !dumped.contains("7707083893"),
        "numeric or dynamic key INN leaked: {dumped}"
    );
    assert_eq!(sanitized.get("СчетДт").ok_or("СчетДт")?, "60.01");
    Ok(())
}
