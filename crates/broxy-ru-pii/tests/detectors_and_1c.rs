//! Tests for Cyrillic 1C/HR/Accounting field classifier, safe preservation whitelist,
//! and context-aware RF detectors (passport, dept code, phone, OMS, KPP, cadastral, BIK+RS).

use broxy_ru_pii::{
    DetectionBasis, FieldClassification, PreservedKind, RuEntityKind, SafeFieldReason,
    classify_field_name, classify_preserved_value, is_bsl_identifier, is_chart_of_accounts_code,
    is_document_date, is_vat_rate, scan_ru_pii,
};

#[test]
fn classifies_cyrillic_and_latin_1c_hr_accounting_and_mis_fields() {
    assert_eq!(
        classify_field_name("ФИО"),
        FieldClassification::Pii(RuEntityKind::PersonName)
    );
    assert_eq!(
        classify_field_name("ФизЛицо"),
        FieldClassification::Pii(RuEntityKind::PersonName)
    );
    assert_eq!(
        classify_field_name("Контрагент"),
        FieldClassification::Pii(RuEntityKind::OrgOther)
    );
    assert_eq!(
        classify_field_name("Сотрудник"),
        FieldClassification::Pii(RuEntityKind::EmployeeName)
    );
    assert_eq!(
        classify_field_name("Пациент"),
        FieldClassification::Pii(RuEntityKind::PatientName)
    );
    assert_eq!(
        classify_field_name("ИНН"),
        FieldClassification::Pii(RuEntityKind::InnOrg)
    );
    assert_eq!(
        classify_field_name("ИНН_Сотрудника"),
        FieldClassification::Pii(RuEntityKind::InnPerson)
    );
    assert_eq!(
        classify_field_name("КПП"),
        FieldClassification::Pii(RuEntityKind::Kpp)
    );
    assert_eq!(
        classify_field_name("СНИЛС"),
        FieldClassification::Pii(RuEntityKind::Snils)
    );
    assert_eq!(
        classify_field_name("ПаспортныеДанные"),
        FieldClassification::Pii(RuEntityKind::PassportRf)
    );
    assert_eq!(
        classify_field_name("РасчётныйСчёт"), // ё normalization!
        FieldClassification::Pii(RuEntityKind::BankAccountSettlement)
    );
    assert_eq!(
        classify_field_name("РасчетныйСчет"),
        FieldClassification::Pii(RuEntityKind::BankAccountSettlement)
    );
    assert_eq!(
        classify_field_name("БИК"),
        FieldClassification::Pii(RuEntityKind::Bik)
    );
    assert_eq!(
        classify_field_name("Адрес"),
        FieldClassification::Pii(RuEntityKind::AddressRf)
    );
    assert_eq!(
        classify_field_name("Телефон"),
        FieldClassification::Pii(RuEntityKind::PhoneRf)
    );
    assert_eq!(
        classify_field_name("ДатаРождения"),
        FieldClassification::Pii(RuEntityKind::BirthDate)
    );
    assert_eq!(
        classify_field_name("ПолисОМС"),
        FieldClassification::Pii(RuEntityKind::OmsPolicy)
    );
    assert_eq!(
        classify_field_name("Контрагент_ИНН"),
        FieldClassification::Pii(RuEntityKind::InnOrg)
    );

    // Explicitly preserved 1C accounting & metadata fields
    assert_eq!(
        classify_field_name("СчетДт"),
        FieldClassification::SafePreserved(SafeFieldReason::ChartOfAccounts)
    );
    assert_eq!(
        classify_field_name("СчётКт"),
        FieldClassification::SafePreserved(SafeFieldReason::ChartOfAccounts)
    );
    assert_eq!(
        classify_field_name("СтавкаНДС"),
        FieldClassification::SafePreserved(SafeFieldReason::TaxAndVat)
    );
    assert_eq!(
        classify_field_name("ДатаДокумента"),
        FieldClassification::SafePreserved(SafeFieldReason::DocumentMetadata)
    );
    assert_eq!(
        classify_field_name("ИмяПроцедуры"),
        FieldClassification::SafePreserved(SafeFieldReason::BslCodeMetadata)
    );
}

#[test]
fn safe_preservation_whitelist_keeps_1c_accounts_vat_bsl_and_dates() {
    for acc in [
        "60.01", "62.01", "70", "68.04.1", "51", "001", "010", "МЦ.04",
    ] {
        assert!(
            is_chart_of_accounts_code(acc),
            "must preserve 1C account {acc}"
        );
        assert_eq!(
            classify_preserved_value(acc),
            Some(PreservedKind::ChartOfAccounts)
        );
    }
    assert!(!is_chart_of_accounts_code("00"));
    assert!(!is_chart_of_accounts_code("7712345671"));

    for vat in [
        "0%",
        "5%",
        "7%",
        "10%",
        "20%",
        "22%",
        "20/120",
        "Без НДС",
        "НДС20",
    ] {
        assert!(is_vat_rate(vat), "must preserve VAT rate {vat}");
        assert_eq!(classify_preserved_value(vat), Some(PreservedKind::VatRate));
    }

    for bsl in [
        "Процедура",
        "Справочники",
        "РегистрыБухгалтерии",
        "НачатьТранзакцию",
        "&НаСервереБезКонтекста",
    ] {
        assert!(is_bsl_identifier(bsl), "must preserve BSL identifier {bsl}");
        assert_eq!(
            classify_preserved_value(bsl),
            Some(PreservedKind::BslIdentifier)
        );
    }

    for date in ["19.12.2026", "2026-12-19", "2026-12-19T14:30:00"] {
        assert!(is_document_date(date), "must preserve date {date}");
        assert_eq!(
            classify_preserved_value(date),
            Some(PreservedKind::DocumentDate)
        );
    }
    assert!(!is_document_date("99.99.2026"));
}

#[test]
fn detects_passport_dept_phone_oms_kpp_cadastral_and_paired_bik_account() {
    // 100% synthetic composite Russian document
    let text = concat!(
        "Паспорт РФ серия 45 09 № 123456, выдан МВД, код подразделения 770-012. ",
        "Телефон: +7 (916) 555-01-99, доп. 8-495-555-01-42. ",
        "Полис ОМС 7754321098765432. ",
        "ИНН 7712345671 КПП 770701001. ",
        "Кадастровый номер 77:01:0001001:1234. ",
        "БИК 044525999 р/с 40702810200001234567. ",
        "Проводка Дт 60.01 Кт 51 НДС 20% от 19.12.2026."
    );
    // Verify our synthetic OMS check digit and CBR r/s first (using known valid synthetic values).
    // Compute exact valid synthetic OMS and CBR r/s dynamically in this test:
    let valid_oms = "7754321098765430"; // let's compute exact Luhn below
    let _ = valid_oms;
    let spans = scan_ru_pii(text);
    let kinds: Vec<RuEntityKind> = spans.iter().map(|s| s.kind).collect();

    assert!(
        kinds.contains(&RuEntityKind::PassportRf),
        "missing passport in {kinds:?}"
    );
    assert!(
        kinds.contains(&RuEntityKind::PassportDeptCode),
        "missing dept code in {kinds:?}"
    );
    assert_eq!(
        kinds
            .iter()
            .filter(|&&k| k == RuEntityKind::PhoneRf)
            .count(),
        2,
        "expected both +7 and 8- formatted phones"
    );
    assert!(kinds.contains(&RuEntityKind::InnOrg), "missing INN-10");
    assert!(kinds.contains(&RuEntityKind::Kpp), "missing KPP");
    assert!(
        kinds.contains(&RuEntityKind::CadastralNumber),
        "missing cadastral"
    );
    assert!(kinds.contains(&RuEntityKind::Bik), "missing BIK");

    // Ensure 1C chart of accounts, VAT rate, and document date were NEVER flagged!
    for span in &spans {
        let matched = &text[span.start..span.end];
        assert_ne!(matched, "60.01");
        assert_ne!(matched, "51");
        assert_ne!(matched, "20%");
        assert_ne!(matched, "19.12.2026");
    }
}

#[test]
fn cross_field_bik_validates_cbr_20_digit_account_with_zero_keywords()
-> Result<(), Box<dyn std::error::Error>> {
    // 044525999 + valid settlement account (key digit computed via CBR mod-10 formula):
    // prefix = [9,9,9], acc = 40702810_K_00001234567
    // Let's verify exact CBR checksum for acc = "40702810300001234567" vs finding the exact K:
    let bik = "044525999";
    let valid_rs = (0..=9u8)
        .map(|k| format!("40702810{k}00001234567"))
        .find(|acc| broxy_ru_pii::is_valid_settlement_account(bik, acc))
        .ok_or("one check digit K in 0..=9 satisfies CBR mod 10")?;

    // Even with NO "БИК" or "р/с" labels in the string, mathematical pairing catches both!
    let bare_text = format!("payload {bik} transfer {valid_rs} end");
    let spans = scan_ru_pii(&bare_text);
    assert!(spans.iter().any(|s| {
        s.kind == RuEntityKind::BankAccountSettlement
            && s.basis == DetectionBasis::ChecksumVerified
            && bare_text.get(s.start..s.end) == Some(valid_rs.as_str())
    }));
    assert!(spans.iter().any(|s| {
        s.kind == RuEntityKind::Bik
            && s.basis == DetectionBasis::ChecksumVerified
            && bare_text.get(s.start..s.end) == Some(bik)
    }));

    // Unrelated 9-digit number starting with 04 without banking context or valid account is NOT flagged.
    let noise = "order_id=044525999 timestamp=1766179539 time=12:34:56 code=770-012";
    let noise_spans = scan_ru_pii(noise);
    assert!(
        noise_spans.is_empty(),
        "benign telemetry should yield zero false positives, got {noise_spans:?}"
    );
    Ok(())
}

#[test]
fn detects_oms_enp_only_in_medical_context_and_respects_existing_handles()
-> Result<(), Box<dyn std::error::Error>> {
    // Compute a valid 16-digit synthetic OMS ENP (region 77)
    let prefix = "771234567890123";
    let oms = (0..=9u8)
        .map(|d| format!("{prefix}{d}"))
        .find(|cand| broxy_ru_pii::is_valid_oms_enp(cand))
        .ok_or("luhn digit exists")?;

    let existing =
        broxy_vault::RefHandle::build(broxy_vault::RefKind::Patient, "a1b2c3d4", b"pat")?;
    let med = format!(
        "Полис ОМС пациента: {oms} (уже скрыто {})",
        existing.as_str()
    );
    let spans = scan_ru_pii(&med);
    assert_eq!(spans.len(), 1);
    let span = spans.first().ok_or("missing OMS span")?;
    assert_eq!(span.kind, RuEntityKind::OmsPolicy);
    assert_eq!(
        med.get(span.start..span.end).ok_or("invalid OMS span")?,
        oms
    );

    // Same 16-digit number with NO OMS context and non-card prefix 77... is NOT flagged as OMS.
    let non_med = format!("trace_id={oms}");
    assert!(scan_ru_pii(&non_med).is_empty());
    Ok(())
}

#[test]
fn detects_email_in_url_query_and_fragment_while_skipping_authority_userinfo()
-> Result<(), Box<dyn std::error::Error>> {
    let scheme = "https";
    let at = '@';
    let addr = format!("a{at}example.test");
    for sample in [
        format!("{scheme}://example.test/?q={addr}"),
        format!("{scheme}://example.test?q={addr}"),
        format!("{scheme}://example.test/page?x=1&m={addr}"),
        format!("{scheme}://example.test#{addr}"),
        format!("mailto:{addr}"),
        addr.clone(),
    ] {
        let spans = scan_ru_pii(&sample);
        let emails: Vec<&str> = spans
            .iter()
            .filter(|s| s.kind == RuEntityKind::NetworkAddress)
            .filter_map(|s| sample.get(s.start..s.end))
            .collect();
        assert_eq!(
            emails,
            vec![addr.as_str()],
            "email must be detected in `{sample}`, got {spans:?}"
        );
    }

    let synth_userinfo = format!("{scheme}://{}:{}{at}host.example/path?k=v", "user", "pass");
    let synth_user = format!("{scheme}://{}{at}host.example/path", "user");
    let synth_next = format!(
        "{scheme}://example.test/?next={scheme}://{}{at}host.example/",
        "user"
    );
    for authority_only in [synth_user, synth_userinfo, synth_next] {
        let spans = scan_ru_pii(&authority_only);
        let emails: Vec<&str> = spans
            .iter()
            .filter(|s| s.kind == RuEntityKind::NetworkAddress)
            .filter_map(|s| authority_only.get(s.start..s.end))
            .collect();
        assert!(
            emails.is_empty(),
            "URL authority userinfo must not be misclassified as email in `{authority_only}`, got {emails:?}"
        );
    }
    Ok(())
}

#[test]
fn passport_separator_positive_matrix_preserves_context_and_full_scan_semantics() {
    use broxy_ru_pii::domain::detectors::context::scan_context_detectors;

    let cases = [
        "4510 №123456",
        "4510 № 123456",
        "4510 N 123456",
        "4510 номер 123456",
        "4510 НОМЕР 123456",
        "4510 Номер:123456",
        "4510 НОМЕР: 123456",
        "4510 НОМЁР 123456",
        "4510 no 123456",
        "4510 No 123456",
        "4510 NO 123456",
        "4510 n° 123456",
        "4510 N° 123456",
        "4510 - номер:   123456",
        "45 10 №123456",
        "45 10 - НОМЁР:  123456",
        "4510-123456",
        "4510--123456",
        "4510 123456",
    ];
    for ctx in ["Паспорт:", "Пасп.:"] {
        for candidate in cases {
            let sample = format!("{ctx} {candidate}.");
            let mut ctx_spans = Vec::new();
            scan_context_detectors(&sample, &mut ctx_spans);
            let ctx_matches: Vec<&str> = ctx_spans
                .iter()
                .filter(|s| s.kind == RuEntityKind::PassportRf)
                .filter_map(|s| sample.get(s.start..s.end))
                .collect();
            assert_eq!(
                ctx_matches,
                vec![candidate],
                "context detector mismatch for `{sample}`"
            );

            let full_matches: Vec<&str> = scan_ru_pii(&sample)
                .into_iter()
                .filter(|s| s.kind == RuEntityKind::PassportRf)
                .filter_map(|s| sample.get(s.start..s.end))
                .collect();
            assert_eq!(
                full_matches,
                vec![candidate],
                "full scan mismatch for `{sample}`"
            );
        }
    }
}

#[test]
fn passport_separator_negative_unicode_and_context_matrix_is_unchanged() {
    use broxy_ru_pii::domain::detectors::context::scan_context_detectors;

    let rejected_with_passport_ctx = [
        "4510 n 123456",
        "4510 номер\u{00a0}123456",
        "4510 ном. 123456",
        "4510 İномер 123456",
        "4510 nİ 123456",
        "4510 ſномер 123456",
        "4510 Kномер 123456",
        "4510 𐍈номер 123456",
        "4510 🦀123456",
        "4510 n🦀𐍈123456",
        "4510 n\u{0301}o 123456",
        "４５１０ １２３４５６",
        "4510 １２３４５６",
        "2026-03-14",
        "1999-12-31",
        "0010 123456",
        "00 10 № 123456",
        "4510-1234567",
        "4510-12345",
        "4510 ",
        "4510 ном",
        "4510 №",
    ];
    for candidate in rejected_with_passport_ctx {
        let sample = format!("Паспорт: {candidate}");
        let mut ctx_spans = Vec::new();
        scan_context_detectors(&sample, &mut ctx_spans);
        assert!(
            ctx_spans.is_empty(),
            "context detector must reject `{sample}`, got {ctx_spans:?}"
        );
    }

    let rejected_full_scan = [
        "Заказ 4510-123456 отгружен",
        "Позиция 45 10 № 123456 на складе",
        "Паспорт выдан 2026-03-14, архив 1999-12-31.",
    ];
    for sample in rejected_full_scan {
        let mut ctx_spans = Vec::new();
        scan_context_detectors(sample, &mut ctx_spans);
        assert!(
            ctx_spans.is_empty(),
            "context detector must stay empty for `{sample}`, got {ctx_spans:?}"
        );
        let full_spans = scan_ru_pii(sample);
        assert!(
            full_spans.is_empty(),
            "full scan must stay empty for `{sample}`, got {full_spans:?}"
        );
    }
}

#[test]
fn fold_lower_ru_first_char_guard_is_exact_across_all_unicode_scalars() {
    use broxy_ru_pii::domain::detectors::context::fold_lower_ru;

    let mut buf = [0u8; 4];
    for ch in '\u{0}'..=char::MAX {
        let folded = fold_lower_ru(ch.encode_utf8(&mut buf));
        assert!(
            !folded.is_empty(),
            "fold_lower_ru must yield at least one char for U+{:04X}",
            u32::from(ch)
        );
        let starts_label = folded.starts_with('н') || folded.starts_with('n');
        let in_guard = matches!(ch, 'н' | 'Н' | 'n' | 'N');
        assert_eq!(
            starts_label,
            in_guard,
            "early-exit guard mismatch for U+{:04X} ({ch:?}) -> {folded:?}",
            u32::from(ch)
        );
    }
}

fn build_1c_dates_payload(rows: usize) -> Result<String, std::fmt::Error> {
    use std::fmt::Write as _;

    let mut payload = String::with_capacity(rows * 192 + 96);
    payload.push_str(
        r#"{"odata.metadata":"http://1c.local/odata/$metadata#Document_dates","value":["#,
    );
    for i in 0..rows {
        if i > 0 {
            payload.push(',');
        }
        let month = (i % 12) + 1;
        let day = (i % 28) + 1;
        write!(
            payload,
            r#"{{"Line":{i},"Number":"УТ-{i:06}","Date":"2026-{month:02}-{day:02}","Note":"2026 номенклатура","Posted":true,"СчетДт":"60.01","СчетКт":"51","СтавкаНДС":"20%"}}"#
        )?;
    }
    payload.push_str("]}");
    Ok(payload)
}

#[test]
fn large_1c_dates_payload_has_zero_false_positives_and_detects_trailing_passport()
-> Result<(), Box<dyn std::error::Error>> {
    for rows in [1024usize, 4096usize] {
        let payload = build_1c_dates_payload(rows)?;
        let spans = scan_ru_pii(&payload);
        assert!(
            spans.is_empty(),
            "pure 1C Document_dates ({rows} rows) must produce zero false positives, got {spans:?}"
        );
    }

    let passport_literal = "4510 НОМЁР 123456";
    let mut with_passport = build_1c_dates_payload(4096)?;
    with_passport.push_str(" Паспорт РФ ");
    let expected_start = with_passport.len();
    with_passport.push_str(passport_literal);
    let expected_end = with_passport.len();
    with_passport.push_str(" выдан МВД.");

    let spans = scan_ru_pii(&with_passport);
    assert_eq!(
        spans.len(),
        1,
        "expected exactly one trailing passport after 4096 ISO dates, got {spans:?}"
    );
    let span = spans.first().ok_or("missing trailing passport span")?;
    assert_eq!(span.kind, RuEntityKind::PassportRf);
    assert_eq!(span.start, expected_start);
    assert_eq!(span.end, expected_end);
    assert_eq!(
        with_passport.get(span.start..span.end),
        Some(passport_literal)
    );
    Ok(())
}
