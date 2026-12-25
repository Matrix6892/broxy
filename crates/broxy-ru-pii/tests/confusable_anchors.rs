//! Unit and adversarial tests for abbreviated Russian document anchors,
//! strictly context-gated O(N) OCR/typo confusable-digit detection, and Astra audit regressions.

use broxy_ru_pii::domain::detectors::scan_ru_pii;
use broxy_ru_pii::domain::types::RuEntityKind;
use std::time::Instant;

#[test]
fn detects_abbreviated_passport_and_birth_cert_anchors() {
    let cases = [
        ("Пасп.: 45 10 123456", "45 10 123456", RuEntityKind::PassportRf),
        (
            "Пасп. РФ 40 11 293746",
            "40 11 293746",
            RuEntityKind::PassportRf,
        ),
        (
            "// Пасп.: 92 12 315093",
            "92 12 315093",
            RuEntityKind::PassportRf,
        ),
        (
            "Пасп 4510 654321 выдан в 2020 г.",
            "4510 654321",
            RuEntityKind::PassportRf,
        ),
        (
            "Свид. о рождении: I-МЮ № 123456",
            "I-МЮ № 123456",
            RuEntityKind::IdentityDocument,
        ),
        (
            "// Свид. о рождении: II-МЮ № 293746",
            "II-МЮ № 293746",
            RuEntityKind::IdentityDocument,
        ),
        (
            "Свид. о рожд. III-ВА № 507216.",
            "III-ВА № 507216",
            RuEntityKind::IdentityDocument,
        ),
        (
            "Св-во о рождении: IV-АБ № 654321",
            "IV-АБ № 654321",
            RuEntityKind::IdentityDocument,
        ),
        (
            "Вод. уд. 77 АБ 123456",
            "77 АБ 123456",
            RuEntityKind::IdentityDocument,
        ),
        (
            "Страх. свид. 123-456-789 01",
            "123-456-789 01",
            RuEntityKind::Snils,
        ),
    ];

    for (text, expected, kind) in cases {
        let spans = scan_ru_pii(text);
        assert!(
            spans
                .iter()
                .any(|s| s.kind == kind && text.get(s.start..s.end) == Some(expected)),
            "expected {kind:?} span {expected:?} in {text:?}, got {spans:?}"
        );
    }
}

#[test]
fn masks_complete_passport_series_and_number_with_abbreviated_ser_nom() {
    for text in [
        "Пасп. сер. 4510 ном. 123456",
        "Пасп. сер. 45 10 ном. 123456",
        "Пасп. сер. 4510 ном. 12О456",
        "Пасп. сер. 45 10 ном. 12О456",
    ] {
        let spans = scan_ru_pii(text);
        assert!(!spans.is_empty(), "expected passport spans in {text:?}");
        // Verify zero digits remain uncovered outside detected spans.
        for (i, ch) in text.char_indices() {
            if ch.is_ascii_digit() {
                assert!(
                    spans.iter().any(|s| s.start <= i && i < s.end),
                    "exposed digit {ch:?} at byte {i} in {text:?}; spans={spans:?}"
                );
            }
        }
    }
}

#[test]
fn detects_context_gated_ocr_typo_confusable_digits_including_compact_and_multi_line() {
    let cases = [
        // Cyrillic О -> 0 (2-byte UTF-8)
        ("Пасп.: 45 10 12О456", "45 10 12О456", RuEntityKind::PassportRf),
        (
            "// Пасп.: 40 11 29О746\nКод = 1;",
            "40 11 29О746",
            RuEntityKind::PassportRf,
        ),
        // Compact 10-char passport & compact 11-char SNILS
        ("пасп. 451012О456", "451012О456", RuEntityKind::PassportRf),
        ("СНИЛС 1122334459О", "1122334459О", RuEntityKind::Snils),
        // Real passport with unrelated "технический отдел" or separate "паспорт изделия" on the same line
        (
            "Пасп. 4510 12О456, технический отдел",
            "4510 12О456",
            RuEntityKind::PassportRf,
        ),
        (
            "Пасп. 4510 12О456, паспорт изделия приложен",
            "4510 12О456",
            RuEntityKind::PassportRf,
        ),
        // Cyrillic З -> 3, Б -> 6
        (
            "Паспорт 4510 12З456",
            "4510 12З456",
            RuEntityKind::PassportRf,
        ),
        (
            "Паспорт РФ: 45 10 12Б456",
            "45 10 12Б456",
            RuEntityKind::PassportRf,
        ),
        // Mixed Latin/Cyrillic confusables (2 substitutions, 8 real digits)
        (
            "Пасп.: 45 1O I23456",
            "45 1O I23456",
            RuEntityKind::PassportRf,
        ),
        (
            "Паспорт: 4510 l2о456",
            "4510 l2о456",
            RuEntityKind::PassportRf,
        ),
        // Birth cert trailing 6-digit confusables
        (
            "Свид. о рождении: II-ВА № 12О456",
            "II-ВА № 12О456",
            RuEntityKind::IdentityDocument,
        ),
        (
            "Свидетельство о рождении: I-МЮ № l2З456",
            "I-МЮ № l2З456",
            RuEntityKind::IdentityDocument,
        ),
        // SNILS confusable
        (
            "СНИЛС: 123-456-78О 12",
            "123-456-78О 12",
            RuEntityKind::Snils,
        ),
        (
            "СНИЛС 123 456 78З l2",
            "123 456 78З l2",
            RuEntityKind::Snils,
        ),
        // OMS 16-digit confusable (contiguous & grouped)
        (
            "Полис ОМС: 7712 3456 789О 1234",
            "7712 3456 789О 1234",
            RuEntityKind::OmsPolicy,
        ),
        (
            "ОМС 77123456789О12З4",
            "77123456789О12З4",
            RuEntityKind::OmsPolicy,
        ),
    ];

    for (text, expected, kind) in cases {
        let spans = scan_ru_pii(text);
        let matched = spans
            .iter()
            .find(|s| s.kind == kind && text.get(s.start..s.end) == Some(expected));
        assert!(
            matched.is_some(),
            "expected exact UTF-8 {kind:?} span {expected:?} in {text:?}, got {spans:?}"
        );
        if let Some(span) = matched {
            assert!(text.is_char_boundary(span.start));
            assert!(text.is_char_boundary(span.end));
            assert_eq!(text.get(span.start..span.end), Some(expected));
        }
    }

    // 6 passports on one line under a single label must ALL be caught.
    let six = "Пасп.: 45 10 12О456, 45 11 12О457, 45 12 12О458, 45 13 12О459, 45 14 12О460, 45 15 12О461";
    let six_spans = scan_ru_pii(six);
    let matched_values: Vec<&str> = six_spans
        .iter()
        .filter(|s| s.kind == RuEntityKind::PassportRf)
        .filter_map(|s| six.get(s.start..s.end))
        .collect();
    assert_eq!(
        matched_values,
        vec![
            "45 10 12О456",
            "45 11 12О457",
            "45 12 12О458",
            "45 13 12О459",
            "45 14 12О460",
            "45 15 12О461",
        ]
    );

    // Mixed personal + technical passport on the same line: catch ONLY the personal passport.
    for mixed in [
        "Пасп. 4510 12О456, техпаспорт 4510 12О457",
        "Пасп. 4510 12О456, паспорт изделия 4510 12О457",
        "Техпаспорт 4510 12О457, пасп. 4510 12О456",
    ] {
        let spans = scan_ru_pii(mixed);
        let vals: Vec<&str> = spans
            .iter()
            .filter_map(|s| mixed.get(s.start..s.end))
            .collect();
        assert_eq!(
            vals,
            vec!["4510 12О456"],
            "expected only personal passport in {mixed:?}, got {spans:?}"
        );
    }
}

#[test]
fn linear_time_confusable_scan_on_repeated_lookalike_groups() {
    // Warm up LazyLock regexes before timing linear scan complexity.
    let _ = scan_ru_pii("Пасп.: 45 10 123456");
    let small = format!("Пасп.: {}", "О234 ".repeat(500));
    let body = "О234 ".repeat(2_000);
    let anchored = format!("Пасп.: {body}");
    let t_small = Instant::now();
    assert!(scan_ru_pii(&small).is_empty());
    let small_ms = t_small.elapsed().as_millis();
    let t_large = Instant::now();
    assert!(scan_ru_pii(&body).is_empty());
    assert!(scan_ru_pii(&anchored).is_empty());
    let large_ms = t_large.elapsed().as_millis();
    assert!(
        large_ms < (small_ms * 10 + 400).min(1_000),
        "quadratic regression: 500-group took {small_ms}ms, 2x2000-group took {large_ms}ms"
    );
}

#[test]
fn rejects_blank_forms_unrelated_words_too_many_typos_and_audit_anti_fp_controls() {
    let clean_cases = [
        // Blank forms & placeholders
        "Пасп.: ____ ______",
        "Пасп.: XXXX XXXXXX",
        "Пасп.: нет данных",
        "Свид. о рождении: отсутствует",
        "СНИЛС: не указан",
        "ОМС: не приложен",
        // Normal Russian words & substring boundary checks
        "Пасп. контроль отсутствует",
        "Свид. осмотра составлен в двух экземплярах",
        "Распасп. 45 10 12О456 не является документом",
        "Паспарту 45 10 12О456 для выставки",
        "Распасп. 45 10 123456",
        "Паспарту 45 10 123456",
        // Astra P2 anti-FP controls
        "45 10 12О456 техпаспорт",
        "Серийный номер изделия 4510 12О456",
        "Серия товара 4510 12О456",
        "Серия изделия 4510 12О456",
        "SELECT col AS passport FROM docs WHERE code = '4510 12О456'",
        "паспорт эконом. 123456",
        "Полисорб 7712 3456 789О 1234",
        // Unanchored confusable digit-like tokens
        "Артикул: 45 10 12О456",
        "Код товара 123-456-78О 12",
        "Партия II-ВА № 12О456 на складе",
        "Идентификатор 7712 3456 789О 1234",
        // Too many confusable substitutions (> 2)
        "Пасп.: 45 1О I2З456",
        "Пасп.: ОО ОО ОО1234",
        "СНИЛС: О23-456-78О l2",
        "Свид. о рождении: II-ВА № ОЗI456",
        // Technical equipment passport anti-FP
        "Паспорт изделия 45 10 12О456",
        "Техпаспорт 4510 12О456",
        // OKPD2 / GOST / legal article numbers
        "ОКПД2 10.11.123456 и ГОСТ 12.1.004-91",
        "Статья 46 Федерального закона от 12.04.2010 N 61-ФЗ",
        // 1C / SQL code literals
        "ВЫБРАТЬ Справочник.Товары.Код ИЗ Справочник.Товары ГДЕ Код = \"45 10 12О456\"",
        "SELECT code FROM catalog WHERE doc_no = '123-456-78О 12';",
        // Cross-line non-adjacent label must not contaminate unrelated line
        "Пасп.: нет данных\nПартия товара: 45 10 12О456",
    ];

    for text in clean_cases {
        let spans = scan_ru_pii(text);
        assert!(
            spans.is_empty(),
            "unexpected false positive in {text:?}: {spans:?}"
        );
    }
}
