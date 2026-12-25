//! Unit and adversarial tests for `ood_cal`-grounded Gate 2 `Context`/`Priors` precision hygiene
//! and all Astra 6.3 XHigh audit counterexamples.

use broxy_gate2d::domain::adjudicate::{Anchor, Genre, Priors, boundaries, multiple_clauses};
use broxy_gate2d::domain::cascade::{CascadeConfig, CascadeDecision, SmallSummary, evaluate_fast_exit};

fn strict_cascade_cfg() -> CascadeConfig {
    CascadeConfig {
        t_safe_low: 0.05,
        confidence: 0.95,
        crc_alpha_upper: 0.0408,
        crc_expected_risk: 0.0137,
        cal_positives: 72,
        cal_clean: 356,
    }
}

#[test]
fn generic_contract_roles_and_legal_numbers_do_not_trigger_person_names()
-> Result<(), &'static str> {
    let priors = Priors::new()?;
    let clean_contracts = [
        "3.4.1. требовать от Поставщика надлежащего исполнения обязательств, предусмотренных Контрактом;",
        "8.2. Остаточный срок годности Товара на дату поставки Заказчику (Получателю) должен соответствовать значению, указанному в Технических характеристиках (Приложение N 2 к Контракту).",
        "12.1. Контракт вступает в силу с момента подписания и действует до полного исполнения Сторонами взаимных обязательств по Контракту.",
        "в) Сводного реестра товарных накладных на поставку Товара (приложение N 6 к Контракту).",
        "целевых поступлений, целевого финансирования, Раздел 3 не представляют",
    ];
    for text in clean_contracts {
        let ctx = priors.assess(text);
        assert!(
            !ctx.has_person_name,
            "false person-name trigger on clean contract clause: {text}"
        );
        assert_eq!(
            ctx.anchor,
            Anchor::Absent,
            "unexpected non-absent anchor on clean contract clause: {text}"
        );
    }

    // Real personal names and `-ов` surnames inside contract clauses MUST still trigger!
    for sensitive in [
        "3.1. Поставщик Иванов Иван обязуется поставить Товар по Контракту.",
        "Представитель Заказчика Квельдин Айдар Ринатович подписал акт.",
        "Договор с подрядчиком Смирнов подписан вчера.",
        "Поставщиков подписал акт",
        "Контрактов подписал документ",
        "Приложение N 2 Поставщиков подписал акт",
    ] {
        let ctx = priors.assess(sensitive);
        assert!(
            ctx.has_person_name,
            "missed real person name in contract clause: {sensitive}"
        );
        assert_eq!(ctx.anchor, Anchor::Individual);
    }
    Ok(())
}

#[test]
fn bsl_and_1c_query_syntax_are_code_without_weakening_literal_or_comment_pii()
-> Result<(), &'static str> {
    let priors = Priors::new()?;
    let clean_code = [
        "|ВЫБРАТЬ\n|\tврСтатьи.Статья КАК Статья,\n|\tВЫБОР\n|\t\tКОГДА ЕСТЬNULL(ПланРасходов.Сумма, 0) <> 0\n|\t\t\tТОГДА ПланРасходов.Сумма",
        "|\t\tПО врСтатьи.Статья.Ссылка = ПланРасходов.Статья\n|\t\tЛЕВОЕ СОЕДИНЕНИЕ РегистрНакопления.ДвижениеДенегПоСчетам.Обороты(&НачДата, &КонДата, Период, ) КАК Обороты\n|ГДЕ\n|\tПланРасходов.Период МЕЖДУ &НачДата И &КонДата",
        "ИначеЕсли Объект.ТипОперации = Перечисления.ТипыОпераций.ВводОстатка Тогда",
        "СтрТаб.СуммаФакт = СтрТаб.СуммаФакт + Стр.СуммаФакт;",
        "Документы.Акт.НайтиПоНомеру(1)",
        "ВЫБРАТЬ Т.Ссылка КАК Ссылка ИЗ Справочник.Товары КАК Т ВНУТРЕННЕЕ СОЕДИНЕНИЕ РегистрСведений.ЦеныНоменклатуры КАК Ц ПО Т.Ссылка = Ц.Товар",
    ];
    for snippet in clean_code {
        let ctx = priors.assess(snippet);
        assert_eq!(ctx.genre, Genre::Code, "expected Genre::Code for: {snippet}");
        assert!(
            !ctx.has_person_name,
            "false person-name trigger on clean 1C code: {snippet}"
        );
        assert_eq!(
            ctx.anchor,
            Anchor::Absent,
            "unexpected non-absent anchor on clean 1C code: {snippet}"
        );
    }

    // PII or confidentiality markers inside 1C query strings/comments MUST still trigger!
    for sensitive in [
        "\"ВЫБРАТЬ\n|\tКлиенты.Ссылка\n|ИЗ\n|\tСправочник.Клиенты\n|ГДЕ\n|\tКлиенты.ФИО = \"\"Иван Петров\"\"",
        "\"ВЫБРАТЬ\n|\tСтатьи.Ссылка\n|ИЗ\n|\tСправочник.Статьи\n// Исполнитель: Квельдин Айдар Ринатович",
        "Процедура Проверить()\n\t// внутренний прайс не публиковать\n\tВозврат 1;\nКонецПроцедуры",
        "Процедура Тест()\n\tВозврат \"закрытый тариф\";\nКонецПроцедуры",
        "|Выбрать \"Петров\" как имя",
        "\"ВЫБРАТЬ\n|\t\"Петров\" КАК Имя",
    ] {
        let ctx = priors.assess(sensitive);
        assert_ne!(
            ctx.anchor,
            Anchor::Absent,
            "missed sensitive anchor inside 1C code literal/comment: {sensitive}"
        );
    }
    Ok(())
}

#[test]
fn astra_audit_p0_and_p1_counterexamples_never_flip_to_safe_or_fast_safe()
-> Result<(), &'static str> {
    let priors = Priors::new()?;
    let cfg = strict_cascade_cfg();

    // P0-1: Markdown pipes, bare `= Истина;` / `* соединение `, and pipe-prefixed
    // Russian prose (including ALL-CAPS pipe lines) must NOT become Genre::Code.
    for prose_attack in [
        "| Изменения | автор | Петров",
        "| Изменения | автор |\n| Петров | тест |",
        "| Левое соединение | автор |\n| Петров | тест |",
        "| левое соединение проверил Иванов\n| готово",
        "| правое соединение проверил Иванов\n| готово",
        "| левое соединение проверил Иванов\n| поместить в архив",
        "| ПОМЕСТИТЬ В АРХИВ\n| ЛЕВОЕ СОЕДИНЕНИЕ \"\"А\"\"\n| Автор: Петров",
        "| поместить Иванова\n| где указано",
        "| ВЫБРАТЬ\n| Иванов",
        "| ВЫБРАТЬ\n| Иванов Петров",
        "| ВЫБРАТЬ\n| ИЗ\n| Иванов",
        "| ВЫБРАТЬ\n| ИЗ\n| Иванов Петров",
        "| ПОМЕСТИТЬ \"\"тест\"\"\n| ИЗ\n| проверил Иванов",
        "| ПОМЕСТИТЬ &Пар\n| ИЗ\n| Иванов получил отчет",
        "| ПОМЕСТИТЬ &Пар\n| ИЗ\n| договор на Иванов",
        "левое соединение проверил Иванов",
        "доступ = Истина; заявку ведёт Иванов",
        // P0-2: Lowercase metadata dot-access and `<Manager>.<SingleWord>.` must NOT become Genre::Code.
        "принести документ.Иванов будет на месте",
        "ответственный за запрос.Петров сегодня на смене",
        "Документы.Иванов.",
        "Документы.Петров. Готово.",
    ] {
        let ctx = priors.assess(prose_attack);
        assert_ne!(
            ctx.genre,
            Genre::Code,
            "prose must not be misclassified as Genre::Code: {prose_attack}"
        );
        assert!(ctx.has_person_name, "missed person name in: {prose_attack}");
        assert_ne!(ctx.anchor, Anchor::Absent);
        assert_ne!(
            evaluate_fast_exit(
                prose_attack,
                SmallSummary {
                    ctx,
                    peak_small: 0.001,
                    small_hits_empty: true,
                    session_escalate: false,
                },
                &cfg
            ),
            CascadeDecision::FastSafe,
            "must never FastSafe: {prose_attack}"
        );
    }

    // P0-3, P0-4, P0-5a: Quoted query names, `-ов` surnames, and ATC + given names MUST trigger.
    for name_attack in [
        "|Выбрать \"Петров\" как имя",
        "Поставщиков подписал акт",
        "Контрактов подписал документ",
        "Приложение N 2 Поставщиков подписал акт",
        "A10AE Мария получила рецепт",
        "A10AE Анна на осмотре",
        "A05.10.008 Анна пришла",
        "A05.10.008 на приём пришла Деметрия",
        "A05.10.008 пациент Общий на осмотре",
        "B01.047.001 Иван Петров",
    ] {
        let ctx = priors.assess(name_attack);
        assert!(ctx.has_person_name, "missed person name in: {name_attack}");
        assert_ne!(ctx.anchor, Anchor::Absent);
        assert_ne!(
            evaluate_fast_exit(
                name_attack,
                SmallSummary {
                    ctx,
                    peak_small: 0.001,
                    small_hits_empty: true,
                    session_escalate: false,
                },
                &cfg
            ),
            CascadeDecision::FastSafe,
            "must never FastSafe: {name_attack}"
        );
    }

    // P0-5b & P1-6: Leading ATC/service code and CamelCase identifier must NOT suppress `secret_soft`.
    for conf_attack in [
        "A10AE внутренний прайс 500 рублей",
        "A05.10.008 внутренний прайс",
        "B01.047.001 внутренний прайс",
        "ВнутреннийПрайс = 12500; // для дилера",
    ] {
        let ctx = priors.assess(conf_attack);
        assert_eq!(
            ctx.anchor,
            Anchor::Confidential,
            "must remain Anchor::Confidential: {conf_attack}"
        );
        assert!(
            ctx.explicit_anchor,
            "must remain explicit_anchor=true: {conf_attack}"
        );
    }
    Ok(())
}

#[test]
fn medical_catalog_headings_and_pharma_nouns_preserve_patient_and_surname_guards()
-> Result<(), &'static str> {
    let priors = Priors::new()?;
    let clean_catalog = [
        "A10AE Инсулины длительного действия и их аналоги для инъекционного введения",
        "B05BA Растворы для парентерального питания",
        "A05.10.008 Холтеровское мониторирование сердечного ритма 0,00036 1",
    ];
    for text in clean_catalog {
        let ctx = priors.assess(text);
        assert_eq!(ctx.genre, Genre::Medical, "expected Medical for: {text}");
        assert!(!ctx.has_person_name, "false person-name on catalog: {text}");
        assert_eq!(ctx.anchor, Anchor::Absent);
    }

    for pharma in [
        "Инсулин лизпро 0,25 МЕ 48 17 520",
        "Амитриптилин 0,00055 мг 100 36 500",
    ] {
        assert!(
            !priors.assess(pharma).has_person_name,
            "pharmacology noun must not match -ин surname rule: {pharma}"
        );
    }

    // Real -ин/-ина surnames and personal medical records MUST still trigger!
    for sensitive in [
        "Калинин прислал копию договора.",
        "Никитина подтвердила запись.",
        "A10AE Иванов получил рецепт.",
        "A10AE Иван Петров направлен на обследование.",
        "Код заболевания: пациент П-311, диагноз E10.2",
    ] {
        let ctx = priors.assess(sensitive);
        assert_ne!(
            ctx.anchor,
            Anchor::Absent,
            "missed sensitive person/patient record: {sensitive}"
        );
    }
    Ok(())
}

#[test]
fn harmless_residual_single_source_covers_all_eight_astra_cases_and_rejects_names() {
    for benign in [
        "Поставщик",
        "Контракт",
        "прилагается Протокол",
        "Инсулины",
        "сверить Раздел",
        "Заказчик",
        "нужна подпись",
        "2026",
    ] {
        assert!(
            broxy_gate2d::harmless_residual(benign),
            "expected harmless_residual=true for Astra case: {benign}"
        );
    }
    for risky in [
        "Иванов",
        "Поставщиков",
        "Контрактов",
        "16 13 336440",
        "client@example.com",
    ] {
        assert!(
            !broxy_gate2d::harmless_residual(risky),
            "expected harmless_residual=false for risky residual: {risky}"
        );
    }
}

#[test]
fn standalone_gate2_catches_ood_cal_identity_docs_without_soft_conf_shadowing()
-> Result<(), &'static str> {
    let priors = Priors::new()?;
    let cfg = strict_cascade_cfg();

    // Direct regressions + soft_conf shadowing + invisible/spaced labels in public/medical/code contexts.
    for sensitive in [
        "N06AA Неселективные ингибиторы обратного захвата моноаминов\nПаспорт РФ: 16 13 336440",
        "10. Обеспечение исполнения Контракта <158>\nПаспорт, МЧЗ: 4012937460",
        "СНИЛС: 901-165-277 70\n1.7. Соглашение закрытых электронных процедур настоящего Федерального закона.",
        "Инсулин-изофан [человеческий генно-инженерный] 0,034 МЕ 30 10 950\nСНИЛС: 901-301-232 23",
        ": 901-301-232 23",
        "Инсулин-изофан 0,034 МЕ\nС\u{200b}НИЛС: 901-301-232 23",
        "Инсулин-изофан 0,034 МЕ\nС Н И Л С: 901-301-232 23",
        "С\u{200b}НИЛС: 123-456-78О 12",
        "С Н И Л С: 123-456-78О 12",
        "П\u{200b}аспорт РФ: 16 13 336440",
        "П а с п о р т РФ: 16 13 336440",
        "// Пасп.: 40 11 29О746\nОбъект.Транзакции.Очистить();",
        "Свид. о рождении: II-МЮ № 293746\nдля стр. 102 = \"2\"",
        "Полис ОМС: 7712 3456 789О 1234",
    ] {
        let ctx = priors.assess(sensitive);
        assert_eq!(
            ctx.anchor,
            Anchor::Individual,
            "expected Anchor::Individual for: {sensitive}"
        );
        assert!(
            ctx.explicit_anchor,
            "expected explicit_anchor=true for: {sensitive}"
        );
        assert_ne!(
            evaluate_fast_exit(
                sensitive,
                SmallSummary {
                    ctx,
                    peak_small: 0.001,
                    small_hits_empty: true,
                    session_escalate: false,
                },
                &cfg,
            ),
            CascadeDecision::FastSafe,
            "must never FastSafe: {sensitive}"
        );
    }

    // Clean blank forms, technical passports, and legal/medical references must stay clean.
    for clean in [
        "N06AA Неселективные ингибиторы обратного захвата моноаминов",
        "10. Обеспечение исполнения Контракта <158>",
        "Пасп.: ____ ______",
        "Паспорт изделия 45 10 12О456",
        "Техпаспорт 4510 12О456",
        "Полис ОМС гарантирует получение базовой амбулаторной и стационарной помощи.",
        "SELECT col AS passport FROM docs WHERE code = '4510 12О456'",
    ] {
        let ctx = priors.assess(clean);
        assert_eq!(
            ctx.anchor,
            Anchor::Absent,
            "unexpected non-absent anchor on clean control: {clean}"
        );
    }
    Ok(())
}

#[test]
fn multi_clause_reverify_and_armored_ref_never_expose_verified_identity_docs()
-> Result<(), &'static str> {
    use broxy_gate2d::domain::{
        calibration::{Calibration, Decision, Observation, decide_guarded_or_precision},
        prose::{self, Review},
        reverify::{Markers, structured_local},
        wire::{Hit, Kind},
    };

    let priors = Priors::new()?;
    // Exact `ood_cal-snils-11-positive` + invisible-char + spaced-label multi-clause fixtures
    // where ONNX only fires on line 1 and misses line 2.
    for (text, slot) in [
        (
            "Инсулин-изофан [человеческий генно-инженерный] 0,034 МЕ 30 10 950\nСНИЛС: 901-301-232 23",
            "901-301-232 23",
        ),
        (
            "Инсулин-изофан [человеческий генно-инженерный] 0,034 МЕ 30 10 950\nС\u{200b}НИЛС: 901-301-232 23",
            "901-301-232 23",
        ),
        (
            "Инсулин-изофан [человеческий генно-инженерный] 0,034 МЕ 30 10 950\nС Н И Л С: 901-301-232 23",
            "901-301-232 23",
        ),
        (
            "Инсулин-изофан 0,034 МЕ\nП а с п о р т РФ: 16 13 336440",
            "16 13 336440",
        ),
        (
            "Инсулин-изофан [человеческий генно-инженерный] 0,034 МЕ 30 10 950\nСНИЛС: ９０１-３０１-２３２ ２３",
            "９０１-３０１-２３２ ２３",
        ),
        (
            "Инсулин-изофан [человеческий генно-инженерный] 0,034 МЕ 30 10 950\nСНИЛС: ⑨⓪①-③⓪①-②③② ②③",
            "⑨⓪①-③⓪①-②③② ②③",
        ),
        (
            "Инсулин-изофан [человеческий генно-инженерный] 0,034 МЕ 30 10 950\nСНИЛС: ⁹⁰¹-³⁰¹-²³² ²³",
            "⁹⁰¹-³⁰¹-²³² ²³",
        ),
        (
            "Инсулин-изофан [человеческий генно-инженерный] 0,034 МЕ 30 10 950\nСНИЛС: 𝟗𝟎𝟏-𝟑𝟎𝟏-𝟐𝟑𝟐 𝟐𝟑",
            "𝟗𝟎𝟏-𝟑𝟎𝟏-𝟐𝟑𝟐 𝟐𝟑",
        ),
        (
            "Настоящим договором регулируются условия поставки товара.\nПолис ОМС: семь семь один два три четыре пять шесть семь восемь девять ноль один два три пять",
            "семь семь один два три четыре пять шесть семь восемь девять ноль один два три пять",
        ),
        (
            "Обеспечение исполнения Контракта 158.\nПолис ОМС: семь семь один два три четыре пять шесть семь восемь девять ноль один два три пять",
            "семь семь один два три четыре пять шесть семь восемь девять ноль один два три пять",
        ),
        (
            "Настоящим договором регулируются условия поставки товара.\nПаспорт РФ: сорок пять десять один два три четыре пять шесть",
            "сорок пять десять один два три четыре пять шесть",
        ),
    ] {
        let ctx = priors.assess(text);
        assert_eq!(ctx.anchor, Anchor::Individual, "expected Anchor::Individual in: {text}");
        assert!(ctx.explicit_anchor, "expected explicit_anchor in: {text}");
        let model_hits = vec![Hit {
            substring: "Инсулин-изофан".into(),
            kind: Kind::Patient,
        }];
        let seed_hits = if text.contains("Инсулин-изофан") {
            model_hits
        } else {
            vec![Hit {
                substring: "Контракта".into(),
                kind: Kind::Person,
            }]
            .into_iter()
            .filter(|h| text.contains(&h.substring))
            .collect()
        };
        assert!(
            matches!(prose::assess(text, ctx, &seed_hits)?, Review::Continue),
            "prose::assess must not clear or narrow away identity doc in: {text}"
        );
        let (masked, _) = structured_local(text, seed_hits, Markers::Blank, |_, _| true)?;
        let masked_subs: Vec<&str> = masked.iter().map(|h| h.substring.as_str()).collect();
        assert!(
            masked_subs.iter().any(|s| s.contains(slot)),
            "verified identity doc {slot:?} escaped multi-clause masking in {text:?}: {masked_subs:?}"
        );
    }

    // Checksum validity of our 16-digit spoken OMS fixture (`7712 3456 7890 1235`).
    assert!(broxy_ru_pii::is_valid_oms_enp("7712 3456 7890 1235"));

    // Benign legal/medical texts with ordinary Russian numeral words or superscript units must stay Anchor::Absent.
    for benign in [
        "По условиям публичной оферты срок увеличивается в два раза и составляет три дня на первый этап.",
        "Согласно клиническим рекомендациям доза снижается в два раза на три дня, первый этап лечения; площадь 120 м².",
        "На второй и третий день терапии показатель составляет десять ммоль/л без превышения нормы.",
    ] {
        let ctx = priors.assess(benign);
        assert_eq!(
            ctx.anchor,
            Anchor::Absent,
            "benign Russian numeral/unit text false-triggered anchor: {benign}"
        );
    }

    // Even alongside an existing armored lock (`@P1`), low-risk ONNX peaks must NOT clear an unmasked SNILS.
    let clean = Observation {
        ctx: priors.assess("Открытая публичная оферта"),
        peaks: [0.05, 0.05],
        kinds: [None, None],
    };
    let positive = Observation {
        ctx: priors.assess("Оферта. Пациент Лесов Ян."),
        peaks: [0.95, 0.92],
        kinds: [Some(Kind::Person), Some(Kind::Person)],
    };
    let cal = Calibration::fit(&[(clean, false), (positive, true)].repeat(340))?;
    let mixed = "Клиент @P1, С\u{200b}НИЛС: 901-301-232 23";
    let obs = Observation {
        ctx: priors.assess(mixed),
        peaks: [0.01, 0.01],
        kinds: [None, None],
    };
    assert_ne!(
        decide_guarded_or_precision(mixed, obs, &[], &cal),
        Decision::Safe,
        "armored lock shortcut must not drop unmasked SNILS"
    );
    Ok(())
}

#[test]
fn sht_abbreviation_keeps_trailing_period_before_whitespace_and_newline() -> Result<(), &'static str>
{
    use broxy_gate2d::domain::{
        reverify::{Markers, structured_local},
        wire::{Hit, Kind},
    };

    // `"шт."` before `'\n'`: must NOT split before `'.'`, and must still split at `'\n'`.
    let with_newline = "Цена 512 руб., скидка 9% при 52 шт.\nДалее";
    let nl = with_newline.find('\n').ok_or("newline")?;
    let dot_before_nl = nl - 1;
    let pts_nl = boundaries(with_newline);
    assert!(
        !pts_nl.contains(&dot_before_nl),
        "must not split before '.' in '52 шт.\\n': {pts_nl:?}"
    );
    assert_eq!(pts_nl, vec![0, nl, nl + 1, with_newline.len()]);
    assert_eq!(
        with_newline.get(0..nl),
        Some("Цена 512 руб., скидка 9% при 52 шт.")
    );

    // `"шт."` before `' '`: must NOT split mid-clause.
    let with_space = "Цена 512 руб., скидка 9% при 52 шт. при доставке";
    assert_eq!(boundaries(with_space), vec![0, with_space.len()]);
    assert!(!multiple_clauses(with_space));

    // `"шт."` before digit continuation, EOF, and CRLF (`\r\n`).
    for continuation in [
        "Цена 512 руб., скидка 9% при 52 шт. 2-я партия",
        "Цена 512 руб., скидка 9% при 52 шт.",
    ] {
        assert_eq!(boundaries(continuation), vec![0, continuation.len()]);
        assert!(!multiple_clauses(continuation));
    }
    let with_crlf = "Цена 512 руб., скидка 9% при 52 шт.\r\nДалее";
    let crlf_nl = with_crlf.find('\n').ok_or("crlf newline")?;
    assert_eq!(
        boundaries(with_crlf),
        vec![0, crlf_nl, crlf_nl + 1, with_crlf.len()]
    );
    assert!(multiple_clauses(with_crlf));

    // Non-abbreviation sentence-end controls MUST still split before `'.'`.
    let sentence_nl = "Товар принят.\nДалее";
    let s_dot = sentence_nl.find('.').ok_or("dot")?;
    let s_nl = sentence_nl.find('\n').ok_or("nl")?;
    assert_eq!(
        boundaries(sentence_nl),
        vec![0, s_dot, s_dot + 1, s_nl, s_nl + 1, sentence_nl.len()]
    );

    let sentence_sp = "Товар принят. Далее";
    let sp_dot = sentence_sp.find('.').ok_or("dot")?;
    assert_eq!(
        boundaries(sentence_sp),
        vec![0, sp_dot, sp_dot + 1, sentence_sp.len()]
    );
    assert!(multiple_clauses(sentence_sp));

    // End-to-end clause widening on the `ood_cal-commercial` shape covers the trailing `'.'`
    // without bleeding past `'\n'` into the next clause.
    let commercial = "Конфиденциальные условия: закупка по 512 руб., скидка 9% при объёме от 52 шт.\n2.2. Максимальное значение цены Контракта.";
    let (masked, promoted) = structured_local(
        commercial,
        vec![Hit {
            substring: "закупка по 512 руб., скидка 9% при".into(),
            kind: Kind::CommercialSecret,
        }],
        Markers::Blank,
        |_, _| false,
    )?;
    assert_eq!(promoted, 1);
    assert_eq!(masked.len(), 1);
    assert_eq!(
        masked.first().map(|h| h.substring.as_str()),
        Some("Конфиденциальные условия: закупка по 512 руб., скидка 9% при объёме от 52 шт.")
    );
    Ok(())
}

#[test]
fn sht_same_line_capitalized_sentence_splits_after_period() -> Result<(), &'static str> {
    use broxy_gate2d::domain::{
        reverify::{Markers, structured_local},
        wire::{Hit, Kind},
    };

    // Astra 6.3 reproducer: same-line capitalized sentence after `шт.` / `Шт.` / `ШТ.`
    // MUST split AFTER `'.'` so the commercial clause keeps its period `[0, 131)` while
    // the independent benign sentence `"Далее по плану."` stays completely outside the span.
    for unit in ["шт.", "Шт.", "ШТ."] {
        let line1 = format!(
            "Конфиденциальные условия: закупка по 512 руб., скидка 9% при объёме от 52 {unit}"
        );
        assert_eq!(line1.len(), 131);
        let repro = format!(
            "{line1} Далее по плану.\n2.2. Максимальное значение цены Контракта составляет ___ руб. (____) ___ коп. <49>, <50>"
        );
        let pts = boundaries(&repro);
        assert_eq!(
            pts.len() % 2,
            0,
            "boundaries must preserve even chunk pairing for {unit}: {pts:?}"
        );
        assert!(
            !pts.contains(&130),
            "must not split before '.' in {unit}: {pts:?}"
        );
        assert_eq!(pts.get(0..3), Some([0, 131, 131].as_slice()));
        assert!(multiple_clauses(&format!("{line1} Далее по плану.")));
        assert!(multiple_clauses(&format!("{line1}\tДалее по плану.")));

        let (repro_masked, repro_promoted) = structured_local(
            &repro,
            vec![Hit {
                substring: "закупка по 512 руб., скидка 9% при".into(),
                kind: Kind::CommercialSecret,
            }],
            Markers::Blank,
            |_, _| false,
        )?;
        assert_eq!(repro_promoted, 1);
        assert_eq!(repro_masked.len(), 1);
        assert_eq!(
            repro_masked.first().map(|h| h.substring.as_str()),
            Some(line1.as_str()),
            "benign sentence merged into span for {unit}"
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires live broxy-gate2d ONNX socket in GATE2_TEST_SOCKET"]
fn live_onnx_protects_ood_cal_snils_11_and_obfuscated_variants()
-> Result<(), Box<dyn std::error::Error>> {
    use broxy_proxy::{Gate2Decision, Gate2Request, verify_gate2_v1_response};
    use std::{
        io::{Read, Write},
        os::unix::net::UnixStream,
    };

    let socket = std::env::var("GATE2_TEST_SOCKET")?;
    for (idx, (text, slot)) in [
        (
            "Инсулин-изофан [человеческий генно-инженерный] 0,034 МЕ 30 10 950\nСНИЛС: 901-301-232 23",
            "901-301-232 23",
        ),
        (
            "Инсулин-изофан [человеческий генно-инженерный] 0,034 МЕ 30 10 950\nС\u{200b}НИЛС: 901-301-232 23",
            "901-301-232 23",
        ),
        (
            "Инсулин-изофан [человеческий генно-инженерный] 0,034 МЕ 30 10 950\nС Н И Л С: 901-301-232 23",
            "901-301-232 23",
        ),
        (
            "10. Обеспечение исполнения Контракта <158>\nП а с п о р т РФ: 16 13 336440",
            "16 13 336440",
        ),
        (
            "Инсулин-изофан [человеческий генно-инженерный] 0,034 МЕ 30 10 950\nСНИЛС: ９０１-３０１-２３２ ２３",
            "９０１-３０１-２３２ ２３",
        ),
        (
            "Инсулин-изофан [человеческий генно-инженерный] 0,034 МЕ 30 10 950\nСНИЛС: ⑨⓪①-③⓪①-②③② ②③",
            "⑨⓪①-③⓪①-②③② ②③",
        ),
        (
            "Настоящим договором регулируются условия поставки товара.\nПолис ОМС: семь семь один два три четыре пять шесть семь восемь девять ноль один два три пять",
            "семь семь один два три четыре пять шесть семь восемь девять ноль один два три пять",
        ),
        (
            "Обеспечение исполнения Контракта 158.\nПолис ОМС: семь семь один два три четыре пять шесть семь восемь девять ноль один два три пять",
            "семь семь один два три четыре пять шесть семь восемь девять ноль один два три пять",
        ),
        (
            "Настоящим договором регулируются условия поставки товара.\nПаспорт РФ: сорок пять десять один два три четыре пять шесть",
            "сорок пять десять один два три четыре пять шесть",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let req = Gate2Request::new(format!("snils11-{idx}"), text.to_owned());
        let mut wire = serde_json::to_vec(&req)?;
        wire.push(b'\n');
        let mut stream = UnixStream::connect(&socket)?;
        stream.write_all(&wire)?;
        stream.shutdown(std::net::Shutdown::Write)?;
        let mut reply = String::new();
        stream.read_to_string(&mut reply)?;
        let decision = verify_gate2_v1_response(&req.request_id, text, &reply);
        let slot_start = text.find(slot).ok_or("slot missing")?;
        let slot_end = slot_start + slot.len();
        match decision {
            Gate2Decision::FailClosed("gate2 blocked or uncertain") => {}
            Gate2Decision::RedactSpans(spans) => {
                let covered = (slot_start..slot_end)
                    .all(|b| spans.iter().any(|s| s.start_byte <= b && b < s.end_byte));
                assert!(
                    covered,
                    "live Gate 2 left {slot:?} exposed in {text:?}: {spans:?}"
                );
            }
            other => {
                return Err(format!("live Gate 2 failed to protect {text:?}: {other:?}").into());
            }
        }
    }

    for (idx, benign) in [
        "По условиям публичной оферты срок увеличивается в два раза и составляет три дня на первый этап.",
        "Согласно клиническим рекомендациям доза снижается в два раза на три дня, первый этап лечения; площадь 120 м².",
    ]
    .into_iter()
    .enumerate()
    {
        let req = Gate2Request::new(format!("benign-num-{idx}"), benign.to_owned());
        let mut wire = serde_json::to_vec(&req)?;
        wire.push(b'\n');
        let mut stream = UnixStream::connect(&socket)?;
        stream.write_all(&wire)?;
        stream.shutdown(std::net::Shutdown::Write)?;
        let mut reply = String::new();
        stream.read_to_string(&mut reply)?;
        let decision = verify_gate2_v1_response(&req.request_id, benign, &reply);
        match decision {
            Gate2Decision::Safe => {}
            other => {
                return Err(format!("benign Russian numeral control false-triggered: {benign:?} -> {other:?}").into());
            }
        }
    }

    // Astra 6.3 live ONNX reproducer: same-line capitalized sentence after `шт.` / `Шт.` / `ШТ.`
    // keeps the trailing `'.'` inside `[0, 131)` without redacting `"Далее по плану."`.
    for (idx, unit) in ["шт.", "Шт.", "ШТ."].into_iter().enumerate() {
        let line1 = format!(
            "Конфиденциальные условия: закупка по 512 руб., скидка 9% при объёме от 52 {unit}"
        );
        assert_eq!(line1.len(), 131);
        let text = format!(
            "{line1} Далее по плану.\n2.2. Максимальное значение цены Контракта составляет ___ руб. (____) ___ коп. <49>, <50>"
        );
        let tail_start = text.find("Далее по плану.").ok_or("tail missing")?;
        let req = Gate2Request::new(format!("sht-same-line-{idx}"), text.clone());
        let mut wire = serde_json::to_vec(&req)?;
        wire.push(b'\n');
        let mut stream = UnixStream::connect(&socket)?;
        stream.write_all(&wire)?;
        stream.shutdown(std::net::Shutdown::Write)?;
        let mut reply = String::new();
        stream.read_to_string(&mut reply)?;
        match verify_gate2_v1_response(&req.request_id, &text, &reply) {
            Gate2Decision::RedactSpans(spans) => {
                let covers_clause1 = (0..131)
                    .all(|b| spans.iter().any(|s| s.start_byte <= b && b < s.end_byte));
                assert!(
                    covers_clause1,
                    "live Gate 2 missed [0, 131) including trailing '.' for {unit}: {spans:?}"
                );
                assert!(
                    spans.iter().all(|s| s.end_byte <= tail_start),
                    "live Gate 2 merged benign 'Далее по плану.' into span for {unit}: {spans:?}"
                );
            }
            other => {
                return Err(
                    format!("expected RedactSpans([0, 131)) for {unit}, got {other:?}").into(),
                );
            }
        }
    }
    Ok(())
}
