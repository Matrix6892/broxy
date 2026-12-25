//! Unit and adversarial tests for `ood_cal`-grounded Gate 2 `Context`/`Priors` precision hygiene
//! and all Astra 6.3 XHigh audit counterexamples.

use broxy_gate2d::domain::adjudicate::{Anchor, Genre, Priors};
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
