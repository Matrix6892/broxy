use broxy_gate2d::domain::{
    adjudicate::{Anchor, Genre, Priors, boundaries, strictest, viterbi},
    wire::Kind,
};
#[test]
fn policy_does_not_turn_public_words_into_permission() -> Result<(), &'static str> {
    let priors = Priors::new()?;
    let a = priors.assess("Референсный интервал Hb 130–160 г/л");
    assert_eq!(a.anchor, Anchor::Absent);
    assert_eq!(a.genre, Genre::Medical);
    for s in [
        "Норма Hb 130–160 г/л. Пациент выписан.",
        "Публичная оферта. Особая скидка только для партнёра.",
        "Тариф. Согласовал Лисов Ян.",
        "Оферта. Клиент @P1.",
    ] {
        assert_ne!(priors.assess(s).anchor, Anchor::Absent);
    }
    Ok(())
}
#[test]
fn separate_real_sentences_but_not_addresses_or_initials() -> Result<(), &'static str> {
    let s = "И.О. Власов, г. Тула, ул. Леса, д. 8, с. Зимнее. Ст. 152-ФЗ. ООО «Лист». Итог.";
    let ends = boundaries(s);
    for marker in ["Зимнее.", "152-ФЗ.", "«Лист».", "Итог."] {
        assert!(ends.contains(&(s.find(marker).ok_or("fixture")? + marker.len() - 1)));
    }
    assert_eq!(ends.len(), 10);
    Ok(())
}
#[test]
fn lattice_and_viterbi() -> Result<(), &'static str> {
    use Kind::*;
    let order = [Person, Address, Employee, CommercialSecret, Patient];
    for (i, &a) in order.iter().enumerate() {
        for &b in order.iter().skip(i) {
            assert_eq!(strictest(a, b), b);
            assert_eq!(strictest(b, a), b);
        }
    }
    let mut data = vec![-10.; 22];
    for (i, score) in [(0, 0.), (1, 4.), (2, 9.), (13, 9.)] {
        *data.get_mut(i).ok_or("invalid emission index")? = score;
    }
    let out = viterbi(&data, &[(0, 2), (2, 4)])?;
    let value = |i: usize| out.get(i).ok_or("missing emission");
    assert!(value(1)? > value(2)?);
    assert!(value(13)? > value(11)?);
    assert!(viterbi(&[f32::NAN; 11], &[(0, 1)]).is_err());
    Ok(())
}
#[test]
fn refuses_invalid_fit_and_protects_anchors() -> Result<(), &'static str> {
    use broxy_gate2d::domain::calibration::{Calibration, Decision, Observation};
    let p = Priors::new()?;
    let clean = Observation {
        ctx: p.assess("Открытая публичная оферта"),
        peaks: [0.82, 0.75],
        kinds: [None, None],
    };
    let positive = Observation {
        ctx: p.assess("Оферта. Пациент Лесов Ян."),
        ..clean
    };
    assert!(Calibration::fit(&[(clean, false)]).is_err());
    let rows = [(clean, false), (positive, true)].repeat(340);
    let model = Calibration::fit(&rows)?;
    model.validate()?;
    assert_eq!(model.predict(clean), Decision::Safe);
    assert_ne!(model.predict(positive), Decision::Safe);
    assert_eq!(
        model.predict(Observation {
            peaks: [f32::NAN, 0.1],
            ..clean
        }),
        Decision::Block
    );
    Ok(())
}

#[test]
fn overlapping_occurrences_take_the_more_sensitive_class() -> Result<(), &'static str> {
    use broxy_gate2d::domain::{
        reverify::{Markers, structured},
        wire::Hit,
    };
    let text = "Ян и Ян Борисов. Далее {{ref:sec_FAKE}}.";
    let hits = vec![
        Hit {
            substring: "Ян".into(),
            kind: Kind::Employee,
        },
        Hit {
            substring: "Ян Борисов".into(),
            kind: Kind::Patient,
        },
    ];
    let (out, n) = structured(text, hits, Markers::Codes, |s| s.contains("[M]"))?;
    assert_eq!(n, 0);
    assert!(
        out.iter()
            .any(|h| h.kind == Kind::Patient && h.substring == "Ян Борисов")
    );
    let forged = vec![Hit {
        substring: "sec_FAKE".into(),
        kind: Kind::Person,
    }];
    assert!(structured(text, forged, Markers::Codes, |_| true).is_err());
    Ok(())
}

#[test]
fn bridge_space_inside_an_entity_only() -> Result<(), &'static str> {
    use broxy_gate2d::domain::{
        reverify::{Markers, structured},
        wire::Hit,
    };
    let hits = || {
        ["Ян", "Зимов"]
            .map(|s| Hit {
                substring: s.to_owned(),
                kind: Kind::Person,
            })
            .into()
    };
    for (text, n) in [
        ("Ян Зимов", 1),
        ("Ян @P1 Зимов", 2),
        ("Ян\nЗимов", 2),
        ("Ян и Зимов", 2),
    ] {
        let (h, _) = structured(text, hits(), Markers::Blank, |_| true)?;
        assert_eq!(h.len(), n);
        if n == 1 {
            assert!(h.iter().any(|hit| hit.substring == text));
        }
    }
    Ok(())
}

#[test]
fn preserve_initials_and_never_join_through_a_lock() -> Result<(), &'static str> {
    use broxy_gate2d::domain::surface::{reinforce, residual_evidence};
    let mut hits = Vec::new();
    let text = "Текст: Анна-Мария де Лес, Л.И. Зимова @P1 {{ref:sec_FAKE}} и Лис.";
    assert!(reinforce(text, &mut hits)? >= 3);
    for name in ["Анна-Мария де Лес", "Л.И. Зимова", "Лис"] {
        assert!(hits.iter().any(|h| h.substring == name));
    }
    assert!(hits.iter().all(|h| !h.substring.contains(['@', '{'])));
    assert!(residual_evidence("новый результат 11.09.2018"));
    assert!(!residual_evidence("пришли на обсуждение и проголосовали."));
    Ok(())
}
#[test]
fn confidentiality_abbreviation_is_a_word() -> Result<(), &'static str> {
    let priors = Priors::new()?;
    assert_eq!(
        priors.assess("Тариф за календарный месяц.").anchor,
        Anchor::Absent
    );
    assert_eq!(
        priors.assess("Условия под НДА.").anchor,
        Anchor::Confidential
    );
    Ok(())
}

#[test]
fn code_literal_or_comment_cannot_use_the_signature_exemption() {
    use broxy_gate2d::domain::surface::declaration;
    for code in [
        "Функция СобратьСтроку(Знач Строка, Режим = Истина) Экспорт",
        "Процедура СделатьШаг(Аргумент,",
    ] {
        assert!(declaration(code));
    }
    for mixed in [
        "Функция Данные(Имя = \"Вася\")",
        "Функция Проба(Параметр) // врач",
        "Функция Иванов(Иван)",
        "Функция Тест(Знач @P1)",
        "Функция Проба(Знач Петров Пётр)",
        "Функция Тест(Код=12345678)",
    ] {
        assert!(!declaration(mixed));
    }
}
#[test]
fn near_miss_does_not_disable_quasi_id() -> Result<(), &'static str> {
    let p = Priors::new()?;
    for text in [
        "Фельдшер и посёлок",
        "аул и гемофилия",
        "село 12.05.2017",
        "42 года провизор",
        "деревня и фенолог",
    ] {
        assert_eq!(p.assess(text).anchor, Anchor::Quasi);
    }
    Ok(())
}

#[test]
fn multi_clause_guard_is_independent_of_final_punctuation() {
    use broxy_gate2d::domain::adjudicate::multiple_clauses;
    for tail in ["", ".", "!", "\n"] {
        assert!(multiple_clauses(&format!("@P1 текст. тайна{tail}")));
        assert!(!multiple_clauses(&format!("г. Тула, ул. Леса{tail}")));
    }
    assert!(!multiple_clauses("  ... ?!\n "));
}

#[test]
fn an_unrelated_name_cannot_clear_a_second_clause() -> Result<(), &'static str> {
    use broxy_gate2d::domain::{
        reverify::{Markers, structured_local},
        wire::Hit,
    };
    let hits = vec![
        Hit {
            kind: Kind::Person,
            substring: "Клён".to_owned(),
        },
        Hit {
            kind: Kind::Person,
            substring: "фрагмент".to_owned(),
        },
    ];
    let (masked, wider) = structured_local(
        "Клён отдыхает. фрагмент и тайна",
        hits,
        Markers::Blank,
        |_, local| local,
    )?;
    assert_eq!(wider, 1);
    assert!(masked.iter().any(|h| h.substring == "фрагмент и тайна"));
    assert!(masked.iter().any(|h| h.substring == "Клён"));
    Ok(())
}

#[test]
fn bsl_multiline_keywords_are_not_person_names_but_string_pii_is() -> Result<(), &'static str> {
    let priors = Priors::new()?;
    let clean_bsl = "Функция СформироватьОтчёт(Знач ДатаНачала, Режим = Истина) Экспорт\n\tВозврат Новый ТаблицаЗначений;\nКонецФункции";
    let clean_ctx = priors.assess(clean_bsl);
    assert_eq!(clean_ctx.genre, Genre::Code);
    assert!(!clean_ctx.has_person_name);
    assert_eq!(clean_ctx.anchor, Anchor::Absent);

    let pii_bsl = "Функция Получить()\n\tВозврат \"Иван Петров\";\nКонецФункции";
    let pii_ctx = priors.assess(pii_bsl);
    assert!(pii_ctx.has_person_name);
    assert_eq!(pii_ctx.anchor, Anchor::Individual);

    let comment_bsl = "Функция Тест()\n\t// Смирнов\n\tВозврат 1;\nКонецФункции";
    assert!(priors.assess(comment_bsl).has_person_name);
    Ok(())
}

#[test]
fn precision_does_not_drop_lowercase_person_hit_in_bsl_literal_or_comment()
-> Result<(), &'static str> {
    use broxy_gate2d::domain::{
        calibration::{Calibration, Decision, Observation, decide_guarded_or_precision},
        wire::Hit,
    };
    let priors = Priors::new()?;
    let clean = Observation {
        ctx: priors.assess("Функция Получить()\n\tВозврат Новый ТаблицаЗначений;\nКонецФункции"),
        peaks: [0.05, 0.05],
        kinds: [None, None],
    };
    let positive = Observation {
        ctx: priors.assess("Функция Получить()\n\tВозврат \"Иван Петров\";\nКонецФункции"),
        peaks: [0.95, 0.92],
        kinds: [Some(Kind::Person), Some(Kind::Person)],
    };
    let rows = [(clean, false), (positive, true)].repeat(340);
    let model = Calibration::fit(&rows)?;

    let bsl_literal = "Функция Получить()\n\tВозврат \"иван петров\";\nКонецФункции";
    let literal_obs = Observation {
        ctx: priors.assess(bsl_literal),
        peaks: [0.82, 0.02],
        kinds: [Some(Kind::Person), None],
    };
    let literal_hits = [Hit {
        substring: "иван петров".to_owned(),
        kind: Kind::Person,
    }];
    assert_eq!(literal_obs.ctx.genre, Genre::Code);
    assert_ne!(
        decide_guarded_or_precision(bsl_literal, literal_obs, &literal_hits, &model),
        Decision::Safe
    );

    let bsl_comment = "Функция Тест()\n\t// смирнов алексей\n\tВозврат 1;\nКонецФункции";
    let comment_obs = Observation {
        ctx: priors.assess(bsl_comment),
        peaks: [0.01, 0.78],
        kinds: [None, Some(Kind::Person)],
    };
    let comment_hits = [Hit {
        substring: "смирнов алексей".to_owned(),
        kind: Kind::Person,
    }];
    assert_eq!(comment_obs.ctx.genre, Genre::Code);
    assert_ne!(
        decide_guarded_or_precision(bsl_comment, comment_obs, &comment_hits, &model),
        Decision::Safe
    );

    // Clean BSL identifier outside literals/comments with no hits remains Safe.
    assert_eq!(
        decide_guarded_or_precision(
            "Функция Получить()\n\tВозврат Новый ТаблицаЗначений;\nКонецФункции",
            clean,
            &[],
            &model
        ),
        Decision::Safe
    );
    Ok(())
}

#[test]
fn promotion_skips_nested_locks_but_rejects_cut_ones() -> Result<(), &'static str> {
    use broxy_gate2d::domain::{
        reverify::{Markers, structured},
        wire::Hit,
    };
    let mask = |s| {
        structured(
            s,
            vec![Hit {
                kind: Kind::Patient,
                substring: "тайна".to_owned(),
            }],
            Markers::Blank,
            |_| false,
        )
    };
    let (masked, wider) = mask("тайна {{ref:opaque@P1}} после")?;
    assert_eq!(wider, 1);
    assert_eq!(masked.len(), 2);
    assert!(
        masked
            .iter()
            .all(|h| matches!(h.substring.as_str(), "тайна" | "после"))
    );
    assert!(mask("тайна {{ref:opaque. продолжение}} после").is_err());
    Ok(())
}
