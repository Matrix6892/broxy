use broxy_gate2d::domain::{
    adjudicate::Priors,
    prose::{Review, assess},
    wire::{Hit, Kind},
};
#[test]
fn distinguish_routine_prose_from_private_evidence() -> Result<(), &'static str> {
    let p = Priors::new()?;
    for s in [
        "Отчёт принят и записан в журнал.",
        "Внутренний диаметр трубы определяет её пропускную способность.",
        "Выпуск доступен на сайте редакции.",
    ] {
        assert!(matches!(assess(s, p.assess(s), &[])?, Review::Clear));
    }
    for s in [
        "Непубличная скидка для клиента 32%",
        "Село и фельдшер",
        "Врач: Лесная Инна",
        "Переведи на счет 333440003",
        "Диагноз: выписка",
        "Вызовите Ивана Лесова",
        "Согласно правилам о возврате, Зорич подал запрос через канцелярию.",
        "По данным протокола, Филат согласовал приказ об оплате.",
        "Персональная надбавка по договору",
        "телефон: семь пять три",
    ] {
        assert!(matches!(assess(s, p.assess(s), &[])?, Review::Continue));
    }
    Ok(())
}
#[test]
fn narrow_name_overreach_preserving_initials_and_addresses() -> Result<(), &'static str> {
    let p = Priors::new()?;
    let text = "Лекцию провела Надежда Зимова по просьбе редакции.";
    let hits = vec![Hit {
        kind: Kind::Employee,
        substring: "провела Надежда Зимова по просьбе".into(),
    }];
    let Review::Names(exact) = assess(text, p.assess(text), &hits)? else {
        return Err("no narrowing");
    };
    assert!(exact.iter().any(|x| x.substring == "Надежда Зимова"));
    assert!(!exact.iter().any(|x| x.substring.contains("просьбе")));
    assert!(
        !exact.iter().any(|x| x.substring == "Лекцию"),
        "sentence-initial common word must not be redacted"
    );
    let addr = "Адрес: ул. Тихая, д. 9";
    let hits = vec![Hit {
        kind: Kind::Address,
        substring: "Тихая".into(),
    }];
    assert!(matches!(
        assess(addr, p.assess(addr), &hits)?,
        Review::Continue
    ));
    Ok(())
}

#[test]
fn no_vote_does_not_clear_name_and_compound_particles() -> Result<(), &'static str> {
    let p = Priors::new()?;
    for text in [
        "Прислали Зорич очередной выпуск журнала.",
        "Утром заехал кто-то из Сен-Гальских.",
    ] {
        assert!(!matches!(assess(text, p.assess(text), &[])?, Review::Clear));
    }
    for name in ["Гизем эл Северов", "Лейла ас-Зимова"] {
        let text = format!("{name} выступила на весеннем концерте.");
        let h = Hit {
            kind: Kind::Person,
            substring: format!("{name} выступила"),
        };
        let Review::Names(v) = assess(&text, p.assess(&text), &[h])? else {
            return Err("missing name");
        };
        assert!(v.iter().any(|x| x.substring == name));
    }
    Ok(())
}

#[test]
fn terminal_initial_belongs_to_the_name_and_role_details_are_not_discarded()
-> Result<(), &'static str> {
    let p = Priors::new()?;
    let text = "Сверку провела Луговая И.В. в пятницу";
    let h = Hit {
        kind: Kind::Person,
        substring: "Луговая И.В. в пятницу".into(),
    };
    let Review::Names(names) = assess(text, p.assess(text), &[h])? else {
        return Err("no name");
    };
    assert!(names.iter().any(|n| n.substring == "Луговая И.В."));
    for text in [
        "В отчёте Луговая И.В., операция у члена семьи",
        "Осмотр ведёт Лесов Пётр в учреждении «Поликлиника №56»",
        "Единственный инженер села Светлово в отпуске",
    ] {
        let h = Hit {
            kind: Kind::Employee,
            substring: text.into(),
        };
        assert!(matches!(
            assess(text, p.assess(text), &[h])?,
            Review::Continue
        ));
    }
    Ok(())
}
