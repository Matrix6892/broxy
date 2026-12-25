//! Multinational RF, CIS, Baltic, historical name detection and regional geography contrast tests.

use broxy_gate2d::domain::{
    adjudicate::{Anchor, Priors},
    prose::{Review, assess},
    wire::{Hit, Kind},
};

#[test]
fn detects_hyphenated_names_compound_patronymics_and_regional_surnames() -> Result<(), &'static str>
{
    let p = Priors::new()?;
    let must_detect = [
        // Hyphenated names & surnames (sentence start & mid-sentence)
        "Магомед-Эмин передал договор в канцелярию.",
        "Али-заде согласовал условия поставки.",
        "Алдын-Сай обратилась в поликлинику.",
        "Бадма-Халгаев направил заявление на перерасчёт.",
        "Сулейманова-кызы подписала акт сверки.",
        "Кара-оол попросил перенести совещание.",
        // Compound Turkic / Caucasian / Tajik patronymics
        "Бекзод Рахимов угли прислал скан паспорта.",
        "Айдана Серик кызы подтвердила запись на приём.",
        "Бакытбек Асанов уулу получил уведомление.",
        "Гасанов оглы оформил доверенность у нотариуса.",
        "Фарида Назарзода уточнила реквизиты перевода.",
        // Single regional surnames at sentence start across RF & CIS
        "Ондар позвонил в диспетчерскую утром.",
        "Монгуш передал ключи от склада.",
        "Куулар запросил копию договора.",
        "Ооржак оформил пропуск на объект.",
        "Рытхэу прислал подписанный протокол.",
        "Неркаги уточнила график отгрузок.",
        "Сэротэтто подтвердил получение посылки.",
        "Бельды направил письмо в бухгалтерию.",
        "Гаглойты сообщил об изменении срока.",
        "Кварацхелия записался на обследование.",
        "Григорян отправил обновлённый реестр.",
        "Мамедли перезвонил по поводу заявки.",
        "Назарзода подготовил ответ клиенту.",
        "Виртанен подтвердил участие во встрече.",
        "Кравчук получил уведомление по почте.",
        "Петреску оплатил счёт за аренду.",
        "Казлаускас прислал акт выполненных работ.",
        // Yakut & historical Soviet / rare Russian names and patronymics
        "Айсен передал материалы в архив.",
        "Сардана согласовала график дежурств.",
        "Дьулустан уточнил детали заказа.",
        "Владлен направил заявку в отдел кадров.",
        "Марлен попросил обновить пропуск.",
        "Прасковья обратилась за справкой.",
        "Ильич позвонил после обеда.",
        "Кузьмич подписал путевой лист.",
        "Фомич передал накладную водителю.",
        "Никитич проверил остатки на складе.",
        "Ильинична забрала выписку из регистратуры.",
        "Кузьминична подтвердила дату визита.",
    ];
    for text in must_detect {
        let ctx = p.assess(text);
        assert!(ctx.has_person_name, "missed person name in: {text}");
        assert_ne!(
            ctx.anchor,
            Anchor::Absent,
            "expected non-absent anchor in: {text}"
        );
        assert!(
            !matches!(assess(text, ctx, &[])?, Review::Clear),
            "precision prose wrongly cleared: {text}"
        );
    }
    Ok(())
}

#[test]
fn regional_geography_and_common_compounds_do_not_trigger_person_names() -> Result<(), &'static str>
{
    let p = Priors::new()?;
    let clean_geo = [
        "Республика Калмыкия расположена в степной зоне юга европейской части России.",
        "В Дагестане развиваются горный туризм и традиционные ремёсла.",
        "Чечня и Ингушетия входят в состав Северо-Кавказского федерального округа.",
        "Северная Осетия — Алания известна живописными ущельями и памятниками архитектуры.",
        "Кабардино-Балкария и Карачаево-Черкесия привлекают туристов круглый год.",
        "Республика Адыгея, Татарстан и Башкортостан расширяют культурный обмен.",
        "В Башкирии, Чувашии, Марий Эл, Мордовии и Удмуртии проводятся ежегодные фестивали.",
        "Республика Коми и Республика Карелия богаты лесными и водными ресурсами.",
        "Бурятия, Тыва, Республика Алтай и Хакасия сохраняют уникальные природные парки.",
        "В Республике Саха (Якутия) зима продолжается более шести месяцев.",
        "ХМАО-Югра, ЯНАО и НАО обеспечивают значительную долю добычи углеводородов.",
        "На Камчатке и Чукотке действуют строгие правила посещения заповедников.",
        "Армения, Грузия, Азербайджан, Казахстан и Кыргызстан развивают транспортные коридоры.",
        "Узбекистан, Таджикистан, Беларусь, Украина и Молдова имеют давние торговые связи.",
        "Древесные угли остыли после завершения испытаний печи.",
        "Интернет-магазин публикует открытый тариф доставки по городу.",
        "Из-за погодных условий расписание паромов временно изменено.",
        "Россиян и граждан соседних стран уведомили о новом расписании рейсов.",
        "Сайты государственных служб работают в штатном режиме.",
    ];
    for text in clean_geo {
        let ctx = p.assess(text);
        assert!(
            !ctx.has_person_name,
            "false person-name trigger on clean geography/prose: {text}"
        );
        assert_eq!(
            ctx.anchor,
            Anchor::Absent,
            "unexpected non-absent anchor on clean geography/prose: {text}"
        );
    }
    Ok(())
}

#[test]
fn narrowing_keeps_full_hyphenated_and_compound_patronymic_spans() -> Result<(), &'static str> {
    let p = Priors::new()?;
    for (name, tail) in [
        ("Али-заде", "согласовал поставку"),
        ("Сулейманова-кызы", "подписала документ"),
        ("Бекзод Рахимов угли", "передал посылку"),
        ("Айдана Серик кызы", "уточнила расписание"),
        ("Гасанов оглы", "прислал уведомление"),
    ] {
        let text = format!("Вчера {name} {tail} до вечера.");
        let hit = Hit {
            kind: Kind::Person,
            substring: format!("{name} {tail}"),
        };
        let Review::Names(names) = assess(&text, p.assess(&text), &[hit])? else {
            return Err("expected narrowed name review");
        };
        let found: Vec<&str> = names.iter().map(|h| h.substring.as_str()).collect();
        assert!(
            found.contains(&name),
            "expected complete span {name:?}, got {found:?}"
        );
    }
    Ok(())
}

#[test]
fn numbered_address_hit_in_public_genre_is_never_dropped_as_non_personal()
-> Result<(), &'static str> {
    use broxy_gate2d::domain::calibration::{
        Calibration, Decision, Observation, decide_guarded_or_precision,
    };
    let priors = Priors::new()?;
    let clean = Observation {
        ctx: priors.assess("Открытая публичная оферта."),
        peaks: [0.05, 0.05],
        kinds: [None, None],
    };
    let positive = Observation {
        ctx: priors.assess("Заказчик проживает по адресу г. Казань, Северная, 14."),
        peaks: [0.95, 0.90],
        kinds: [Some(Kind::Address), Some(Kind::Address)],
    };
    let model = Calibration::fit(&[(clean, false), (positive, true)].repeat(340))?;
    let text =
        "В соответствии с условиями договора доставка осуществляется в г. Казань, Северная 14.";
    let obs = Observation {
        ctx: priors.assess(text),
        peaks: [0.85, 0.05],
        kinds: [Some(Kind::Address), None],
    };
    let hits = [Hit {
        substring: "г. Казань, Северная 14".to_owned(),
        kind: Kind::Address,
    }];
    assert_ne!(
        decide_guarded_or_precision(text, obs, &hits, &model),
        Decision::Safe
    );

    // A city/region next to a real redacted person must NOT be discarded during name narrowing.
    let person_with_city = "Договор заключил Айрат Хайруллин в городе Казань на прошлой неделе.";
    let person_hit = Hit {
        kind: Kind::Person,
        substring: "Айрат Хайруллин".to_owned(),
    };
    let Review::Names(narrowed) = assess(
        person_with_city,
        priors.assess(person_with_city),
        &[person_hit],
    )?
    else {
        return Err("expected narrowed name review");
    };
    let spans: Vec<&str> = narrowed.iter().map(|h| h.substring.as_str()).collect();
    assert!(
        spans.contains(&"Айрат Хайруллин") && spans.contains(&"Казань"),
        "location next to redacted person must be preserved for protection, got {spans:?}"
    );
    Ok(())
}

#[test]
fn double_space_before_postpositive_patronymic_particle_is_fully_covered()
-> Result<(), &'static str> {
    use broxy_gate2d::domain::surface::reinforce;
    let p = Priors::new()?;
    for (name, tail) in [
        ("Гасанов  оглы", "оформил доверенность у нотариуса."),
        ("Гасанов\u{a0} оглы", "передал акт сверки."),
        ("Бекзод Рахимов  угли", "прислал документ."),
        ("Айдана Серик  кызы", "подписала договор."),
        ("Рахимов  зода", "уточнил график поставки."),
    ] {
        let text = format!("Вчера {name} {tail}");
        let ctx = p.assess(&text);
        assert!(ctx.has_person_name, "expected person name in: {text}");
        let mut hits = Vec::new();
        reinforce(&text, &mut hits)?;
        assert!(
            hits.iter().any(|h| h.substring == name),
            "reinforce must cover full span {name:?}, got {:?}",
            hits.iter().map(|h| &h.substring).collect::<Vec<_>>()
        );
        let neural_hit = Hit {
            kind: Kind::Person,
            substring: format!("{name} {tail}"),
        };
        let Review::Names(narrowed) = assess(&text, ctx, &[neural_hit])? else {
            return Err("expected narrowed name review");
        };
        let found: Vec<&str> = narrowed.iter().map(|h| h.substring.as_str()).collect();
        assert!(
            found.contains(&name),
            "narrowing must cover full span {name:?}, got {found:?}"
        );
    }
    Ok(())
}
