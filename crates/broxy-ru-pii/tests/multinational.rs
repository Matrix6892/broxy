//! Multinational RF, CIS, Baltic, and historical Soviet/Russian declension & morphology tests.

use broxy_ru_pii::{
    RuEntityKind, SessionDictionaryBuilder,
    domain::dictionary::{
        declension::{
            decline_first_name, decline_patronymic, decline_surname, is_indeclinable_surname,
        },
        morphology::expand_person_variants,
    },
};

#[test]
fn indeclinable_multinational_surnames_are_never_corrupted() {
    for surname in [
        "рытхэу",
        "неркаги",
        "сэротэтто",
        "окотэтто",
        "коянто",
        "айги",
        "бельды",
        "кварацхелия",
        "гаглойты",
        "кокойты",
        "григорян",
        "бабаянц",
        "арцруни",
        "назарзода",
        "шевченко",
        "мамедли",
        "гаджилы",
        "али-заде",
        "кара-оол",
        "тер-петросян",
        "беридзе",
        "гелашвили",
        "чиковани",
        "петреску",
        "санду",
        "худи",
        "вануйто",
    ] {
        assert!(
            is_indeclinable_surname(surname) || surname.contains('-'),
            "expected indeclinable surname: {surname}"
        );
        let forms = decline_surname(surname);
        assert_eq!(
            forms,
            [surname, surname, surname, surname, surname, surname],
            "decliner corrupted indeclinable surname {surname}: {forms:?}"
        );
    }
}

#[test]
fn hyphenated_surnames_and_first_names_decline_without_corruption() {
    let badma = decline_surname("бадма-халгаев");
    assert_eq!(badma[0], "бадма-халгаев");
    assert_eq!(badma[1], "бадма-халгаева");
    assert_eq!(badma[2], "бадма-халгаеву");
    assert_eq!(badma[4], "бадма-халгаевым");

    let suleimanova = decline_surname("сулейманова-кызы");
    assert_eq!(suleimanova[0], "сулейманова-кызы");
    assert_eq!(suleimanova[1], "сулеймановой-кызы");
    assert_eq!(suleimanova[3], "сулейманову-кызы");

    let magomed = decline_first_name("магомед-эмин");
    assert_eq!(magomed[0], "магомед-эмин");
    assert_eq!(magomed[1], "магомед-эмина");
    assert_eq!(magomed[2], "магомед-эмину");

    let aldyn = decline_first_name("алдын-сай");
    assert_eq!(aldyn[0], "алдын-сай");
    assert_eq!(aldyn[1], "алдын-сай");

    let ninel = decline_first_name("нинель");
    assert_eq!(ninel[1], "нинели");
    assert_eq!(ninel[4], "нинелью");
}

#[test]
fn historical_ich_patronymics_and_compound_turkic_patronymics_expand_cleanly()
-> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(decline_patronymic("ильич")[4], "ильичом");
    assert_eq!(decline_patronymic("кузьмич")[4], "кузьмичом");
    assert_eq!(decline_patronymic("фомич")[4], "фомичом");
    assert_eq!(decline_patronymic("лукич")[4], "лукичом");
    assert_eq!(decline_patronymic("никитич")[4], "никитичем");
    assert_eq!(decline_patronymic("саввич")[4], "саввичем");
    assert_eq!(decline_patronymic("ильинична")[1], "ильиничны");
    assert_eq!(decline_patronymic("кузьминична")[4], "кузьминичной");
    assert_eq!(decline_patronymic("назарзода")[1], "назарзода");

    let uzbek = expand_person_variants("Бекзод Рахимов угли");
    assert!(uzbek.iter().any(|v| v == "бекзод рахимов угли"));
    assert!(uzbek.iter().any(|v| v == "бекзоду рахимов угли"));
    assert!(uzbek.iter().any(|v| v == "б. рахимов угли"));

    let kazakh = expand_person_variants("Айдана Серик кызы");
    assert!(kazakh.iter().any(|v| v == "айдана серик кызы"));
    assert!(kazakh.iter().any(|v| v == "айдане серик кызы"));

    let kyrgyz = expand_person_variants("Бакытбек Асанов уулу");
    assert!(kyrgyz.iter().any(|v| v == "бакытбек асанов уулу"));
    assert!(kyrgyz.iter().any(|v| v == "бакытбеку асанову уулу"));

    let azeri_4 = expand_person_variants("Алиев Эльдар Гасан оглы");
    assert!(azeri_4.iter().any(|v| v == "алиев эльдар гасан оглы"));
    assert!(azeri_4.iter().any(|v| v == "алиеву эльдару гасан оглы"));

    let mut builder = SessionDictionaryBuilder::new();
    builder.add_person(RuEntityKind::EmployeeName, "Бадма-Халгаев Санан Эрдниевич")?;
    builder.add_person(RuEntityKind::PatientName, "Фарида Назарзода")?;
    builder.add_person(RuEntityKind::PersonName, "Магомедов Магомед-Эмин")?;
    builder.add_person(RuEntityKind::PersonName, "Гасанов оглы")?;
    let dict = builder.build()?;

    let text = "Договор с Бадма-Халгаевым Сананом, пациентка Фарида Назарзода, курьер Магомед-Эмину Магомедову, свидетель Гасанов оглы.";
    let spans = dict.find_matches(text);
    let matched: Vec<&str> = spans
        .iter()
        .filter_map(|s| text.get(s.start..s.end))
        .collect();
    assert!(
        matched.contains(&"Бадма-Халгаевым Сананом"),
        "got {matched:?}"
    );
    assert!(matched.contains(&"Фарида Назарзода"), "got {matched:?}");
    assert!(
        matched.contains(&"Магомед-Эмину Магомедову"),
        "got {matched:?}"
    );
    assert!(matched.contains(&"Гасанов оглы"), "got {matched:?}");
    Ok(())
}

#[test]
fn tajik_zoda_spaced_postpositive_particle_retains_four_components()
-> Result<(), Box<dyn std::error::Error>> {
    let tajik_4 = expand_person_variants("Алиев Рустам Саид зода");
    assert!(tajik_4.iter().any(|v| v == "алиев рустам саид зода"));
    assert!(tajik_4.iter().any(|v| v == "алиеву рустаму саид зода"));
    assert!(tajik_4.iter().any(|v| v == "рустам саид зода алиев"));

    let mut builder = SessionDictionaryBuilder::new();
    builder.add_person(RuEntityKind::PersonName, "Алиев Рустам Саид зода")?;
    let dict = builder.build()?;

    let text = "Заявитель Алиеву Рустаму Саид зода и представитель Алиев Рустам Саид зода.";
    let spans = dict.find_matches(text);
    let matched: Vec<&str> = spans
        .iter()
        .filter_map(|s| text.get(s.start..s.end))
        .collect();
    assert!(
        matched.contains(&"Алиеву Рустаму Саид зода"),
        "got {matched:?}"
    );
    assert!(
        matched.contains(&"Алиев Рустам Саид зода"),
        "got {matched:?}"
    );
    Ok(())
}
