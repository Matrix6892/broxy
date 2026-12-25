use broxy_gate2d::{
    domain::{
        defense::{Mode, compose, cutoff, quasi},
        wire::{Hit, Kind},
    },
    shell::deadline::connected,
};
use std::os::unix::net::UnixStream;

fn hit(value: &str, kind: Kind) -> Hit {
    Hit {
        kind,
        substring: value.into(),
    }
}
#[test]
fn disagreements_never_allow_and_union_keeps_both_boundaries() -> Result<(), &'static str> {
    let text = "Обсудили итоги. Клиент Лесной Олег. Срок завтра.";
    let a = || vec![hit("Лесной", Kind::Person)];
    let b = || vec![hit("Лесной Олег", Kind::Person)];
    assert!(compose(text, vec![a(), vec![]], Mode::Exact, false)?.is_none());
    assert!(compose(text, vec![a()], Mode::Strict, false)?.is_none());
    let answer = compose(text, vec![a(), b()], Mode::Exact, false)?.ok_or("blocked")?;
    assert_eq!(answer.len(), 1);
    assert_eq!(answer.first().ok_or("span")?.substring, "Лесной Олег");
    Ok(())
}

#[test]
fn protect_context_without_taking_neighbour_or_lock() -> Result<(), &'static str> {
    let text = "Отчёт принят. @P1 Цена для партнёра 7.25 руб. Дальше открыто.";
    let hits = vec![hit("7.25", Kind::CommercialSecret)];
    let out = compose(text, vec![hits], Mode::Hybrid, false)?.ok_or("blocked")?;
    assert_eq!(
        out.first().ok_or("missing")?.substring,
        "Цена для партнёра 7.25 руб"
    );
    assert!(
        compose(
            text,
            vec![vec![hit("@P1", Kind::Patient)]],
            Mode::Hybrid,
            false
        )
        .is_err()
    );
    Ok(())
}
#[test]
fn distinct_localizers_and_small_sample() {
    assert!(quasi("Единственная сурдолог. Живёт в деревне Лесное."));
    assert!(!quasi("Возраст 44 года. Возраст 44 года."));
    assert!(!quasi("График смен. Срок оплаты 15.11.2026."));
    assert!(cutoff(vec![0.6; 299]).is_err());
    assert!(cutoff(vec![f32::NAN; 350]).is_err());
    assert_eq!(cutoff(vec![0.7; 300]), Ok(0.7));
}
#[test]
fn accept_half_close_but_abort_disconnected_peer() -> broxy_gate2d::shell::Result<()> {
    let (a, b) = UnixStream::pair()?;
    a.shutdown(std::net::Shutdown::Write)?;
    assert!(connected(&b)?);
    drop(a);
    assert!(!connected(&b)?);
    Ok(())
}

#[test]
fn standalone_preposition_is_not_a_fourth_part_of_a_name() -> Result<(), &'static str> {
    use broxy_gate2d::domain::tag::Policy;
    let policy=Policy::parse(br#"{"format":"bio-v2","classes":["outside","person","address","patient","employee","commercial_secret"],"max_len":512,"threshold":0.5,"margin":0.04}"#)?;
    let text = "Зорин Лев Андреевич до пятницы";
    let stop = text.find(" до").ok_or("name")?;
    let offsets = [(0, stop), (stop, stop + " до".len())];
    let mut scores = [0.; 22];
    scores[1] = 4.;
    scores[13] = 4.;
    let hits = policy.decode(text, &offsets, &scores, &[0., 8.])?;
    assert_eq!(
        hits.first().ok_or("missing")?.substring,
        "Зорин Лев Андреевич"
    );
    let surname = text.replace(" до", " До");
    let other = policy.decode(&surname, &offsets, &scores, &[0., 8.])?;
    assert_eq!(
        other.first().ok_or("missing")?.substring,
        "Зорин Лев Андреевич До"
    );
    Ok(())
}

#[test]
fn adaptive_only_reviews_touched_sentences_and_never_swallows_an_alias() -> Result<(), &'static str>
{
    let text = "Сводка. @P1 Скидка 12% по проекту. Прочее. Диагноз бронхит. Всё.";
    let hits = vec![
        hit("12%", Kind::CommercialSecret),
        hit("бронхит", Kind::Patient),
    ];
    let mut seen = Vec::new();
    let (out, count) = broxy_gate2d::domain::reverify::apply(text, hits, |s| {
        seen.push(s.to_owned());
        !s.contains("[УСЛОВИЕ]")
    })?;
    assert_eq!(
        seen,
        ["@P1 Скидка [УСЛОВИЕ] по проекту", "Диагноз [ПАЦИЕНТ]"]
    );
    assert_eq!(count, 1);
    assert_eq!(
        out.first().ok_or("first")?.substring,
        "Скидка 12% по проекту"
    );
    assert_eq!(out.last().ok_or("second")?.substring, "бронхит");
    Ok(())
}
#[test]
fn expansion_retains_type_and_covers_both_sides_of_reference() -> Result<(), &'static str> {
    let text = concat!(
        "Первое. Подписант {{",
        "ref:sec_abcd6789}} принимает 3 процента. Иное."
    );
    let hits = vec![hit("3 процента", Kind::CommercialSecret)];
    let (out, count) = broxy_gate2d::domain::reverify::apply(text, hits, |_| false)?;
    assert_eq!(count, 1);
    assert_eq!(out.len(), 2);
    assert!(
        out.iter()
            .all(|h| h.kind == Kind::CommercialSecret && !h.substring.contains("ref:"))
    );
    assert_eq!(out.first().ok_or("first")?.substring, "Подписант");
    Ok(())
}

#[test]
fn hybrid_covers_whole_clause_around_lock_and_retains_the_context_class() -> Result<(), &'static str>
{
    let text = "Принято. Срок @P1 составляет три дня. Далее.";
    let answers = vec![
        vec![hit("Срок", Kind::Person)],
        vec![hit("три дня", Kind::CommercialSecret)],
    ];
    let masked = compose(text, answers, Mode::Hybrid, false)?.ok_or("blocked")?;
    assert_eq!(masked.len(), 2);
    assert!(masked.iter().all(|h| h.kind == Kind::CommercialSecret));
    assert_eq!(masked.first().ok_or("head")?.substring, "Срок");
    assert_eq!(masked.last().ok_or("tail")?.substring, "составляет три дня");
    Ok(())
}
#[test]
fn union_rejects_a_conflicting_medical_and_commercial_class() {
    let answers = vec![
        vec![hit("расчёт", Kind::Patient)],
        vec![hit("расчёт", Kind::CommercialSecret)],
    ];
    assert!(compose("расчёт", answers, Mode::Adaptive, false).is_err());
}

#[test]
fn neutral_codes_only_replace_real_hits() -> Result<(), &'static str> {
    use broxy_gate2d::domain::reverify::{Markers, with_markers};
    let text = "Готово. [ЛИЦО] @P1 клиент Зорин. Итог.";
    let mut views = Vec::new();
    let (hits, n) = with_markers(
        text,
        vec![hit("Зорин", Kind::Person)],
        Markers::Codes,
        |view| {
            views.push(view.to_string());
            true
        },
    )?;
    assert_eq!(views, ["[ЛИЦО] @P1 клиент [P]"]);
    assert_eq!(n, 0);
    assert_eq!(hits.first().ok_or("span")?.substring, "Зорин");
    Ok(())
}
