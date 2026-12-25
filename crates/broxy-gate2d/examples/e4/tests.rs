use super::*;

#[test]
fn complete_unicode_bio_with_internal_space() -> Result<()> {
    let row = input::red(
        1,
        [
            "Поляна,  где два дома.".into(),
            r#"["Поляна", ",", "где", "два", "дома", "."]"#.into(),
            r#"["B-CITY","O","O","B-STREET","I-STREET","O"]"#.into(),
        ],
    )?;
    let item = candidate(row.id, row.text, row.spans, row.group)?;
    assert_eq!(item.case.gold_spans.len(), 2);
    assert_eq!(item.case.gold_spans[1].substring, "два дома");
    assert_eq!(item.case.gold_spans[0].kind, Kind::Address);
    Ok(())
}
#[test]
fn invalid_token_or_bio_chain_is_never_a_control() {
    for tags in [r#"["I-CITY"]"#, r#"["B-CITY","I-HOUSE"]"#, "[]"] {
        assert!(
            input::red(
                1,
                ["слово два".into(), r#"["слово","два"]"#.into(), tags.into()]
            )
            .is_err()
        );
    }
    assert!(
        input::red(
            1,
            [
                "между а б".into(),
                r#"["а","б"]"#.into(),
                r#"["O","O"]"#.into()
            ]
        )
        .is_err()
    );
}
#[test]
fn no_lossy_or_ambiguous_literal_labels() {
    for (end, text) in [(4, "тест тест"), (3, "тест"), (7, "тест")] {
        let spans = vec![input::Entity {
            start: 0,
            end,
            text: "тест".into(),
            label: "NAME".into(),
        }];
        assert!(candidate("e4-test".into(), text.into(), spans, "domain".into()).is_err());
    }
}
#[test]
fn separators_case_yo_and_short_docs() {
    let a = exclude::keys("Всё, что было в этом мире");
    assert!(!a.is_disjoint(&exclude::keys("ВСЕ что БЫЛО-в этом окне")));
    assert!(!exclude::keys("всё!").is_disjoint(&exclude::keys("Все")));
    assert!(a.is_disjoint(&exclude::keys("всё что было в книге")));
}

#[test]
fn readback_rejects_missing_and_extra_gold() -> Result<()> {
    let raw = || {
        input::red(
            2,
            [
                "жёлтая улица".into(),
                r#"["жёлтая","улица"]"#.into(),
                r#"["B-STREET","I-STREET"]"#.into(),
            ],
        )
    };
    let source = raw()?;
    let mut row = candidate(source.id, source.text, source.spans, source.group)?.case;
    let mut stats = Summary::default();
    readback::compare(&row, raw()?, &mut stats)?;
    assert_eq!(stats.literal_spans, 1);
    row.gold_spans.push(Hit {
        substring: "улица".into(),
        kind: Kind::Address,
    });
    assert!(readback::compare(&row, raw()?, &mut stats).is_err());
    row.gold_spans.clear();
    assert!(readback::compare(&row, raw()?, &mut stats).is_err());
    Ok(())
}
