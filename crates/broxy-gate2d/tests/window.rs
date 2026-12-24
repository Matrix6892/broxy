use broxy_gate2d::domain::{
    window::{chunks, merge, project},
    wire::{Hit, Kind},
};
use broxy_ru_pii::domain::orthography::normalize;

#[test]
fn every_inner_token_including_last_is_covered() -> Result<(), &'static str> {
    for n in [2, 3, 511, 512, 513, 800, 927, 1024, 4300] {
        let parts = chunks(n, 512, 96)?;
        assert_eq!(parts.first().ok_or("first")?.start, 1);
        assert_eq!(parts.last().ok_or("last")?.end, n - 1);
        assert!(parts.iter().all(|p| p.len() <= 510));
        for [left, right] in parts.array_windows::<2>() {
            assert_eq!(left.end - right.start, 96);
        }
    }
    assert!(chunks(1, 512, 96).is_err());
    assert!(chunks(800, 512, 510).is_err());
    Ok(())
}
#[test]
fn repeated_spellings_close_before_mapping_and_adjacent_names_stay_separate()
-> Result<(), &'static str> {
    let raw = "Ян Я\u{200b}н";
    let view = normalize(raw, &[])?;
    let hits = project(
        raw,
        &view,
        vec![Hit {
            substring: "Ян".into(),
            kind: Kind::Person,
        }],
    )?;
    assert_eq!(hits.len(), 2);
    assert_eq!(hits.get(1).ok_or("second result")?.substring, "Я\u{200b}н");
    let mut spans = vec![
        (0..4, Kind::Person),
        (2..6, Kind::Person),
        (6..10, Kind::Person),
    ];
    let merged = merge("АбвЯн", std::mem::take(&mut spans))?;
    assert_eq!(merged.len(), 2);
    assert_eq!(merged.first().ok_or("first result")?.substring, "Абв");
    assert!(merge("Я", vec![(0..1, Kind::Person)]).is_err());
    Ok(())
}
#[test]
fn cannot_mask_part_of_lock_even_in_another_spelling() -> Result<(), &'static str> {
    let raw = "Олег @P24";
    let view = normalize(raw, &broxy_proxy::domain::gate2_proto::armored_ranges(raw))?;
    assert!(
        project(
            raw,
            &view,
            vec![Hit {
                substring: "24".into(),
                kind: Kind::Person
            }]
        )
        .is_err()
    );
    Ok(())
}
