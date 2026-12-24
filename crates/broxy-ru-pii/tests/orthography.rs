use std::ops::Range;
use std::slice;

use broxy_ru_pii::domain::orthography::normalize;

#[test]
fn folds_only_cyrillic_words_and_keeps_source_offsets() -> Result<(), &'static str> {
    let source = "🟢 Cлoвo, ёлкa!";
    let view = normalize(source, &[])?;
    assert_eq!(view.text(), "🟢 Слово, ёлка!");
    let start = "🟢 ".len();
    let end = start + "Слово".len();
    assert_eq!(view.original(start..end)?, start..start + "Cлoвo".len());
    assert_eq!(view.original(start..start + 2)?, start..start + 1);
    assert_eq!(
        view.original(end..view.text().len())?,
        start + "Cлoвo".len()..source.len()
    );
    Ok(())
}

#[test]
fn preserves_code_and_layout() -> Result<(), &'static str> {
    let source = "SELECT COALESCE(x, 'TEXT'), Табл.Стoлбец, нoмер_строки FROM rows;\r\n\
        &Пaраметр = Заказ.Кoд;  AБ12 КOД-42 UTF8тeст API\u{200b}KEY\n\
        \u{feff}слово\u{200b} слово\u{00ad} \tверх\nниз\r\nтекст\u{a0}слово";
    let view = normalize(source, &[])?;
    assert_eq!(view.text(), source);
    assert_eq!(view.original(0..source.len())?, 0..source.len());
    Ok(())
}

#[test]
fn removes_only_interior_breaks_and_maps_across_them() -> Result<(), &'static str> {
    for gap in [
        "\u{200b}",
        "\u{200c}",
        "\u{200d}",
        "\u{2060}",
        "\u{feff}",
        "\u{00ad}",
        "\u{00ad}\n",
        "\u{00ad}\r\n",
        "\u{200b}\u{2060}\u{00ad}",
    ] {
        let input = format!("!лe{gap}с?");
        let view = normalize(&input, &[])?;
        assert_eq!(view.text(), "!лес?");
        let end = input.len() - 1;
        assert_eq!(view.original(1..7)?, 1..end);
        assert_eq!(view.original(1..5)?, 1..4);
        assert_eq!(view.original(5..7)?, end - 2..end);
        assert_eq!(view.original(7..8)?, end..input.len());
    }
    Ok(())
}

#[test]
fn every_intersection_with_the_union_is_rejected() -> Result<(), &'static str> {
    let input = "лeс abcdefgh лeс";
    let left = "лeс ".len();
    let right = left + 8;
    let view = normalize(
        input,
        &[left + 4..right, left..left + 6, left + 1..left + 2],
    )?;
    let start = "лес ".len();
    let end = start + 8;
    assert_eq!(view.original(0..start)?, 0..left);
    assert_eq!(view.original(end..view.text().len())?, right..input.len());
    for lo in 0..view.text().len() {
        for hi in lo + 1..=view.text().len() {
            if lo < end && start < hi {
                assert!(view.original(lo..hi).is_err());
            }
        }
    }
    Ok(())
}

#[test]
fn protected_words_stay_verbatim_on_both_sides_of_an_edit() -> Result<(), &'static str> {
    let locked = "лe\u{200b}с";
    let input = format!("{locked} лe\u{200b}с {locked}");
    let left = locked.len();
    let right = input.len() - locked.len();
    let view = normalize(&input, &[right..input.len(), 0..left])?;
    assert_eq!(view.text(), format!("{locked} лес {locked}"));
    let end = left + " лес ".len();
    assert_eq!(view.original(left..end)?, left..right);
    assert!(view.original(0..left).is_err());
    assert!(view.original(end..view.text().len()).is_err());
    Ok(())
}

#[test]
fn protected_break_is_a_barrier_even_inside_a_word() -> Result<(), &'static str> {
    let input = "аб\u{200b}вг";
    let gap = "аб".len().."аб\u{200b}".len();
    let view = normalize(input, slice::from_ref(&gap))?;
    assert_eq!(view.original(0..gap.start)?, 0..gap.start);
    assert!(view.original(0..view.text().len()).is_err());
    assert!(view.original(gap).is_err());
    Ok(())
}

#[test]
fn rejects_invalid_ranges_in_either_coordinate_system() -> Result<(), &'static str> {
    let text = "ёж";
    let view = normalize(text, &[])?;
    for bad in [
        0..0,
        2..2,
        Range { start: 4, end: 2 },
        1..2,
        0..3,
        0..usize::MAX,
    ] {
        assert!(normalize(text, slice::from_ref(&bad)).is_err());
        assert!(view.original(bad).is_err());
    }
    let empty = normalize("", &[])?;
    assert_eq!(empty.text(), "");
    assert!(empty.original(0..0).is_err());
    Ok(())
}
