use super::*;
#[test]
fn isolate_local_public_texts() -> Result<()> {
    let input=(0..10).map(|i|json!({"id":format!("{i}"),"text":format!("Раздел {i}."),"gold_spans":[],"must_preserve":[]}).to_string()).collect::<Vec<_>>().join("\n");
    let (train, test, excluded) = public_split(&input, keys("Раздел 8"))?;
    assert_eq!(
        (train.lines().count(), test.lines().count(), excluded),
        (2, 7, 1)
    );
    assert!(!test.contains("Раздел 8"));
    assert!(public_split("", Keys::new()).is_err());
    Ok(())
}
#[test]
fn diagonal_is_protected() -> Result<()> {
    assert!(diagonal("invalid").is_err());
    assert!(diagonal(include_str!("../../../../tools/gate2_lab/attack.toml"))?.len() >= 100);
    Ok(())
}
#[test]
fn strict_synthetic_controls() -> Result<()> {
    assert!(contrast::controls(0).is_err() && contrast::controls(81).is_err());
    let generated = contrast::controls(2)?;
    assert!(generated.len() >= 120);
    for row in generated {
        assert!(row.gold_spans.is_empty());
        validate(&row)?;
    }
    Ok(())
}
#[test]
fn keys_respect_yo_and_boundaries() {
    assert!(!keys("ёж, ушёл в ель на час").is_disjoint(&keys("ЕЖ ушел в ЕЛЬ на рассвете")));
    assert!(!keys("Два слова").is_disjoint(&keys("ДВА: слова.")));
    assert!(keys("ёж ушёл в ель на час").is_disjoint(&keys("ёж ушёл в ель")));
}

#[test]
fn counterfactuals_are_nonempty_and_paired() -> Result<()> {
    assert!(contrast::generate(0).is_err() && contrast::generate(65).is_err());
    let rows = contrast::generate(2)?;
    assert_eq!(rows.len(), 64);
    assert!(
        rows.iter()
            .any(|[a, b]| a.text.contains("для всех") && b.text.contains("для всех"))
    );
    Ok(())
}
