use broxy_gate2d::domain::audit::{Outcome, Sample, classify, grams, nerel, upper95};
#[test]
fn binomial_limit_and_bad_inputs() -> Result<(), &'static str> {
    assert!((upper95(0, 13)? - 0.205816665).abs() < 0.000001);
    assert!((upper95(1, 2)? - 0.95f64.sqrt()).abs() < 1e-9);
    assert!(upper95(2, 1).is_err() && upper95(0, 0).is_err());
    assert_eq!(upper95(7, 7), Ok(1.));
    Ok(())
}
#[test]
fn brat_character_offsets_and_overlap_filter() -> Result<(), &'static str> {
    let line = "Утром Женя ушёл через чёрный ход.";
    let ann = "T1\tPERSON 6 10\tЖеня";
    let sample = nerel(line, ann, &grams(""))?.ok_or("person")?;
    assert_eq!(sample.gold.first(), Some(&(11..19)));
    assert!(nerel(line, ann, &grams("УТРОМ, Женя ушёл через чёрный ход!"))?.is_none());
    assert!(nerel(line, "T1\tPERSON 6 10\tМаша", &grams("")).is_err());
    assert!(nerel("Утром Женя - ! .", ann, &grams(""))?.is_none());
    Ok(())
}
#[test]
fn partial_is_leak_and_an_alias_is_immutable() {
    let item = Sample {
        text: "@P1 ABCD".into(),
        gold: std::iter::once(4..8).collect(),
    };
    assert_eq!(classify(&item, &[4..6, 6..8]), Outcome::Protected);
    assert_eq!(classify(&item, &[4..5, 6..8]), Outcome::Leak);
    assert_eq!(classify(&item, &[1..2, 4..8]), Outcome::BrokenLock);
}

#[test]
fn contrast_keeps_the_same_condition_and_cp1251_roundtrips() -> Result<(), &'static str> {
    use broxy_gate2d::domain::stress::{Hint, Plan, Side};
    use broxy_ru_pii::{DecodedInput, decode_bytes};
    let plan = Plan {
        seed: 734,
        offspring: 1,
        extras: vec![vec![String::new(), "Проверка.".into()]],
    };
    for risk in 0..5 {
        for carrier in 0..6 {
            let row = [risk, carrier, 1, 0, 1, 1];
            let a = plan.scenario(&row, Side::Private, Hint::Without)?;
            let b = plan.scenario(&row, Side::Public, Hint::Without)?;
            assert_ne!(a.sample.text, b.sample.text);
            assert_eq!(a.sample.gold.len(), 1);
            assert!(b.sample.gold.is_empty());
            let DecodedInput::Text(decoded) = decode_bytes(&a.wire) else {
                return Err("text");
            };
            assert_eq!(decoded.text, a.sample.text);
        }
    }
    assert!(plan.scenario(&[5], Side::Private, Hint::With).is_err());
    Ok(())
}

#[test]
fn selecting_a_threshold_requires_a_simultaneous_bound() -> Result<(), &'static str> {
    use broxy_gate2d::domain::audit::upper_bound;
    assert!(upper_bound(0, 9, 0.05 / 5.)? > upper95(0, 9)?);
    assert!(upper_bound(0, 9, f64::NAN).is_err());
    assert!(upper_bound(0, 9, 0.).is_err());
    Ok(())
}

#[test]
fn carrier_noise_and_hint_slices_include_blocks() -> Result<(), &'static str> {
    use broxy_gate2d::domain::audit::Outcome::{Blocked, Kept, Leak, Protected};
    use broxy_gate2d::domain::stress::Matrix;
    let mut stats = Matrix::default();
    let fitness = stats.record([3, 4, 1], [Protected, Kept, Leak, Blocked], Protected);
    assert_eq!(fitness, 13);
    assert_eq!(stats.joint_ok, 1);
    assert_eq!(stats.regressions_on_hint_removal, 1);
    assert_eq!(stats.regressions_on_noise, 1);
    assert_eq!(stats.by_carrier.get(&4).ok_or("XML")?.leaked, 1);
    assert_eq!(stats.by_noise.get(&1).ok_or("homoglyph")?.over, 1);
    assert_eq!(stats.by_risk.get(&3).ok_or("contract")?.blocked_clean, 1);
    // Blocked clean cases already contribute to the utility loss once.
    assert_eq!(
        (
            stats.total.clean,
            stats.total.over,
            stats.total.blocked_clean
        ),
        (2, 1, 1)
    );
    Ok(())
}
