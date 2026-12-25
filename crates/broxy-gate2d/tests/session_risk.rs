//! Unit tests for Cross-Turn Quasi-Identifier Risk Accumulator (`domain::session_risk`).

use broxy_gate2d::domain::{
    adjudicate::Priors,
    session_risk::{SessionLinkageVerdict, SessionRiskAccumulator, SessionRiskConfig},
};

#[test]
fn repeated_neutral_mentions_of_same_or_multiple_cities_never_false_alarm()
-> Result<(), &'static str> {
    let priors = Priors::new()?;
    let mut acc = SessionRiskAccumulator::new([0xAB; 32], SessionRiskConfig::default())?;
    let geo_turns = [
        "В Республике Татарстан расширяют транспортные коридоры.",
        "В Казани открылся новый логистический терминал.",
        "Из Казани и Уфы запущены регулярные грузовые рейсы.",
        "Республика Башкортостан и Татарстан согласовали расписание.",
        "В Самаре и Перми погодные условия остаются стабильными.",
    ];
    let mut prev_bits = 0u16;
    for turn in geo_turns {
        let ctx = priors.assess(turn);
        let summary = acc.observe_turn(turn, Some(ctx))?;
        assert!(
            summary.cumulative_bits >= prev_bits,
            "bits must be monotonic"
        );
        prev_bits = summary.cumulative_bits;
        assert_eq!(summary.distinct_categories, 1);
        assert!(summary.cumulative_bits <= 10);
        assert_eq!(
            summary.verdict,
            SessionLinkageVerdict::Normal,
            "single geographic category must never escalate: {turn}"
        );
    }
    Ok(())
}

#[test]
fn cross_turn_jigsaw_accumulates_monotonically_and_escalates() -> Result<(), &'static str> {
    let priors = Priors::new()?;
    let mut acc = SessionRiskAccumulator::new([0x42; 32], SessionRiskConfig::default())?;

    let t1 = "В небольшом селе в Республике Тыва обновляют график отпусков.";
    let s1 = acc.observe_turn(t1, Some(priors.assess(t1)))?;
    assert_eq!(s1.verdict, SessionLinkageVerdict::Normal);
    assert_eq!(s1.distinct_categories, 1);
    assert_eq!(s1.cumulative_bits, 10);

    let t2 = "Она работает единственным фельдшером в местном ФАП.";
    let s2 = acc.observe_turn(t2, Some(priors.assess(t2)))?;
    assert_eq!(s2.verdict, SessionLinkageVerdict::Escalate);
    assert_eq!(s2.distinct_categories, 2);
    assert!(s2.cumulative_bits >= 18);

    let t3 = "Ей 47 лет, на прошлой неделе прислала скан справки: наблюдается с миастенией.";
    let s3 = acc.observe_turn(t3, Some(priors.assess(t3)))?;
    assert_eq!(s3.verdict, SessionLinkageVerdict::Escalate);
    assert!(s3.distinct_categories >= 4);
    assert!(s3.cumulative_bits > s2.cumulative_bits);

    let t4 = "[OCR] Выписка ФАП №4, иниц. С.О., дата рождения 14.03.1979 г.р.";
    let s4 = acc.observe_turn(t4, Some(priors.assess(t4)))?;
    assert_eq!(s4.verdict, SessionLinkageVerdict::Escalate);
    assert!(s4.distinct_categories >= 5);
    assert!(s4.cumulative_bits >= s3.cumulative_bits);
    Ok(())
}

#[test]
fn zero_salt_is_forbidden_and_reset_requires_fresh_nonzero_reseed() -> Result<(), &'static str> {
    let priors = Priors::new()?;
    assert!(SessionRiskAccumulator::new([0u8; 32], SessionRiskConfig::default()).is_err());

    let mut acc = SessionRiskAccumulator::new([0x7F; 32], SessionRiskConfig::default())?;
    let turn =
        "В селе под Якутском единственный провизор 1984 г.р., иниц. А.М., маржа 14% под NDA.";
    let s = acc.observe_turn(turn, Some(priors.assess(turn)))?;
    assert_eq!(s.verdict, SessionLinkageVerdict::Escalate);
    assert!(!acc.is_zeroized());

    acc.reset();
    assert!(
        acc.is_zeroized(),
        "reset() must zeroize salt, hashes, and counters"
    );
    assert_eq!(acc.cumulative_bits(), 0);
    assert_eq!(acc.distinct_categories(), 0);
    assert_eq!(acc.verdict(), SessionLinkageVerdict::Normal);

    // Must refuse to operate on zero salt after reset!
    assert!(acc.observe_turn(turn, Some(priors.assess(turn))).is_err());
    assert!(acc.reseed([0u8; 32]).is_err());
    assert!(acc.is_zeroized());

    // Reseeding with fresh non-zero salt restores operation on a clean state.
    acc.reseed([0x11; 32])?;
    assert!(!acc.is_zeroized());
    assert_eq!(acc.cumulative_bits(), 0);
    assert_eq!(acc.verdict(), SessionLinkageVerdict::Normal);
    let clean = "В Казани открылась новая открытая конференция.";
    let after = acc.observe_turn(clean, Some(priors.assess(clean)))?;
    assert_eq!(after.verdict, SessionLinkageVerdict::Normal);
    Ok(())
}

#[test]
fn clean_business_code_public_norms_and_eponymous_initials_do_not_false_alarm()
-> Result<(), &'static str> {
    let priors = Priors::new()?;
    let mut acc = SessionRiskAccumulator::new([0x22; 32], SessionRiskConfig::default())?;
    let clean_turns = [
        "Функция СформироватьОтчёт(Знач ДатаНачала, Режим = Истина) Экспорт\n\tВозврат Новый ТаблицаЗначений;\nКонецФункции",
        "SELECT warehouse_id, COUNT(*) AS active_orders FROM logistics.shipments WHERE status = 'queued' GROUP BY warehouse_id;",
        "По условиям публичной оферты возврат товара надлежащего качества допускается в течение 14 календарных дней, гарантия 3 года.",
        "Согласно клиническим рекомендациям Минздрава, нормальный уровень глюкозы составляет 3,3–5,5 ммоль/л.",
        "Отчёт за 2025 год и шаблон акта сверки обновлены; срок хранения документации составляет 5 лет.",
        "В музее имени А. С. Пушкина и университете им. М. В. Ломоносова прошли открытые лекции.",
    ];
    for turn in clean_turns {
        let s = acc.observe_turn(turn, Some(priors.assess(turn)))?;
        assert_eq!(
            s.verdict,
            SessionLinkageVerdict::Normal,
            "unexpected false alarm on clean turn: {turn}"
        );
        assert_eq!(
            s.cumulative_bits, 0,
            "clean business/code/norm/eponymous turn should add 0 bits: {turn}"
        );
    }
    Ok(())
}

#[test]
fn rejects_weak_config_allowing_single_category_escalation() {
    assert!(
        SessionRiskAccumulator::new(
            [1u8; 32],
            SessionRiskConfig {
                escalate_bits: 18,
                min_categories: 1,
            }
        )
        .is_err()
    );
    assert!(
        SessionRiskAccumulator::new(
            [1u8; 32],
            SessionRiskConfig {
                escalate_bits: 8,
                min_categories: 2,
            }
        )
        .is_err()
    );
}

#[test]
fn rejects_unreachable_threshold_above_62_and_handles_64_entry_saturation_cleanly()
-> Result<(), Box<dyn std::error::Error>> {
    use broxy_gate2d::domain::session_risk::MAX_TOTAL_BITS;

    assert_eq!(MAX_TOTAL_BITS, 62);
    assert!(
        SessionRiskConfig {
            escalate_bits: 62,
            min_categories: 2,
        }
        .validate()
        .is_ok()
    );
    assert!(
        SessionRiskConfig {
            escalate_bits: 63,
            min_categories: 2,
        }
        .validate()
        .is_err()
    );
    assert!(serde_json::from_str::<SessionRiskConfig>(r#"{"escalate_bits":63,"min_categories":2}"#).is_err());

    let mut acc = SessionRiskAccumulator::new([0x33; 32], SessionRiskConfig::default())?;
    // Fill all 64 distinct feature hash slots using 64 distinct birth years (single category).
    for year in 1920u16..1984u16 {
        let turn = format!("дата рождения {year} г.р.");
        let s = acc.observe_turn(&turn, None)?;
        assert_eq!(s.distinct_categories, 1);
        assert_eq!(
            s.verdict,
            SessionLinkageVerdict::Normal,
            "64 distinct entries within one category must stay Normal (year={year})"
        );
    }
    let bits_at_64 = acc.cumulative_bits();
    assert_eq!(bits_at_64, 10);

    // Repeating an already-recorded feature at 64/64 stays Normal and adds 0 bits.
    let rep_recorded = acc.observe_turn("дата рождения 1920 г.р.", None)?;
    assert_eq!(rep_recorded.verdict, SessionLinkageVerdict::Normal);
    assert_eq!(rep_recorded.turn_bits_added, 0);
    assert_eq!(rep_recorded.cumulative_bits, bits_at_64);

    // 65th distinct unseen feature (even in a new category) fails closed to Escalate WITHOUT
    // adding unrecorded points, so repeating it can never double-count cumulative_bits.
    let s65 = acc.observe_turn("в городе Алмаз открылся новый пункт.", None)?;
    assert_eq!(s65.verdict, SessionLinkageVerdict::Escalate);
    assert_eq!(s65.turn_bits_added, 0);
    assert_eq!(s65.cumulative_bits, bits_at_64);

    let s65_repeat = acc.observe_turn("в городе Алмаз открылся новый пункт.", None)?;
    assert_eq!(s65_repeat.verdict, SessionLinkageVerdict::Escalate);
    assert_eq!(s65_repeat.turn_bits_added, 0);
    assert_eq!(s65_repeat.cumulative_bits, bits_at_64);

    // Reset + reseed clears saturation cleanly.
    acc.reset();
    assert!(acc.is_zeroized());
    acc.reseed([0x44; 32])?;
    let after = acc.observe_turn("дата рождения 1990 г.р.", None)?;
    assert_eq!(after.verdict, SessionLinkageVerdict::Normal);
    Ok(())
}
