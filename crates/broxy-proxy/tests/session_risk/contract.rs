use super::Result;
use broxy_proxy::domain::session_risk::{
    MAX_TOTAL_BITS, SessionRiskAccumulator, SessionRiskConfig, Verdict,
};

#[test]
fn bounded_config_and_capped_axes() -> Result {
    assert_eq!(MAX_TOTAL_BITS, 62);
    for invalid in [0, 11, 63, u16::MAX] {
        assert!(SessionRiskConfig::new(invalid, 2).is_err());
    }
    for invalid in [0, 1, 7] {
        assert!(SessionRiskConfig::new(24, invalid).is_err());
    }
    let cfg = SessionRiskConfig::new(62, 6)?;
    assert!(SessionRiskAccumulator::new([0; 32], cfg).is_err());
    let mut acc = SessionRiskAccumulator::new([7; 32], cfg)?;
    for text in [
        "село",
        "фельдшер",
        "архивариус",
        "27 лет",
        "38 лет",
        "миастения",
        "иниц. В.К.",
        "иниц. В.Р.",
        "оклад",
    ] {
        assert_eq!(acc.observe_turn("user", text), Verdict::Normal);
    }
    assert_eq!(acc.cumulative_bits(), 60);
    assert_eq!(acc.observe_turn("user", "премирование"), Verdict::Escalate);
    assert_eq!(acc.cumulative_bits(), 62);
    Ok(())
}

#[test]
fn thresholds_are_checked_on_deserialization() {
    for bits in [0, 11, 63, 65535] {
        let input = serde_json::json!({"escalate_bits":bits,"min_categories":2});
        assert!(serde_json::from_value::<SessionRiskConfig>(input).is_err());
    }
}

#[test]
fn boundary_replay_and_overflow_are_distinct() -> Result {
    use broxy_proxy::domain::session_risk::MAX_TURNS;
    let mut acc = SessionRiskAccumulator::new([1; 32], Default::default())?;
    for age in 1..=64 {
        assert_eq!(
            acc.observe_turn("user", &format!("{age} лет")),
            Verdict::Normal
        );
    }
    assert_eq!(acc.summary().unique_attributes, 64);
    assert_eq!(acc.cumulative_bits(), 10);
    assert_eq!(acc.observe_turn("user", "  64   лет  "), Verdict::Normal);
    assert_eq!(acc.summary().unique_turns, 64);
    assert_eq!(acc.observe_turn("assistant", "64 лет"), Verdict::Normal);
    assert_eq!(acc.summary().unique_turns, 65);
    for text in ["65 лет", "65 лет", "новый вопрос"] {
        assert_eq!(acc.observe_turn("user", text), Verdict::Saturated);
        assert_eq!(acc.summary().unique_attributes, 64);
        assert_eq!(acc.cumulative_bits(), 10);
    }

    let mut acc = SessionRiskAccumulator::new([2; 32], Default::default())?;
    for i in 0..MAX_TURNS {
        assert_eq!(
            acc.observe_turn("user", &format!("turn {i}")),
            Verdict::Normal
        );
    }
    assert_eq!(acc.observe_turn("user", "turn 0"), Verdict::Normal);
    assert_eq!(acc.observe_turn("user", "another"), Verdict::Saturated);
    assert_eq!(acc.observe_turn("user", "turn 0"), Verdict::Saturated);
    assert_eq!(acc.summary().unique_turns, MAX_TURNS);
    Ok(())
}

#[test]
fn lru_ties_use_actor_order_and_idle_deadline_is_exclusive() -> Result {
    use broxy_proxy::domain::session_risk::SessionRiskTable;
    let mut table = SessionRiskTable::new(2usize.try_into()?, 10, Default::default());
    for key in [1, 2, 1, 3] {
        table.access(key, 0, [1; 32])?.observe_turn("user", "село");
    }
    assert!(table.summary(2, 0).is_none());
    assert_eq!(table.summary(1, 0).ok_or("lost key")?.cumulative_bits, 10);
    assert!(table.access(4, 0, [0; 32]).is_err());
    assert!(table.summary(1, 0).is_some());
    assert_eq!(table.access(1, 9, [2; 32])?.cumulative_bits(), 10);
    assert_eq!(table.access(3, 10, [3; 32])?.cumulative_bits(), 0);
    table.burn(3);
    assert!(table.summary(3, 10).is_none());
    assert!(table.summary(1, 18).is_some());
    assert!(table.summary(1, 19).is_none());
    Ok(())
}
