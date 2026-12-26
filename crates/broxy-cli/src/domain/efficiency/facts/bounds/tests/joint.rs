//! Cases that require one allocation shared by purpose and drill counts.
use super::*;

#[test]
fn source_with_one_complete_read_cannot_split_it_between_check_and_drill() -> TestResult {
    let (mut day, mut views) = (Day::default(), LogViewDay::default());
    let cmd = args::parse(FACTS_PROJ.iter().map(|&s| s.into()))?;
    let labels = Labels::parse("verify", "planned", "unchanged");
    let mut failed = Call::start(&cmd, labels).ok_or("expected log facts")?;
    failed.dispatched();
    views.observe(&failed, Delivery::WriteFault, Streams::default());
    day.record(Event::Finished(
        failed,
        Delivery::WriteFault,
        Streams::default(),
        Flush::Ordinary,
    ));
    rec_act(&mut day, &mut views, FACTS_PROJ, "read:missing_detail", 10)?;
    rec_act(&mut day, &mut views, GREP_VIEW, "check", 15)?;
    rec_act(&mut day, &mut views, GREP_VIEW, "read:filter_failure", 5)?;

    let mut swapped = views.clone();
    let a = LogViewKind::LogFactsProjected;
    let b = LogViewKind::GrepView;
    let forced = swapped.drill_reasons.remove(&a).ok_or("missing facts read")?;
    let other = swapped.drill_reasons.remove(&b).ok_or("missing grep read")?;
    swapped.drill_reasons.insert(a, other);
    swapped.drill_reasons.insert(b, forced);
    let original: Day = serde_json::from_value(serde_json::to_value(&day)?)?;
    assert_eq!(status_of(original, views)?, "complete");
    // After the swap the only non-forced read must carry 5 B. The only
    // possible source has one complete output of 10 B, which cannot split.
    assert_eq!(status_of(day, swapped)?, "inconsistent");
    Ok(())
}
