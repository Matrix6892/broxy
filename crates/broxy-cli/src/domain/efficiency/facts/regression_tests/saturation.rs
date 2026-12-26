//! Exercise saturation through normal recording, including interleaved older clients.
use super::*;

#[test]
fn old_zero_byte_initial_call_cannot_disappear_behind_verify() -> TestResult {
    let m = u64::MAX;
    let mut day = mk_day(
        (m, m, 10),
        json!({"verify": {"calls": m, "output_bytes": 10}}),
        json!({"other": {"calls": m, "output_bytes": 10}}),
        json!({}),
        json!({}),
    )?;
    let views: LogViewDay = serde_json::from_value(json!({
        "views": {"log_facts_projected": {"calls": m, "complete": m, "output_bytes": 10}},
        "verify_calls": {"log_facts_projected": m}
    }))?;
    rec_act(&mut day, &mut LogViewDay::default(), GREP_VIEW, "start", 0)?;
    let h = History::from([(10, day)]);
    let f = LogViewHistory::from([(10, views)]);
    let rep = report_json(&[(&h, &f)])?;
    let lv = &rep["metrics"]["log_views"];
    assert_eq!(lv["status"], "partial");
    assert_eq!(lv["unattributed"], json!({"calls": null, "complete": null, "output_bytes": 0}));
    assert!(lv["log_facts"]["share_of_views"]["lower"].is_null());
    assert_bounds(&lv["log_facts"]["byte_share_of_views"], 1.0, 1.0);
    Ok(())
}

#[test]
fn use_one_exact_partition_before_summing_two_dates() -> TestResult {
    let bytes = u64::MAX - 1;
    for (second, extra) in [("read:missing_detail", false), ("repeat:planned", true)] {
        let (mut day, mut views) = (Day::default(), LogViewDay::default());
        rec_act(&mut day, &mut views, FACTS_PROJ, "check", bytes)?;
        rec_act(&mut day, &mut views, FACTS_PROJ, second, bytes)?;
        if extra {
            rec_act(&mut day, &mut views, SLICE_OP, "start", bytes)?;
        }
        let (mut next, mut search) = (Day::default(), LogViewDay::default());
        rec_act(&mut next, &mut search, GREP_VIEW, "check", bytes)?;
        let h = History::from([(9, day), (10, next)]);
        let f = LogViewHistory::from([(9, views), (10, search)]);
        let rep = report_json(&[(&h, &f)])?;
        let lv = &rep["metrics"]["log_views"];
        assert_eq!(lv["status"], "complete");
        assert!(lv["total_views"]["output_bytes"].is_null());
        assert!(lv["log_facts"]["output_bytes"].is_null());
        assert_eq!(lv["unattributed"]["output_bytes"], 0);
        let share = 2.0 / 3.0;
        assert_bounds(&lv["log_facts"]["byte_share_of_views"], share, share);
        let all = if extra { 0.5 } else { share };
        assert_bounds(&lv["log_facts"]["byte_share_of_logs"], all, all);
    }
    Ok(())
}

#[test]
fn matching_saturated_outputs_without_witness_do_not_certify_a_share() -> TestResult {
    let (mut day, mut views) = (Day::default(), LogViewDay::default());
    for _ in 0..2 {
        rec_act(&mut day, &mut views, FACTS_PROJ, "check", u64::MAX - 1)?;
    }
    let rep = report_json(&[(&History::from([(10, day)]), &LogViewHistory::from([(10, views)]))])?;
    let lv = &rep["metrics"]["log_views"];
    assert_eq!(lv["status"], "partial");
    assert_eq!(lv["total_views"]["calls"], 2);
    assert!(lv["log_facts"]["byte_share_of_views"]["lower"].is_null());
    assert!(lv["log_facts"]["output_bytes"].is_null());
    assert!(lv["unattributed"]["output_bytes"].is_null());
    Ok(())
}

#[test]
fn other_view_on_the_same_day_still_contributes_to_the_denominator() -> TestResult {
    let bytes = u64::MAX - 1;
    let (mut day, mut views) = (Day::default(), LogViewDay::default());
    rec_act(&mut day, &mut views, FACTS_PROJ, "check", bytes)?;
    rec_act(&mut day, &mut views, FACTS_PROJ, "read:missing_detail", bytes)?;
    rec_act(&mut day, &mut views, GREP_VIEW, "start", bytes)?;
    let rep = report_json(&[(&History::from([(10, day)]), &LogViewHistory::from([(10, views)]))])?;
    let lv = &rep["metrics"]["log_views"];
    assert_eq!(lv["status"], "complete");
    assert_bounds(&lv["grep_view"]["byte_share_of_views"], 1.0 / 3.0, 1.0 / 3.0);
    assert_bounds(&lv["log_facts"]["byte_share_of_logs"], 2.0 / 3.0, 2.0 / 3.0);
    Ok(())
}

#[test]
fn exact_view_sum_at_limit_needs_no_clipped_kind() -> TestResult {
    let third = u64::MAX / 3;
    let (mut day, mut views) = (Day::default(), LogViewDay::default());
    rec_act(&mut day, &mut views, FACTS_PROJ, "check", 2 * third)?;
    rec_act(&mut day, &mut views, GREP_VIEW, "read:missing_detail", third)?;
    let rep = report_json(&[(&History::from([(10, day)]), &LogViewHistory::from([(10, views)]))])?;
    let lv = &rep["metrics"]["log_views"];
    assert_eq!(lv["status"], "complete");
    assert_eq!(lv["total_views"]["output_bytes"], u64::MAX);
    assert_eq!(lv["unattributed"]["output_bytes"], 0);
    assert_bounds(&lv["log_facts"]["byte_share_of_views"], 2.0 / 3.0, 2.0 / 3.0);
    Ok(())
}

#[test]
fn unknown_grep_bytes_do_not_erase_exact_facts_bytes() -> TestResult {
    let mut h = History::new();
    let mut f = LogViewHistory::new();
    for (date, cmd, bytes) in [
        (8, FACTS_PROJ, u64::MAX - 1),
        (9, FACTS_PROJ, 1),
        (10, GREP_VIEW, u64::MAX - 1),
        (10, GREP_VIEW, u64::MAX - 1),
    ] {
        let day = h.entry(date).or_default();
        let views = f.entry(date).or_default();
        rec_act(day, views, cmd, "check", bytes)?;
    }
    let rep = report_json(&[(&h, &f)])?;
    let lv = &rep["metrics"]["log_views"];
    assert_eq!(lv["status"], "partial");
    assert_eq!(lv["log_facts"]["output_bytes"], u64::MAX);
    assert_eq!(lv["log_facts_projected"]["output_bytes"], u64::MAX);
    assert!(lv["grep_view"]["output_bytes"].is_null());
    assert!(lv["log_facts"]["byte_share_of_views"]["lower"].is_null());
    Ok(())
}
