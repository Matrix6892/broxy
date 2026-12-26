//! Pure domain unit and property tests for companion `log_views` accounting
//! (`log facts` projected & key-only vs numbered `grep_view`), closure honesty, and `u128` bounds.

use proptest::prelude::*;
use serde_json::{Value, json};

use super::super::{
    Call, Day, Delivery, Event, Flush, History, Labels, LogViewDay, LogViewHistory, ReasonHistory,
    Stage, Streams,
    facts::{LogViewKind, LogViewTotals},
};
use super::{TestResult, approx};
use crate::domain::args;

const FACTS_PROJ: &[&str] = &[
    "log",
    "facts",
    "--field",
    "status",
    "{{ref:log_1|len=10|a..b}}",
    "k01",
];
const FACTS_RAW: &[&str] = &["log", "facts", "{{ref:log_1|len=10|a..b}}", "k01"];
const GREP_VIEW: &[&str] = &["log", "grep", "-C", "2", "{{ref:log_1|len=10|a..b}}", "err"];
const GREP_RAW_VIEW: &[&str] = &[
    "log",
    "grep",
    "-C",
    "2",
    "--raw",
    "{{ref:log_1|len=10|a..b}}",
    "err",
];
const SLICE_OP: &[&str] = &["log", "slice", "{{ref:log_1|len=10|a..b}}", "1..5"];

fn record_both(
    day: &mut Day,
    views: &mut LogViewDay,
    argv: &[&str],
    purpose: &str,
    reason: &str,
    bytes: u64,
    ok: bool,
) -> TestResult {
    let cmd = args::parse(argv.iter().map(|&s| s.into()))?;
    let mut call = Call::start(&cmd, Labels::parse(purpose, reason, "unchanged"))
        .ok_or("expected observed command")?;
    call.dispatched();
    if !ok {
        call.stage = Stage::Ipc;
    }
    let out = Streams {
        stdout: bytes,
        stderr: 0,
    };
    views.observe(&call, Delivery::Complete, out);
    day.record(Event::Finished(
        call,
        Delivery::Complete,
        out,
        Flush::Ordinary,
    ));
    Ok(())
}

fn companions_json(
    shards: &[(&History, &LogViewHistory)],
    today: u64,
    days: u64,
) -> TestResult<Value> {
    let report = Day::report_with_companions(shards, &ReasonHistory::new(), today, days);
    Ok(serde_json::to_value(report)?)
}

fn assert_bounds(node: &Value, lo: f64, hi: f64) {
    assert!(approx(node["lower"].as_f64(), lo));
    assert!(approx(node["upper"].as_f64(), hi));
}

#[test]
fn separates_facts_projected_key_only_and_grep_view_with_exact_bounds() -> TestResult {
    let mut day = Day::default();
    let mut views = LogViewDay::default();
    for (argv, purpose, reason, bytes) in [
        (FACTS_PROJ, "verify", "planned", 60),
        (FACTS_PROJ, "drill", "missing_detail", 80),
        (FACTS_RAW, "retry", "wrong_request", 260),
        (GREP_VIEW, "drill", "capture_gap", 600),
        (GREP_RAW_VIEW, "verify", "planned", 300),
        (SLICE_OP, "verify", "planned", 700),
    ] {
        record_both(&mut day, &mut views, argv, purpose, reason, bytes, true)?;
    }
    let (h, f) = (
        History::from([(10, day)]),
        LogViewHistory::from([(10, views)]),
    );
    let rep = companions_json(&[(&h, &f)], 10, 7)?;
    assert_eq!(rep["counts"]["operations"]["grep_view"]["calls"], 4);
    assert_eq!(
        rep["counts"]["operations"]["grep_view"]["output_bytes"],
        1000
    );

    let lv = &rep["metrics"]["log_views"];
    assert_eq!(lv["status"], "complete");
    assert_eq!(
        lv["total_views"],
        json!({"calls": 4, "complete": 4, "output_bytes": 1000})
    );
    assert_eq!(
        lv["unattributed"],
        json!({"calls": 0, "complete": 0, "output_bytes": 0})
    );
    assert_eq!(lv["log_facts"]["calls"], 3);
    assert_eq!(lv["log_facts"]["output_bytes"], 400);
    assert_eq!(lv["log_facts"]["forced_rework_calls"], 1);
    assert_eq!(lv["log_facts"]["planned_check_calls"], 1);
    assert_eq!(lv["log_facts"]["task_fix_calls"], 1);
    assert_eq!(lv["log_facts_projected"]["calls"], 2);
    assert_eq!(lv["log_facts_projected"]["output_bytes"], 140);
    assert_eq!(lv["log_facts_projected"]["planned_check_calls"], 1);
    assert_eq!(lv["log_facts_key_only"]["calls"], 1);
    assert_eq!(lv["log_facts_key_only"]["output_bytes"], 260);
    assert_eq!(lv["log_facts_key_only"]["planned_check_calls"], 0);
    assert_eq!(lv["grep_view"]["calls"], 1);
    assert_eq!(lv["grep_view"]["output_bytes"], 600);
    assert_eq!(lv["grep_view"]["forced_rework_calls"], 1);
    assert_eq!(lv["grep_view"]["planned_check_calls"], 0);

    assert_bounds(&lv["log_facts"]["share_of_views"], 0.75, 0.75);
    assert_bounds(&lv["log_facts"]["byte_share_of_views"], 0.4, 0.4);
    assert_bounds(
        &lv["log_facts_projected"]["byte_share_of_views"],
        0.14,
        0.14,
    );
    assert_bounds(&lv["grep_view"]["share_of_logs"], 1.0 / 6.0, 1.0 / 6.0);
    assert_bounds(&lv["log_facts"]["byte_share_of_logs"], 0.2, 0.2);
    Ok(())
}

#[test]
fn legacy_partial_and_inconsistent_windows_never_fabricate_attribution() -> TestResult {
    let mut old_day = Day::default();
    let mut ignored = LogViewDay::default();
    for (argv, bytes) in [(FACTS_PROJ, 100), (GREP_VIEW, 400)] {
        record_both(
            &mut old_day,
            &mut ignored,
            argv,
            "verify",
            "planned",
            bytes,
            true,
        )?;
    }
    let h_old = History::from([(9, old_day)]);
    let empty_f = LogViewHistory::new();
    let uv = &companions_json(&[(&h_old, &empty_f)], 10, 7)?["metrics"]["log_views"];
    assert_eq!(uv["status"], "unavailable");
    assert_eq!(uv["log_facts"]["calls"], 0);
    assert_eq!(uv["grep_view"]["calls"], 0);
    assert_eq!(
        uv["unattributed"],
        json!({"calls": 2, "complete": 2, "output_bytes": 500})
    );
    assert_bounds(&uv["log_facts"]["share_of_views"], 0.0, 1.0);
    assert_bounds(&uv["grep_view"]["byte_share_of_views"], 0.0, 1.0);

    let mut new_day = Day::default();
    let mut new_views = LogViewDay::default();
    for (argv, bytes) in [(FACTS_PROJ, 100), (GREP_VIEW, 400)] {
        record_both(
            &mut new_day,
            &mut new_views,
            argv,
            "verify",
            "planned",
            bytes,
            true,
        )?;
    }
    let mut h_mix = h_old;
    h_mix.insert(10, new_day);
    let f_mix = LogViewHistory::from([(10, new_views)]);
    let pv = &companions_json(&[(&h_mix, &f_mix)], 10, 7)?["metrics"]["log_views"];
    assert_eq!(pv["status"], "partial");
    assert_eq!(
        pv["unattributed"],
        json!({"calls": 2, "complete": 2, "output_bytes": 500})
    );
    assert_bounds(&pv["log_facts"]["share_of_views"], 0.25, 0.75);
    assert_bounds(&pv["log_facts"]["byte_share_of_views"], 0.1, 0.6);

    let mut bad_views = f_mix;
    bad_views
        .entry(10)
        .or_default()
        .views
        .entry(LogViewKind::LogFactsProjected)
        .or_default()
        .calls += 1;
    let iv = &companions_json(&[(&h_mix, &bad_views)], 10, 7)?["metrics"]["log_views"];
    assert_eq!(iv["status"], "inconsistent");
    assert!(iv["total_views"]["calls"].is_null());
    assert!(iv["unattributed"]["calls"].is_null());
    assert!(iv["log_facts"]["calls"].is_null());
    assert!(iv["log_facts"]["share_of_views"]["lower"].is_null());
    assert!(iv["grep_view"]["byte_share_of_views"]["upper"].is_null());
    Ok(())
}

#[test]
fn multi_shard_rates_require_exact_inputs_before_widening() -> TestResult {
    let mk_eff = |calls: u64, bytes: u64| -> TestResult<Day> {
        Ok(serde_json::from_value(json!({
            "operations": {
                "grep_view": {
                    "calls": calls, "complete": calls,
                    "input_bytes": 0, "output_bytes": bytes, "expanded_bytes": 0
                }
            },
            "child": {"not_applicable": calls},
            "stage": {"ok": calls},
            "delivery": {"complete": calls},
            "measurement": {"complete": calls},
            "purpose": {"verify": {"calls": calls, "output_bytes": bytes}},
            "reason": {"planned": {"calls": calls, "output_bytes": bytes}},
            "mode_switch": {"unchanged": {"calls": calls, "output_bytes": bytes}},
            "log_purpose": {"verify": {"calls": calls, "output_bytes": bytes}},
            "log_drill": {"other": {"calls": calls, "output_bytes": bytes}},
            "steps": {},
            "raw_input": {"stdout": 0, "stderr": 0},
            "raw_output": {"stdout": 0, "stderr": 0},
            "failed_before_spawn": 0, "failed_after_spawn": 0,
            "child_zero_and_output_failed": 0,
            "capture_abort_requested": 0, "late_flush_failed": 0
        }))?)
    };
    let mk_views = |kind: LogViewKind, calls: u64, bytes: u64| -> LogViewDay {
        let mut d = LogViewDay::default();
        let t = LogViewTotals {
            calls,
            complete: calls,
            output_bytes: bytes,
        };
        d.views.insert(kind, t);
        d.verify_calls.insert(kind, calls);
        d
    };
    // Widening two exact inputs preserves their ratios even when the sum overflows.
    // A single saturated input can instead conceal additional reads by an older client.
    for max in [u64::MAX - 1, u64::MAX] {
        let (h1, f1) = (
            History::from([(10, mk_eff(max, max)?)]),
            LogViewHistory::from([(10, mk_views(LogViewKind::LogFactsProjected, max, max))]),
        );
        let (h2, f2) = (
            History::from([(10, mk_eff(max, max)?)]),
            LogViewHistory::from([(10, mk_views(LogViewKind::GrepView, max, max))]),
        );
        let lv = &companions_json(&[(&h1, &f1), (&h2, &f2)], 10, 7)?["metrics"]["log_views"];
        assert!(lv["total_views"]["calls"].is_null());
        assert_eq!(lv["log_facts"]["calls"], max);
        assert_eq!(lv["log_facts"]["planned_check_calls"], max);
        assert_eq!(lv["grep_view"]["calls"], max);
        assert_eq!(lv["grep_view"]["planned_check_calls"], max);
        if max == u64::MAX {
            assert_eq!(lv["status"], "partial");
            assert!(lv["unattributed"]["calls"].is_null());
            assert!(lv["log_facts"]["share_of_views"]["lower"].is_null());
            assert!(lv["grep_view"]["byte_share_of_views"]["upper"].is_null());
        } else {
            assert_eq!(lv["status"], "complete");
            assert_eq!(lv["unattributed"]["calls"], 0);
            assert_bounds(&lv["log_facts"]["share_of_views"], 0.5, 0.5);
            assert_bounds(&lv["grep_view"]["byte_share_of_views"], 0.5, 0.5);
        }
    }
    Ok(())
}

proptest! {
    #[test]
    fn mixed_legacy_and_companion_bounds_always_enclose_true_log_facts_share(
        events in proptest::collection::vec((0u64..7, 0usize..4, 0usize..5, any::<bool>(), 1u64..400, any::<bool>()), 1..40),
    ) {
        let (mut h, mut f) = (History::new(), LogViewHistory::new());
        let (mut tf_c, mut tf_b, mut tv_c, mut tv_b) = (0u64, 0u64, 0u64, 0u64);
        let labels = [
            ("verify", "planned"),
            ("drill", "planned"),
            ("retry", "planned"),
            ("drill", "missing_detail"),
            ("initial", "unknown"),
        ];
        for (offset, kind_idx, label_idx, is_new_build, bytes, ok) in events {
            let date = 100 - offset;
            let argv = [FACTS_PROJ, FACTS_RAW, GREP_VIEW, SLICE_OP][kind_idx];
            let (purpose, reason) = labels[label_idx];
            let day = h.entry(date).or_default();
            let mut scratch = LogViewDay::default();
            let target = if is_new_build { f.entry(date).or_default() } else { &mut scratch };
            record_both(day, target, argv, purpose, reason, bytes, ok)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            if kind_idx < 3 {
                tv_c += 1;
                if ok { tv_b += bytes; }
                if kind_idx < 2 {
                    tf_c += 1;
                    if ok { tf_b += bytes; }
                }
            }
        }
        // Every constructed companion history must round-trip through validated Deserialize.
        let encoded = serde_json::to_vec(&f).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let _: LogViewHistory =
            serde_json::from_slice(&encoded).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let report = Day::report_with_companions(&[(&h, &f)], &ReasonHistory::new(), 100, 7);
        let val = serde_json::to_value(report).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let lv = &val["metrics"]["log_views"];
        prop_assert_ne!(lv["status"].as_str(), Some("inconsistent"));
        for (field, num, den) in [
            ("share_of_views", tf_c, tv_c),
            ("byte_share_of_views", tf_b, tv_b),
        ] {
            if den > 0 {
                let lo = lv["log_facts"][field]["lower"].as_f64().unwrap_or(-1.0);
                let hi = lv["log_facts"][field]["upper"].as_f64().unwrap_or(-1.0);
                let truth = f64::from(u32::try_from(num).unwrap_or(0))
                    / f64::from(u32::try_from(den).unwrap_or(1));
                prop_assert!(lo <= truth + 1e-12 && truth <= hi + 1e-12);
            }
        }
    }
}
