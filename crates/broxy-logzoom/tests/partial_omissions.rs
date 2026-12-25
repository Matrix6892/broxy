//! Regression and adversarial boundary tests for partial omission notices in LogZoom.

use broxy_logzoom::{
    ExitOutcome, LogStore, RedactedTranscript, ReportMode, TranscriptCapture,
    domain::window::LineMap, parse_numbered_slice,
};
use broxy_vault::{RefHandle, RefKind};
use serde_json::Value;

#[test]
fn partial_omissions_persist_across_plain_digest_triage_and_drill_down()
-> Result<(), Box<dyn std::error::Error>> {
    let cleaned = concat!(
        "src/lib.rs:42:13: error[E0308]: mismatched types\n",
        "[broxy: omitted malformed private JSON line]\n",
        "ordinary row\n",
    );
    let transcript = RedactedTranscript {
        capture: TranscriptCapture::Combined(cleaned.into()),
        outcome: ExitOutcome::Success,
        truncated: false,
    };

    // Short plain & agent outputs keep E0308 and prepend an unremovable partial header.
    for mode in [ReportMode::Plain, ReportMode::Agent] {
        let out = transcript.report_partial(LineMap::default(), 1, None, mode);
        assert!(out.contains("E0308"), "missing E0308 in {out}");
        assert!(
            out.contains("partial output: omitted 1 malformed private JSON line"),
            "missing partial header in {out}"
        );
        assert!(out.contains("[broxy: omitted malformed private JSON line]"));
    }

    // Stored log preserves incompleteness across triage, slice, raw slice, grep, and LogView.
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, "0123456789abcdef", b"log")?;
    let triage_json = transcript.report_partial(
        LineMap::default(),
        1,
        Some((&mut store, handle.clone(), 1)),
        ReportMode::Triage,
    );
    let doc: Value = serde_json::from_str(&triage_json)?;
    assert_eq!(doc["outcome"], "ok");
    assert_eq!(doc["exit_code"], 0);
    assert_eq!(doc["partial"], true);
    assert_eq!(doc["omitted_lines"], 1);
    assert_eq!(doc["incomplete_reason"], "malformed_private_json");
    assert_eq!(doc["drill_needed"], true);
    assert_eq!(doc["frames"][0]["code"], "E0308");
    assert_eq!(doc["error_lines"], 1);

    // Replay via log triage returns identical incompleteness metadata.
    assert_eq!(store.triage_at(handle.as_str(), 2)?, triage_json);

    // Even slicing ONLY line 1 (safe line) still carries the unremovable omission notice.
    let numbered = store.slice_at(handle.as_str(), 1, 1, 2)?;
    assert!(numbered.contains("1: src/lib.rs:42:13: error[E0308]"));
    assert!(numbered.contains("[broxy log incomplete: omitted 1 malformed private JSON line]"));
    let parsed = parse_numbered_slice(&numbered, 1)?;
    assert_eq!(
        parsed.truncation_notice.as_deref(),
        Some("[broxy log incomplete: omitted 1 malformed private JSON line]")
    );

    let raw = store.slice_raw_at(handle.as_str(), 1, 1, 2)?;
    assert_eq!(
        raw.text,
        "src/lib.rs:42:13: error[E0308]: mismatched types\n"
    );
    assert_eq!(
        raw.truncation_notice.as_deref(),
        Some("[broxy log incomplete: omitted 1 malformed private JSON line]")
    );

    // Grep hitting only line 1 still returns an unremovable incompleteness notice.
    let (hits, notice) = store.grep_with_notice_at(handle.as_str(), "E0308", 10, 2)?;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].line_number, 1);
    assert_eq!(
        notice.as_deref(),
        Some("[broxy log incomplete: omitted 1 malformed private JSON line]")
    );

    // LogView slice & grep pages include the partial disclosure in truncation_notice.
    let page = store.view_at(
        handle.as_str(),
        broxy_logzoom::LogView::Slice {
            lines: broxy_logzoom::LineRange::try_from((1, 1))?,
            budget: broxy_logzoom::ByteBudget::try_from(1024)?,
        },
        2,
    )?;
    assert!(
        page.truncation_notice
            .as_deref()
            .is_some_and(|n| n.contains("omitted 1 malformed private JSON line"))
    );

    // Large digest also embeds the unremovable partial notice in its header.
    let large = format!("{cleaned}{}", "ordinary row\n".repeat(400));
    let large_tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(large),
        outcome: ExitOutcome::Success,
        truncated: false,
    };
    let h2 = RefHandle::build(RefKind::Log, "fedcba9876543210", b"log")?;
    let digest = large_tx.report_partial(
        LineMap::default(),
        1,
        Some((&mut store, h2, 3)),
        ReportMode::Plain,
    );
    assert!(digest.contains("E0308"));
    assert!(digest.contains("partial output: omitted 1 malformed private JSON line"));
    Ok(())
}
