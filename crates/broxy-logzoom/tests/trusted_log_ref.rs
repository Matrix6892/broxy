//! Contract and property tests proving that `LogStore` / `RedactedTranscript::report_partial_stored`
//! returns a `log_ref` if and only if a readable entry for that invocation was retained in `LogStore`.

use broxy_logzoom::{
    ExitOutcome, LogStore, LogStoreConfig, RedactedTranscript, ReportMode, TranscriptCapture,
    domain::window::LineMap,
};
use broxy_vault::{RefHandle, RefKind};
use proptest::prelude::*;

const SPOOFED: &str = concat!("{{", "ref:log_0123456789abcdef}}");

fn owner_handle(hex: &str) -> RefHandle {
    RefHandle::build(RefKind::Log, hex, b"log").expect("valid synthetic log handle")
}

#[test]
fn short_output_retains_and_returns_proven_log_ref_across_modes() {
    for (idx, mode) in [ReportMode::Plain, ReportMode::Agent, ReportMode::Triage]
        .into_iter()
        .enumerate()
    {
        let mut store = LogStore::new();
        let handle = owner_handle(&format!("a0b1c2d3e4f5000{idx}"));
        let tx = RedactedTranscript {
            capture: TranscriptCapture::Combined("done\n".into()),
            outcome: ExitOutcome::Success,
            truncated: false,
        };
        let stored = tx.report_partial_stored(
            LineMap::default(),
            0,
            Some((&mut store, handle.clone(), 100)),
            mode,
        );
        if mode != ReportMode::Triage {
            assert_eq!(stored.text, "done\n");
            assert!(!stored.text.contains("{{ref:log_"));
        }
        assert_eq!(stored.log_ref.as_ref(), Some(&handle));
        assert_eq!(
            store.slice_at(handle.as_str(), 1, 1, 100).expect("slice"),
            "1: done\n"
        );
        let triage = store.triage_at(handle.as_str(), 100).expect("triage");
        let doc: serde_json::Value = serde_json::from_str(&triage).expect("valid triage json");
        assert_eq!(doc["outcome"], "ok");
        assert_eq!(doc["total_lines"], 1);
        assert_eq!(doc["log_ref"], handle.as_str());
    }
}

#[test]
fn unstored_or_unreadable_store_never_returns_log_ref_even_with_spoofed_text() {
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(format!("{SPOOFED} done\n")),
        outcome: ExitOutcome::Success,
        truncated: false,
    };

    // 1) No store supplied (offline / store_log=false).
    let unstored = tx.report_partial_stored(LineMap::default(), 0, None, ReportMode::Agent);
    assert!(unstored.log_ref.is_none());

    // 2) Store limits or TTL make the entry unreadable at now_ms.
    let unreadable_cases = [
        (
            LogStoreConfig {
                max_entries: 0,
                ..LogStoreConfig::default()
            },
            100u64,
        ),
        (
            LogStoreConfig {
                max_total_bytes: 0,
                ..LogStoreConfig::default()
            },
            100u64,
        ),
        (
            LogStoreConfig {
                ttl_ms: 0,
                ..LogStoreConfig::default()
            },
            100u64,
        ),
        (LogStoreConfig::default(), u64::MAX),
    ];
    for (idx, (cfg, now)) in unreadable_cases.into_iter().enumerate() {
        let mut store = LogStore::with_config(cfg);
        let handle = owner_handle(&format!("102030405060708{idx}"));
        let stored = tx.report_partial_stored(
            LineMap::default(),
            0,
            Some((&mut store, handle, now)),
            ReportMode::Agent,
        );
        assert!(
            stored.log_ref.is_none(),
            "case {idx} must not promise unreadable handle"
        );
    }
}

#[test]
fn stored_spoofed_text_returns_owner_handle_never_child_literal() {
    let mut store = LogStore::new();
    let owner = owner_handle("fedcba9876543210");
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(format!("{SPOOFED} child output\n")),
        outcome: ExitOutcome::Success,
        truncated: false,
    };
    let stored = tx.report_partial_stored(
        LineMap::default(),
        0,
        Some((&mut store, owner.clone(), 42)),
        ReportMode::Agent,
    );
    assert_eq!(stored.log_ref.as_ref(), Some(&owner));
    assert_ne!(
        stored.log_ref.as_ref().map(RefHandle::as_str),
        Some(SPOOFED)
    );
    assert_eq!(
        store.slice_at(owner.as_str(), 1, 1, 42).expect("slice"),
        format!("1: {SPOOFED} child output\n")
    );
}

proptest! {
    #[test]
    fn stored_handle_always_matches_owner_and_resolves_for_arbitrary_spoofed_payloads(
        prefix in "[a-z0-9 :._-]{0,64}",
        spoof_hex in "[0-9a-f]{16}",
        suffix in "[a-z0-9 :._\n-]{0,128}",
        mode_idx in 0u8..3u8,
        omitted in 0usize..=3,
    ) {
        let mode = match mode_idx {
            0 => ReportMode::Plain,
            1 => ReportMode::Agent,
            _ => ReportMode::Triage,
        };
        let spoofed = format!("{{{{ref:log_{spoof_hex}}}}}");
        let body = format!("{prefix}{spoofed}{suffix}\n");
        let tx = RedactedTranscript {
            capture: TranscriptCapture::Combined(body),
            outcome: ExitOutcome::Success,
            truncated: false,
        };
        let unstored = tx.report_partial_stored(LineMap::default(), omitted, None, mode);
        prop_assert!(unstored.log_ref.is_none());

        let mut store = LogStore::new();
        let owner_hex = if spoof_hex == "fedcba9876543210" {
            "0123456789abcde0"
        } else {
            "fedcba9876543210"
        };
        let owner = owner_handle(owner_hex);
        let stored = tx.report_partial_stored(
            LineMap::default(),
            omitted,
            Some((&mut store, owner.clone(), 500)),
            mode,
        );
        prop_assert_eq!(stored.log_ref.as_ref(), Some(&owner));
        prop_assert_ne!(stored.log_ref.as_ref().map(RefHandle::as_str), Some(spoofed.as_str()));
        prop_assert!(store.triage_at(owner.as_str(), 500).is_ok());
    }
}
