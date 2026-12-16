use broxy_logzoom::{
    DigestConfig, ExitOutcome, LogStore, LogStoreConfig, Presentation, RedactedTranscript,
    TranscriptCapture, build_digest, select_presentation,
};
use broxy_vault::{RefHandle, RefKind};
use proptest::prelude::*;

fn combined(output: &str, outcome: ExitOutcome) -> RedactedTranscript {
    RedactedTranscript {
        capture: TranscriptCapture::Combined(output.into()),
        outcome,
        truncated: false,
    }
}

#[test]
fn numbered_pipe_and_silent_failures_stay_plain() {
    let rows: String = (1..=21).map(|i| format!("{i}\n")).collect();
    assert_eq!(rows.len(), 54);
    let cfg = DigestConfig::default();
    for handle in [None, Some("{{ref:log_abcd}}")] {
        assert_eq!(
            select_presentation(&combined(&rows, ExitOutcome::Success), handle, &cfg),
            Presentation::Plain(rows.clone())
        );
        for (outcome, label) in [
            (ExitOutcome::Signal(15), "FAILED (signal 15)"),
            (ExitOutcome::ExitCode(143), "FAILED (exit code 143)"),
            (ExitOutcome::SpawnFailed, "FAILED (spawn failed)"),
        ] {
            let Presentation::Plain(text) =
                select_presentation(&combined("", outcome), handle, &cfg)
            else {
                panic!("empty failure must stay plain")
            };
            assert!(text.starts_with(label));
        }
    }
}

#[test]
fn cap_discloses_the_addressable_prefix() {
    let cfg = DigestConfig::default();
    for (bytes, bounds, expected) in [
        (1, "none", ""),
        (3, "1..=1", "1: я\n"),
        (5, "1..=2", "1: я\n2: ю\n"),
    ] {
        let mut store = LogStore::with_config(LogStoreConfig {
            max_total_bytes: bytes,
            ..Default::default()
        });
        let handle = RefHandle::build(RefKind::Log, "beef", b"log").expect("handle");
        let t = combined("я\nюжный\n", ExitOutcome::Success);
        let Presentation::Plain(text) = store.ingest_transcript(handle.clone(), &t, &cfg) else {
            panic!("small capture")
        };
        assert!(text.contains(&format!("retained lines={bounds}")), "{text}");
        assert_eq!(
            store.slice(handle.as_str(), 1, 20).expect("slice"),
            format!("{expected}[broxy log truncated: retained lines {bounds}]\n")
        );
    }
}

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES").map_or(default, |value| {
        default.max(value.parse().expect("BROXY_GATE_CASES must be a u32"))
    })
}

fn check_candidate(handle: Option<&str>) {
    for rows in [20, 21] {
        for bytes in [4095, 4096, 4097] {
            let mut raw = "я\n".repeat(rows - 1);
            raw.push_str(&"a".repeat(bytes - raw.len()));
            let cfg = DigestConfig::default();
            let d = build_digest(&raw, handle.unwrap_or(""), &cfg);
            let expected = if d.digest.len() < raw.len() {
                Presentation::Digest(d)
            } else {
                Presentation::Plain(raw.clone())
            };
            let t = combined(&raw, ExitOutcome::Success);
            assert_eq!(select_presentation(&t, handle, &cfg), expected);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(ProptestConfig::default().cases)))]
    #[test]
    fn presentation_compares_the_rendered_candidate(handle_length in 0usize..1800) {
        let id = "h".repeat(handle_length);
        check_candidate(Some(&id));
    }
}

#[test]
fn truncation_and_whole_buffer_anchors_agree_with_drilldown() {
    let mut transcript = combined(
        "stdout\r\n\x1b[31mошибка\x1b[0m\nlast stderr",
        ExitOutcome::Success,
    );
    let cfg = DigestConfig::default();
    let handle = RefHandle::build(RefKind::Log, "cafe", b"log").expect("handle");
    let mut store = LogStore::new();
    let result = store.ingest_transcript(handle.clone(), &transcript, &cfg);
    assert_eq!(
        result,
        Presentation::Plain("stdout\r\n\x1b[31mошибка\x1b[0m\nlast stderr".into())
    );
    assert!(
        store
            .grep(handle.as_str(), "^ошибка$", 2)
            .expect("regex")
            .is_empty()
    );
    assert_eq!(
        store
            .grep(handle.as_str(), "(?m)^ошибка$", 2)
            .expect("regex")[0]
            .line_number,
        2
    );
    assert_eq!(
        store
            .grep(handle.as_str(), "ошибка\nlast", 2)
            .expect("regex")[0]
            .line_number,
        2
    );

    transcript.truncated = true;
    let Presentation::Plain(text) = select_presentation(&transcript, None, &cfg) else {
        panic!("short")
    };
    assert!(text.starts_with("capture truncated\n"));
    let mut store = LogStore::with_config(LogStoreConfig {
        max_total_bytes: 5,
        ..Default::default()
    });
    let raw = "abc\n".repeat(150);
    let digest = store.ingest(handle.clone(), &raw, &cfg);
    let Presentation::Digest(selected) =
        store.ingest_transcript(handle.clone(), &combined(&raw, ExitOutcome::Success), &cfg)
    else {
        panic!("long")
    };
    assert_eq!(selected, digest);
    assert!(
        digest
            .digest
            .contains("retained lines=1..=2 (last line partial)")
    );
    assert_eq!(digest.digest.len(), digest.digest_chars);
    assert_eq!(
        store.slice(handle.as_str(), 1, 150).expect("slice"),
        "1: abc\n2: a\n[broxy log truncated: retained lines 1..=2]\n"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(ProptestConfig::default().cases)))]
    #[test]
    fn typed_diagnostics_survive_combined_capture(
        forbidden in prop::collection::vec(any::<bool>(), 0..20),
        failed in any::<bool>(), worker in 0u32..1000,
    ) {
        let mut raw = format!("   Checking crate-error v1.0.{worker}\n");
        let mut codes = std::collections::BTreeSet::new();
        for blocked in forbidden {
            let code = if blocked { 403 } else { 401 };
            codes.insert(code);
            raw.push_str(&format!("\x1b[31merror: HTTP {code}\x1b[0m\n"));
        }
        raw.push_str(&format!("{} failed\n", u8::from(failed)));
        raw.push_str(&"обработка\n".repeat(500));
        let outcome = if failed { ExitOutcome::Signal(15) } else { ExitOutcome::Success };
        let Presentation::Digest(d) = select_presentation(&combined(&raw, outcome), None, &Default::default())
        else { return Err(TestCaseError::fail("long progress should compress")) };
        prop_assert_eq!(d.unique_errors, codes.len() + usize::from(failed));
        prop_assert_eq!(d.digest.starts_with("FAILED (signal 15)"), failed);
        for code in codes {
            let literal = format!("error: HTTP {code}");
            prop_assert!(d.digest.contains(&literal));
        }
    }
}

#[test]
fn equal_cost_stays_plain_and_one_byte_of_savings_selects_digest() {
    // The no-handle case is independent of the generated handle length.
    check_candidate(None);
    let cfg = DigestConfig {
        tail_lines: 0,
        max_top_repeated: 0,
        ..Default::default()
    };
    for handle in [None, Some("{{ref:log_abcd}}")] {
        let threshold = build_digest("x", handle.unwrap_or(""), &cfg).digest.len();
        for size in [threshold - 1, threshold, threshold + 1] {
            let raw = "x".repeat(size);
            let output = select_presentation(&combined(&raw, ExitOutcome::Success), handle, &cfg);
            assert_eq!(matches!(output, Presentation::Digest(_)), size > threshold);
        }
    }
}

#[test]
fn separated_capture_keeps_stderr_boundary_for_opaque_failure() {
    let cfg = DigestConfig::default();
    let transcript = RedactedTranscript {
        capture: TranscriptCapture::Separated {
            stdout: "working\n".repeat(100).trim_end().to_owned(),
            stderr: "  at opaque:42".into(),
        },
        outcome: ExitOutcome::ExitCode(2),
        truncated: true,
    };
    let handle = RefHandle::build(RefKind::Log, "beef", b"log").expect("handle");
    let mut store = LogStore::new();
    let online = store.ingest_transcript_at(handle.clone(), &transcript, &cfg, 42);
    assert_eq!(
        online,
        select_presentation(&transcript, Some(handle.as_str()), &cfg)
    );
    let Presentation::Digest(d) = online else {
        panic!("repeated progress compresses")
    };
    assert!(d.digest.starts_with("FAILED (exit code 2)"));
    assert!(d.digest.contains("capture truncated"));
    assert!(d.digest.ends_with("[STDERR]\n  at opaque:42"));
    assert_eq!(
        store
            .slice_at(handle.as_str(), 101, 101, 42)
            .expect("slice"),
        "101:   at opaque:42\n"
    );
}
