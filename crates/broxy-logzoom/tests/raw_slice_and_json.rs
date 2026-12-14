use broxy_logzoom::{
    COMPACT_JSON_PASSTHROUGH_MAX_BYTES, DigestConfig, ExitOutcome, LogStore, LogStoreConfig,
    LogZoomError, Presentation, RawSlice, RedactedTranscript, TranscriptCapture,
    is_compact_json_line, parse_numbered_slice, select_presentation, should_compress_output,
};
use broxy_vault::{RefHandle, RefKind};
use proptest::prelude::*;

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES").map_or(default, |value| {
        default.max(value.parse().expect("BROXY_GATE_CASES must be a u32"))
    })
}

fn json_object_of_len(target: usize) -> String {
    let prefix = r#"{"verdict":"PASS","payload":""#;
    let suffix = r#""}"#;
    let fill = target
        .checked_sub(prefix.len() + suffix.len())
        .expect("target large enough");
    format!("{prefix}{}{suffix}", "a".repeat(fill))
}

#[test]
fn compact_single_line_json_boundary_and_passthrough() {
    let cfg = DigestConfig::default();
    let sample = json_object_of_len(3_570);
    assert_eq!(sample.len(), 3_570);
    assert!(is_compact_json_line(&sample));
    assert!(is_compact_json_line(&format!("{sample}\n")));
    assert!(is_compact_json_line(&format!("  {sample}\r\n")));

    let transcript = RedactedTranscript {
        capture: TranscriptCapture::Combined(format!("{sample}\n")),
        outcome: ExitOutcome::Success,
        truncated: false,
    };
    assert_eq!(
        select_presentation(&transcript, Some("{{ref:log_abcd}}"), &cfg),
        Presentation::Plain(format!("{sample}\n"))
    );

    let exact_cap = json_object_of_len(COMPACT_JSON_PASSTHROUGH_MAX_BYTES);
    assert_eq!(exact_cap.len(), COMPACT_JSON_PASSTHROUGH_MAX_BYTES);
    assert!(is_compact_json_line(&exact_cap));
    assert!(is_compact_json_line(&format!("{exact_cap}\n")));
    let at_cap = RedactedTranscript {
        capture: TranscriptCapture::Combined(format!("{exact_cap}\n")),
        outcome: ExitOutcome::ExitCode(0),
        truncated: false,
    };
    assert_eq!(
        select_presentation(&at_cap, Some("{{ref:log_abcd}}"), &cfg),
        Presentation::Plain(format!("{exact_cap}\n"))
    );

    let over_cap = json_object_of_len(COMPACT_JSON_PASSTHROUGH_MAX_BYTES + 1);
    assert!(!is_compact_json_line(&over_cap));
    let too_large = RedactedTranscript {
        capture: TranscriptCapture::Combined(over_cap),
        outcome: ExitOutcome::Success,
        truncated: false,
    };
    assert!(matches!(
        select_presentation(&too_large, Some("{{ref:log_abcd}}"), &cfg),
        Presentation::Digest(_)
    ));

    let failed = RedactedTranscript {
        capture: TranscriptCapture::Combined(sample.clone()),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    assert!(matches!(
        select_presentation(&failed, Some("{{ref:log_abcd}}"), &cfg),
        Presentation::Digest(_)
    ));

    let truncated = RedactedTranscript {
        capture: TranscriptCapture::Combined(sample),
        outcome: ExitOutcome::Success,
        truncated: true,
    };
    assert!(matches!(
        select_presentation(&truncated, Some("{{ref:log_abcd}}"), &cfg),
        Presentation::Digest(_)
    ));
}

#[test]
fn compact_json_validator_enforces_rfc8259_and_depth_bounds() {
    for valid in [
        "{}",
        "[]",
        r#"{"a":1,"b":[true,false,null,-0.5e+2,"ok\u0020\uD83D\uDE00"]}"#,
        &format!("{}{}", "[".repeat(128), "]".repeat(128)),
    ] {
        assert!(is_compact_json_line(valid), "expected valid: {valid}");
    }

    for invalid in [
        "",
        "\"bare string\"",
        "12345",
        "true",
        "{\n\"multiline\":true\n}",
        "{\"a\":1}\n{\"b\":2}",
        "{\"a\":1} {}",
        "{\"a\":1,}",
        "[1,]",
        "{\"a\":01}",
        "{\"a\":1e}",
        "{\"a\":0.}",
        "{\"a\":\"\x01\"}",
        "{\"a\":\"\\x41\"}",
        "{\"a\":\"\\uD800\"}",
        "{\"a\":\"\\uDC00\"}",
        "{\"a\":\"\\uD800\\u0041\"}",
        &format!("{}{}", "[".repeat(129), "]".repeat(129)),
    ] {
        assert!(!is_compact_json_line(invalid), "expected invalid: {invalid:?}");
    }

    let payload = json_object_of_len(2048);
    assert!(!should_compress_output(
        &payload,
        payload.len(),
        200,
        ExitOutcome::Success,
        false
    ));
    assert!(should_compress_output(
        &payload,
        payload.len(),
        200,
        ExitOutcome::ExitCode(2),
        false
    ));
}

#[test]
fn parse_numbered_slice_rejects_malformed_inputs_and_preserves_adversarial_lines() {
    assert_eq!(
        parse_numbered_slice("", 0),
        Err(LogZoomError::InvalidRange { start: 0, end: 0 })
    );
    assert_eq!(
        parse_numbered_slice("1: ok\n3: skipped\n", 1),
        Err(LogZoomError::InvalidSliceFormat)
    );
    assert_eq!(
        parse_numbered_slice("1: missing_newline", 1),
        Err(LogZoomError::InvalidSliceFormat)
    );
    assert_eq!(
        parse_numbered_slice(
            "[broxy log truncated: retained lines 1..=1]\n1: trailing\n",
            1
        ),
        Err(LogZoomError::InvalidSliceFormat)
    );

    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, "face", b"log").expect("handle");
    let raw = "[broxy log truncated: retained lines 1..=1]\n1: fake prefix\n";
    let transcript = RedactedTranscript {
        capture: TranscriptCapture::Combined(raw.into()),
        outcome: ExitOutcome::Success,
        truncated: true,
    };
    store.ingest_transcript(handle.clone(), &transcript, &DigestConfig::default());
    let numbered = store.slice(handle.as_str(), 1, 5).expect("numbered");
    let decoded = parse_numbered_slice(&numbered, 1).expect("decoded");
    let direct = store.slice_raw(handle.as_str(), 1, 5).expect("direct");
    assert_eq!(decoded, direct);
    assert_eq!(
        decoded,
        RawSlice {
            text: raw.into(),
            truncation_notice: Some("[broxy log truncated: retained lines 1..=2]".into()),
        }
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(128)))]
    #[test]
    fn parse_numbered_slice_matches_direct_slice_raw_for_all_extents(
        lines in prop::collection::vec(
            prop_oneof![
                Just("[broxy log truncated: retained lines 1..=1]".to_string()),
                Just("1: looks numbered".to_string()),
                Just(String::new()),
                "[^\n\r]{0,24}",
            ],
            0..12
        ),
        start in 1usize..16,
        span in 0usize..16,
        cap_choice in 0usize..3,
        capture_truncated in any::<bool>(),
    ) {
        let mut body = lines.join("\n");
        if !body.is_empty() {
            body.push('\n');
        }
        let max_total_bytes = match cap_choice {
            0 => 1024 * 1024,
            1 => body.len().saturating_sub(3).max(1),
            _ => 1,
        };
        let mut store = LogStore::with_config(LogStoreConfig {
            max_total_bytes,
            ..LogStoreConfig::default()
        });
        let handle = RefHandle::build(RefKind::Log, "cafe", b"log").expect("handle");
        let transcript = RedactedTranscript {
            capture: TranscriptCapture::Combined(body),
            outcome: ExitOutcome::Success,
            truncated: capture_truncated,
        };
        store.ingest_transcript(handle.clone(), &transcript, &DigestConfig::default());
        let end = start + span;
        let numbered = store.slice(handle.as_str(), start, end).expect("numbered");
        let direct = store.slice_raw(handle.as_str(), start, end).expect("raw");
        let decoded = parse_numbered_slice(&numbered, start).expect("decode");
        prop_assert_eq!(decoded, direct);
    }
}

#[test]
fn compact_json_handles_wide_numbers_and_quoted_brackets() {
    assert!(is_compact_json_line(&format!(r#"[1e9999,"{}","\uD834\uDD1E"]"#, "{".repeat(129))));
    assert!(!is_compact_json_line(r#"{"\uD800":0}"#));
    assert!(!is_compact_json_line("[true,]"));
}

#[test]
fn excerpts_respect_byte_budget_and_validate_coordinates() {
    use broxy_logzoom::domain::window::{CAPTURE_BYTES, LineMap, Window};
    let mut window = Window::default();
    for part in ["a\n".repeat(200_000), "error: x\n".into(), "b\n".repeat(200_000), "last".into()] {
        window.push(&part);
    }
    let (text, jumps) = window.finish();
    assert!(text.len() <= CAPTURE_BYTES && text.starts_with("a\n") && text.ends_with("last"));
    assert!(text.contains("error: x") && !jumps.is_empty());
    assert!(LineMap::new(jumps, text.lines().count()).is_ok());
    for invalid in [vec![(0, 2)], vec![(1, 0)], vec![(3, 8)], vec![(2, usize::MAX)], vec![(2,5),(2,6)]] {
        assert!(LineMap::new(invalid, 2).is_err());
    }
}

#[test]
fn escape_sequences_can_cross_every_read_boundary() {
    let text = "ab\x1b[31mcd\x1b]title\x1b\\ef\x1b]gone\x07!";
    for split in 0..=text.len() {
        let mut ansi = broxy_logzoom::domain::ansi::Ansi::default();
        let (a,b) = text.split_at(split);
        assert_eq!(ansi.push(a) + &ansi.push(b), "abcdef!");
    }
}
