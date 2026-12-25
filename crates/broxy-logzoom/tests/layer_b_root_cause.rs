//! Regression, negative, edge-case, and property tests for root-cause retention,
//! unified error/code classification, rustc/assert context, and fail-closed `drill_needed`.

use broxy_logzoom::{
    DigestConfig, ExitOutcome, LogStore, LogStoreConfig, RedactedTranscript, ReportMode,
    TranscriptCapture, build_digest,
    domain::window::{CAPTURE_BYTES, LineMap, Window},
    triage_transcript,
};
use broxy_vault::{RefHandle, RefKind};
use proptest::prelude::*;
use serde_json::Value;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES").map_or(default, |value| {
        default.max(value.parse().expect("BROXY_GATE_CASES must be a u32"))
    })
}

fn parse_triage(json: &str) -> Result<Value> {
    Ok(serde_json::from_str(json)?)
}

fn has_code(doc: &Value, code: &str) -> bool {
    doc["frames"]
        .as_array()
        .is_some_and(|frames| frames.iter().any(|f| f["code"] == code))
}

#[test]
fn three_thousand_numbered_noise_lines_preserve_all_root_causes_without_false_confidence() -> Result
{
    let mut raw = String::with_capacity(180_000);
    for i in 1..=3_000usize {
        raw.push_str(&format!(
            "INFO {i:04} worker={} status=200 latency={}ms errors=0 timeout=30s ok\n",
            i % 8,
            (i % 20) + 1
        ));
        if i == 1_500 {
            raw.push_str("WARN upstream HTTP 503\n");
            raw.push_str("connect ECONNREFUSED\n");
            raw.push_str("operation timed out\n");
            raw.push_str("error: downstream HTTP 502\n");
        }
    }

    // 1. Plain digest retains all four lines with exact line coordinates and high compression.
    let handle = RefHandle::build(RefKind::Log, "0123456789abcdef", b"log")?;
    let digest = build_digest(&raw, handle.as_str(), &DigestConfig::default());
    assert_eq!(digest.unique_errors, 4, "digest={}", digest.digest);
    assert!(digest.reduction_percent >= 85, "saved={}%", digest.reduction_percent);
    for expected in [
        "L1501 [occurrences=1] WARN upstream HTTP 503",
        "L1502 [occurrences=1] connect ECONNREFUSED",
        "L1503 [occurrences=1] operation timed out",
        "L1504 [occurrences=1] error: downstream HTTP 502",
    ] {
        assert!(digest.digest.contains(expected), "missing {expected} in {}", digest.digest);
    }

    // 2. Triage reports all four frames, not just HTTP_502.
    let triage_json = triage_transcript(&raw, ExitOutcome::ExitCode(1), Some(handle.as_str()));
    let doc = parse_triage(&triage_json)?;
    assert_eq!(doc["error_lines"], 4, "{triage_json}");
    assert_eq!(doc["unclassified_errors"], 0, "{triage_json}");
    for code in ["HTTP_503", "ECONNREFUSED", "ETIMEDOUT", "HTTP_502"] {
        assert!(has_code(&doc, code), "missing {code} in {triage_json}");
    }
    assert_eq!(doc["drill_needed"], false, "{triage_json}");

    // 3. Even without the neighboring `error: downstream HTTP 502`, all three root causes appear.
    let no_neighbor = raw.replace("error: downstream HTTP 502\n", "");
    let d_only = build_digest(&no_neighbor, "", &DigestConfig::default());
    assert_eq!(d_only.unique_errors, 3, "{}", d_only.digest);
    let t_only = parse_triage(&triage_transcript(&no_neighbor, ExitOutcome::ExitCode(1), None))?;
    assert_eq!(t_only["error_lines"], 3, "{t_only}");
    for code in ["HTTP_503", "ECONNREFUSED", "ETIMEDOUT"] {
        assert!(has_code(&t_only, code), "missing {code} in {t_only}");
    }
    assert_eq!(t_only["drill_needed"], false, "{t_only}");

    // 4. Agent mode on >16 KiB output retains all four root-cause lines.
    let transcript = RedactedTranscript {
        capture: TranscriptCapture::Combined(raw),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let agent = transcript.report(LineMap::default(), None, ReportMode::Agent);
    for needle in ["HTTP 503", "ECONNREFUSED", "operation timed out", "HTTP 502"] {
        assert!(agent.contains(needle), "agent mode lost {needle}: {agent}");
    }
    Ok(())
}

#[test]
fn overflow_window_retains_root_causes_without_error_word_and_marks_drill_needed() -> Result {
    let mut window = Window::default();
    let pad = "x".repeat(160);
    for i in 1..=2_000usize {
        window.push(&format!("INFO {i:04} status=200 errors=0 {pad}\n"));
    }
    window.push("WARN upstream HTTP 503\n");
    window.push("connect ECONNREFUSED\n");
    window.push("operation timed out\n");
    window.push("error: downstream HTTP 502\n");
    for i in 2_001..=4_000usize {
        window.push(&format!("INFO {i:04} status=200 errors=0 {pad}\n"));
    }
    let (text, jumps) = window.finish();
    assert!(text.len() <= CAPTURE_BYTES);
    assert!(!jumps.is_empty(), "overflow fixture must create capture gaps");
    for expected in [
        "WARN upstream HTTP 503",
        "connect ECONNREFUSED",
        "operation timed out",
        "error: downstream HTTP 502",
    ] {
        assert!(text.contains(expected), "Window dropped {expected}");
    }

    let map = LineMap::new(jumps, text.lines().count())?;
    let transcript = RedactedTranscript {
        capture: TranscriptCapture::Combined(text),
        outcome: ExitOutcome::ExitCode(1),
        truncated: true,
    };
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, "123456789abcdef0", b"log")?;
    let triage_json =
        transcript.report(map, Some((&mut store, handle, 1)), ReportMode::Triage);
    let doc = parse_triage(&triage_json)?;
    for code in ["HTTP_503", "ECONNREFUSED", "ETIMEDOUT", "HTTP_502"] {
        assert!(has_code(&doc, code), "missing {code} in {triage_json}");
    }
    assert_eq!(doc["truncated"], true, "{triage_json}");
    assert_eq!(doc["drill_needed"], true, "{triage_json}");
    Ok(())
}

#[test]
fn typed_signals_without_error_word_match_across_digest_and_triage() -> Result {
    let cases = [
        ("WARN upstream HTTP 503", "HTTP_503"),
        ("HTTP/1.1 502 Bad Gateway", "HTTP_502"),
        ("HTTP/2 429 Too Many Requests", "HTTP_429"),
        ("WARN upstream status=504 latency=3000ms", "HTTP_504"),
        ("WARN http_status=500 retry=1", "HTTP_500"),
        ("connect ECONNREFUSED", "ECONNREFUSED"),
        ("read ECONNRESET from upstream", "ECONNRESET"),
        ("dial tcp: ETIMEDOUT", "ETIMEDOUT"),
        ("operation timed out", "ETIMEDOUT"),
        ("WARN upstream gateway timeout", "ETIMEDOUT"),
        ("WARN timeout expired waiting for peer", "ETIMEDOUT"),
        ("cat: /tmp/work: Is a directory", "EISDIR"),
        ("connect failed (os error 111)", "OS_ERR_111"),
        ("invalid json at line 3", "JSON_PARSE"),
        ("failed to parse toml config", "TOML_PARSE"),
        ("malformed yaml document", "YAML_PARSE"),
        ("sql syntax error near FROM", "SQL_PARSE"),
        ("WARN process out of memory", "OOM"),
    ];
    for (line, expected_code) in cases {
        let digest = build_digest(line, "", &DigestConfig::default());
        assert_eq!(digest.unique_errors, 1, "digest missed: {line}");
        let doc = parse_triage(&triage_transcript(line, ExitOutcome::ExitCode(1), None))?;
        assert_eq!(doc["error_lines"], 1, "triage error_lines for {line}: {doc}");
        assert!(has_code(&doc, expected_code), "expected {expected_code} for {line}: {doc}");
        assert_eq!(doc["unclassified_errors"], 0, "unclassified for {line}: {doc}");
    }

    // Chained root cause on one line exposes both HTTP and OS codes.
    let chained = "error: downstream HTTP 502 caused by connect ECONNREFUSED\n";
    let doc = parse_triage(&triage_transcript(chained, ExitOutcome::ExitCode(1), None))?;
    assert!(has_code(&doc, "HTTP_502"), "{doc}");
    assert!(has_code(&doc, "ECONNREFUSED"), "{doc}");
    assert_eq!(doc["error_lines"], 1, "{doc}");
    Ok(())
}

#[test]
fn rustc_diagnostic_preserves_snippet_and_context_without_false_unclassified_frames() -> Result {
    let rustc_block = concat!(
        "error[E0308]: mismatched types\n",
        "  --> crates/demo/src/lib.rs:42:13\n",
        "   |\n",
        "42 |     let err: MyError = \"bad\";\n",
        "   |              -------   ^^^^^ expected `MyError`, found `&str`\n",
        "   |\n",
        "   = note: required for tenant helvetia_bank\n",
        "   = help: try calling `.parse()`\n",
    );
    let raw = format!("{}{rustc_block}{}", "INFO building\n".repeat(40), "INFO done\n".repeat(40));

    // Digest keeps full rustc block as a single error.
    let digest = build_digest(&raw, "", &DigestConfig::default());
    assert_eq!(digest.unique_errors, 1, "{}", digest.digest);
    for piece in [
        "error[E0308]: mismatched types",
        "--> crates/demo/src/lib.rs:42:13",
        "42 |     let err: MyError = \"bad\";",
        "expected `MyError`, found `&str`",
        "= help: try calling `.parse()`",
    ] {
        assert!(digest.digest.contains(piece), "digest lost {piece}:\n{}", digest.digest);
    }

    // Triage keeps code, location, scrubbed mismatch + help, and emits 0 bogus UNCLASSIFIED frames.
    let triage_json = triage_transcript(&raw, ExitOutcome::ExitCode(101), None);
    let doc = parse_triage(&triage_json)?;
    assert_eq!(doc["unclassified_errors"], 0, "{triage_json}");
    assert_eq!(doc["unique_frames"], 1, "{triage_json}");
    assert_eq!(doc["drill_needed"], false, "{triage_json}");
    assert!(!triage_json.contains("helvetia_bank"), "leaked private entity: {triage_json}");
    let frame = &doc["frames"][0];
    assert_eq!(frame["code"], "E0308");
    assert_eq!(frame["file"], "crates/demo/src/lib.rs");
    assert_eq!(frame["line"], 42);
    assert_eq!(frame["col"], 13);
    let excerpt = frame["excerpt"].as_str().ok_or("missing rustc excerpt")?;
    assert!(excerpt.contains("mismatched types"), "{excerpt}");
    assert!(excerpt.contains("expected `MyError`, found `&str`"), "{excerpt}");
    assert!(excerpt.contains("help: try calling `.parse()`"), "{excerpt}");

    // Window overflow preserves TWO distinct E0308 blocks at different file locations.
    let mut window = Window::default();
    let pad = "a".repeat(160);
    for i in 1..=2_000usize {
        window.push(&format!("INFO {i:04} {pad}\n"));
    }
    window.push(rustc_block);
    window.push("INFO between\n");
    window.push(concat!(
        "error[E0308]: mismatched types\n",
        "  --> crates/other/src/main.rs:99:5\n",
        "   |\n",
        "99 |     let n: usize = false;\n",
        "   |            -----   ^^^^^ expected `usize`, found `bool`\n",
        "   = help: use an integer literal\n",
    ));
    for i in 2_001..=4_000usize {
        window.push(&format!("INFO {i:04} {pad}\n"));
    }
    let (kept, jumps) = window.finish();
    assert!(kept.len() <= CAPTURE_BYTES);
    assert!(LineMap::new(jumps, kept.lines().count()).is_ok());
    assert!(kept.contains("expected `MyError`, found `&str`"), "lost first rustc caret");
    assert!(kept.contains("expected `usize`, found `bool`"), "lost second rustc caret");
    assert!(kept.contains("use an integer literal"), "lost second rustc help");
    Ok(())
}

#[test]
fn rust_assert_left_and_right_survive_digest_triage_and_overflow_window() -> Result {
    let assert_one = concat!(
        "thread 'tests::balance' panicked at crates/ledger/src/lib.rs:88:9:\n",
        "assertion `left == right` failed: balance drift\n",
        "  left: Err(TimeoutError)\n",
        " right: Ok(200)\n",
    );
    let assert_two = concat!(
        "thread 'tests::quota' panicked at crates/quota/src/lib.rs:14:5:\n",
        "assertion `left == right` failed\n",
        "  left: 42\n",
        " right: 99\n",
    );
    let raw = format!(
        "{}{assert_one}INFO mid\n{assert_two}{}",
        "INFO run\n".repeat(30),
        "INFO end\n".repeat(30)
    );

    // 1. Digest keeps both assert blocks with both `left:` and `right:` (single leading space!).
    let digest = build_digest(&raw, "", &DigestConfig::default());
    assert_eq!(digest.unique_errors, 2, "{}", digest.digest);
    for piece in [
        "left: Err(TimeoutError)",
        "right: Ok(200)",
        "left: 42",
        "right: 99",
    ] {
        assert!(digest.digest.contains(piece), "digest lost {piece}:\n{}", digest.digest);
    }

    // 2. Triage attaches file/line/col from panic header and includes scrubbed left/right.
    let triage_json = triage_transcript(&raw, ExitOutcome::ExitCode(101), None);
    let doc = parse_triage(&triage_json)?;
    assert_eq!(doc["unclassified_errors"], 0, "{triage_json}");
    assert_eq!(doc["unique_frames"], 2, "{triage_json}");
    assert_eq!(doc["drill_needed"], false, "{triage_json}");
    let frames = doc["frames"].as_array().ok_or("frames")?;
    let f1 = frames
        .iter()
        .find(|f| f["file"] == "crates/ledger/src/lib.rs")
        .ok_or("missing ledger frame")?;
    assert_eq!(f1["code"], "ASSERTION_FAILED");
    assert_eq!(f1["line"], 88);
    assert_eq!(f1["col"], 9);
    let e1 = f1["excerpt"].as_str().ok_or("missing excerpt")?;
    assert!(e1.contains("left: Err(TimeoutError)") && e1.contains("right: Ok(200)"), "{e1}");

    let f2 = frames
        .iter()
        .find(|f| f["file"] == "crates/quota/src/lib.rs")
        .ok_or("missing quota frame")?;
    assert_eq!(f2["code"], "ASSERTION_FAILED");
    assert_eq!(f2["line"], 14);
    assert_eq!(f2["col"], 5);
    let e2 = f2["excerpt"].as_str().ok_or("missing excerpt")?;
    assert!(e2.contains("left: 42") && e2.contains("right: 99"), "{e2}");

    // 3. Privacy: private values inside left/right are scrubbed in triage.
    let private_assert = concat!(
        "thread 'tests::priv' panicked at src/lib.rs:5:3:\n",
        "assertion `left == right` failed\n",
        "  left: \"ops@acme.example\"\n",
        " right: \"/opt/tenants/helvetia/secret.conf\"\n",
    );
    let scrubbed = triage_transcript(private_assert, ExitOutcome::ExitCode(101), None);
    for secret in ["ops@acme.example", "/opt/tenants/helvetia"] {
        assert!(!scrubbed.contains(secret), "leaked {secret}: {scrubbed}");
    }
    assert!(scrubbed.contains("<email>") && scrubbed.contains("<path>"), "{scrubbed}");

    // 4. Older Rust single-line panic format with left/right keeps coordinates & values.
    let legacy = concat!(
        "thread 'main' panicked at 'assertion failed: `(left == right)`\n",
        "  left: `42`,\n",
        " right: `99`', src/legacy.rs:12:7\n",
    );
    let leg_digest = build_digest(legacy, "", &DigestConfig::default());
    assert_eq!(leg_digest.unique_errors, 1, "{}", leg_digest.digest);
    assert!(leg_digest.digest.contains("right: `99`"), "{}", leg_digest.digest);
    let leg_doc = parse_triage(&triage_transcript(legacy, ExitOutcome::ExitCode(101), None))?;
    assert_eq!(leg_doc["frames"][0]["code"], "ASSERTION_FAILED", "{leg_doc}");
    assert_eq!(leg_doc["frames"][0]["file"], "src/legacy.rs", "{leg_doc}");
    assert_eq!(leg_doc["frames"][0]["line"], 12, "{leg_doc}");
    assert!(
        leg_doc["frames"][0]["excerpt"]
            .as_str()
            .is_some_and(|e| e.contains("42") && e.contains("99")),
        "{leg_doc}"
    );

    // 5. Window overflow preserves BOTH failing tests' `left:` and `right:` without dedup loss.
    let mut window = Window::default();
    let pad = "b".repeat(160);
    for i in 1..=2_000usize {
        window.push(&format!("INFO {i:04} {pad}\n"));
    }
    window.push(assert_one);
    window.push("INFO between\n");
    window.push(assert_two);
    for i in 2_001..=4_000usize {
        window.push(&format!("INFO {i:04} {pad}\n"));
    }
    let (kept, jumps) = window.finish();
    assert!(kept.len() <= CAPTURE_BYTES);
    assert!(LineMap::new(jumps, kept.lines().count()).is_ok());
    for piece in ["left: Err(TimeoutError)", "right: Ok(200)", "left: 42", "right: 99"] {
        assert!(kept.contains(piece), "Window lost {piece}");
    }
    Ok(())
}

#[test]
fn negative_cases_prevent_false_positives_on_200_zero_counts_config_and_progress() -> Result {
    let benign = [
        "INFO worker=1 status=200 latency=5ms",
        "INFO HTTP/1.1 200 OK",
        "INFO HTTP/2 204 No Content",
        "INFO HTTP 301 Moved Permanently",
        "INFO HTTP 304 Not Modified",
        "INFO status=200 ok",
        "INFO status=5030",
        "INFO HTTP 50",
        "INFO status=503ms",
        "INFO status 500 ms",
        "INFO processed 503 items in 502ms",
        "INFO port 503 listening",
        "INFO 0 HTTP 503 responses",
        "INFO HTTP 503: 0",
        "INFO http_503=0",
        "INFO 0 errors, 0 failed, 0 failures",
        "INFO errors=0 failed=0 failures=0 panics=0 exceptions=0 fatal=0 critical=0 oom=0",
        "INFO error_count=0 failed_jobs=0 total_errors=0",
        "INFO Error: 0.",
        "INFO 0 ECONNREFUSED, ETIMEDOUT=0, 0 timed out, timeouts=0, 0 timeouts",
        "INFO 0 assertions failed",
        "INFO 12 assertions passed",
        "INFO 1 assertion passed",
        "INFO os error 0",
        "INFO 0 invalid json rows",
        "+timeout = 45",
        "INFO config timeout=30s read_timeout=10s connect_timeout: 5s",
        "INFO cli --timeout 60",
        "INFO parsed json config in 2ms",
        "INFO sql parser ready",
        "INFO yaml syntax valid",
        "INFO toml parse ok",
        "WARN retrying upstream attempt=1",
        "INFO checking if /tmp is a directory",
        "test tests::http_503_econnrefused_timed_out ... ok",
        "test tests::error_case ... ignored",
        "   Compiling quick-error v2.0.1",
        "    Checking http-503-client v0.1.0 (/srv/work/crates/http-503)",
        "    Finished `dev` profile [unoptimized] target(s) in 0.12s",
        "ok  example.org/http_503_timeout 0.012s",
        "ok  example.org/econnrefused (cached)",
        "crates/http-503/src/econnrefused.rs",
        "docs/errors/timed-out.md",
    ];
    for line in benign {
        let d = build_digest(line, "", &DigestConfig::default());
        assert_eq!(d.unique_errors, 0, "false positive in digest: {line}");
        let doc = parse_triage(&triage_transcript(line, ExitOutcome::Success, None))?;
        assert_eq!(doc["error_lines"], 0, "false positive in triage: {line} -> {doc}");
        assert_eq!(doc["unique_frames"], 0, "false frame in triage: {line} -> {doc}");
        assert_eq!(doc["drill_needed"], false, "unexpected drill_needed: {line} -> {doc}");
    }
    Ok(())
}

#[test]
fn drill_needed_is_fail_closed_for_gaps_truncation_clipping_omissions_and_frame_caps() -> Result {
    // 1. LineMap gaps MUST set truncated=true and drill_needed=true even if transcript.truncated=false.
    let gapped = RedactedTranscript {
        capture: TranscriptCapture::Combined(
            "INFO start\nerror: downstream HTTP 502\n".into(),
        ),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let map = LineMap::new(vec![(2, 50)], 2)?;
    let triage_gap = parse_triage(&gapped.report(map.clone(), None, ReportMode::Triage))?;
    assert_eq!(triage_gap["truncated"], true, "{triage_gap}");
    assert_eq!(triage_gap["drill_needed"], true, "{triage_gap}");
    // Agent mode must also disclose the gap instead of pretending the transcript is complete.
    let agent_gap = gapped.report(map, None, ReportMode::Agent);
    assert!(
        agent_gap.contains("capture truncated") && agent_gap.contains("50"),
        "{agent_gap}"
    );

    // 2. Store budget truncation (Extent::Truncated & TruncatedPartialLastLine) sets drill_needed=true.
    let mut small_store = LogStore::with_config(LogStoreConfig {
        max_total_bytes: 28,
        ..Default::default()
    });
    let h = RefHandle::build(RefKind::Log, "0123456789abcdef", b"log")?;
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined("WARN upstream HTTP 503\nconnect ECONNREFUSED\n".into()),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let stored_triage = parse_triage(&tx.report(
        LineMap::default(),
        Some((&mut small_store, h.clone(), 1)),
        ReportMode::Triage,
    ))?;
    assert_eq!(stored_triage["truncated"], true, "{stored_triage}");
    assert_eq!(stored_triage["drill_needed"], true, "{stored_triage}");
    assert_eq!(
        parse_triage(&small_store.triage_at(h.as_str(), 2)?)?["drill_needed"],
        true
    );

    // 3. Omitted malformed private JSON lines set partial=true and drill_needed=true.
    let partial = parse_triage(&tx.report_partial(LineMap::default(), 2, None, ReportMode::Triage))?;
    assert_eq!(partial["partial"], true, "{partial}");
    assert_eq!(partial["omitted_lines"], 2, "{partial}");
    assert_eq!(partial["drill_needed"], true, "{partial}");

    // 4. Window clipped single line (>16 KiB) sets drill_needed=true in triage.
    let mut window = Window::default();
    window.push(&format!("WARN upstream HTTP 503 {}\n", "z".repeat(20_000)));
    let (clipped_text, _) = window.finish();
    assert!(clipped_text.contains("… [line clipped]"));
    let clipped_doc = parse_triage(&triage_transcript(
        &clipped_text,
        ExitOutcome::ExitCode(1),
        None,
    ))?;
    assert_eq!(clipped_doc["drill_needed"], true, "{clipped_doc}");

    // 5. Long assert_eq! excerpt (>160 chars) clips honestly and sets drill_needed=true.
    let long_assert = format!(
        "thread 't' panicked at src/lib.rs:1:1:\nassertion `left == right` failed\n  left: \"{}\"\n right: \"{}\"\n",
        "a".repeat(120),
        "b".repeat(120)
    );
    let long_doc = parse_triage(&triage_transcript(
        &long_assert,
        ExitOutcome::ExitCode(101),
        None,
    ))?;
    assert_eq!(long_doc["drill_needed"], true, "{long_doc}");

    // 6. Window overflow with >512 unique errors obeys CAPTURE_BYTES, LineMap <=513 jumps, and drill_needed=true.
    let mut flood = Window::default();
    let pad = "p".repeat(160);
    for i in 1..=1_500usize {
        flood.push(&format!("INFO {i:04} {pad}\n"));
    }
    for i in 1..=600usize {
        flood.push(&format!("WARN upstream HTTP 503 seq={i}\n"));
        flood.push(&format!("INFO sep {i:04} {pad}\n"));
    }
    for i in 1_501..=3_000usize {
        flood.push(&format!("INFO {i:04} {pad}\n"));
    }
    let (flood_text, flood_jumps) = flood.finish();
    assert!(flood_text.len() <= CAPTURE_BYTES);
    assert!(flood_jumps.len() <= 513, "jumps={}", flood_jumps.len());
    let flood_map = LineMap::new(flood_jumps, flood_text.lines().count())?;
    let flood_tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(flood_text),
        outcome: ExitOutcome::ExitCode(1),
        truncated: true,
    };
    let flood_doc = parse_triage(&flood_tx.report(flood_map, None, ReportMode::Triage))?;
    assert_eq!(flood_doc["truncated"], true, "{flood_doc}");
    assert_eq!(flood_doc["drill_needed"], true, "{flood_doc}");
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(ProptestConfig::default().cases)))]

    #[test]
    fn digest_and_triage_never_disagree_on_error_detection(
        prefix in prop::sample::select(vec!["", "INFO ", "WARN ", "DEBUG ", "1500: "]),
        (signal, expected_error) in prop_oneof![
            (400u16..=599).prop_map(|c| (format!("upstream HTTP {c}"), true)),
            (400u16..=599).prop_map(|c| (format!("HTTP/1.1 {c} failed"), true)),
            (400u16..=599).prop_map(|c| (format!("status={c} path=/health"), true)),
            (200u16..=399).prop_map(|c| (format!("upstream HTTP {c}"), false)),
            (200u16..=399).prop_map(|c| (format!("status={c} ok"), false)),
            prop::sample::select(vec![
                ("connect ECONNREFUSED".to_owned(), true),
                ("read ECONNRESET".to_owned(), true),
                ("dial ETIMEDOUT".to_owned(), true),
                ("operation timed out".to_owned(), true),
                ("invalid json at line 2".to_owned(), true),
                ("error[E0308]: mismatched types".to_owned(), true),
                ("timeout=30s ok".to_owned(), false),
                ("0 errors, 0 failed".to_owned(), false),
                ("parsed json in 1ms".to_owned(), false),
                ("ECONNREFUSED=0".to_owned(), false),
            ]),
        ]
    ) {
        let line = format!("{prefix}{signal}");
        let digest = build_digest(&line, "", &DigestConfig::default());
        let triage: Value = serde_json::from_str(&triage_transcript(
            &line,
            ExitOutcome::Success,
            None,
        ))?;
        let triage_errors = triage["error_lines"].as_u64().unwrap_or(0);
        prop_assert_eq!(
            digest.unique_errors > 0,
            expected_error,
            "digest mismatch on line: {} (digest={})",
            line,
            digest.unique_errors
        );
        prop_assert_eq!(
            triage_errors > 0,
            expected_error,
            "triage mismatch on line: {} (triage={})",
            line,
            triage
        );
    }
}
