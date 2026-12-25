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
    assert!(
        digest.reduction_percent >= 85,
        "saved={}%",
        digest.reduction_percent
    );
    for expected in [
        "L1501 [occurrences=1] WARN upstream HTTP 503",
        "L1502 [occurrences=1] connect ECONNREFUSED",
        "L1503 [occurrences=1] operation timed out",
        "L1504 [occurrences=1] error: downstream HTTP 502",
    ] {
        assert!(
            digest.digest.contains(expected),
            "missing {expected} in {}",
            digest.digest
        );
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
    let t_only = parse_triage(&triage_transcript(
        &no_neighbor,
        ExitOutcome::ExitCode(1),
        None,
    ))?;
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
    for needle in [
        "HTTP 503",
        "ECONNREFUSED",
        "operation timed out",
        "HTTP 502",
    ] {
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
    assert!(
        !jumps.is_empty(),
        "overflow fixture must create capture gaps"
    );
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
    let triage_json = transcript.report(map, Some((&mut store, handle, 1)), ReportMode::Triage);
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
        assert_eq!(
            doc["error_lines"], 1,
            "triage error_lines for {line}: {doc}"
        );
        assert!(
            has_code(&doc, expected_code),
            "expected {expected_code} for {line}: {doc}"
        );
        assert_eq!(
            doc["unclassified_errors"], 0,
            "unclassified for {line}: {doc}"
        );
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
    let raw = format!(
        "{}{rustc_block}{}",
        "INFO building\n".repeat(40),
        "INFO done\n".repeat(40)
    );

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
        assert!(
            digest.digest.contains(piece),
            "digest lost {piece}:\n{}",
            digest.digest
        );
    }

    // Triage keeps code, location, scrubbed mismatch + help, and emits 0 bogus UNCLASSIFIED frames.
    let triage_json = triage_transcript(&raw, ExitOutcome::ExitCode(101), None);
    let doc = parse_triage(&triage_json)?;
    assert_eq!(doc["unclassified_errors"], 0, "{triage_json}");
    assert_eq!(doc["unique_frames"], 1, "{triage_json}");
    assert_eq!(doc["drill_needed"], false, "{triage_json}");
    assert!(
        !triage_json.contains("helvetia_bank"),
        "leaked private entity: {triage_json}"
    );
    let frame = &doc["frames"][0];
    assert_eq!(frame["code"], "E0308");
    assert_eq!(frame["file"], "crates/demo/src/lib.rs");
    assert_eq!(frame["line"], 42);
    assert_eq!(frame["col"], 13);
    let excerpt = frame["excerpt"].as_str().ok_or("missing rustc excerpt")?;
    assert!(excerpt.contains("mismatched types"), "{excerpt}");
    assert!(
        excerpt.contains("expected `MyError`, found `&str`"),
        "{excerpt}"
    );
    assert!(
        excerpt.contains("help: try calling `.parse()`"),
        "{excerpt}"
    );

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
    assert!(
        kept.contains("expected `MyError`, found `&str`"),
        "lost first rustc caret"
    );
    assert!(
        kept.contains("expected `usize`, found `bool`"),
        "lost second rustc caret"
    );
    assert!(
        kept.contains("use an integer literal"),
        "lost second rustc help"
    );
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
        assert!(
            digest.digest.contains(piece),
            "digest lost {piece}:\n{}",
            digest.digest
        );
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
    assert!(
        e1.contains("left: Err(TimeoutError)") && e1.contains("right: Ok(200)"),
        "{e1}"
    );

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
    assert!(
        scrubbed.contains("<email>") && scrubbed.contains("<path>"),
        "{scrubbed}"
    );

    // 4. Older Rust single-line panic format with left/right keeps coordinates & values.
    let legacy = concat!(
        "thread 'main' panicked at 'assertion failed: `(left == right)`\n",
        "  left: `42`,\n",
        " right: `99`', src/legacy.rs:12:7\n",
    );
    let leg_digest = build_digest(legacy, "", &DigestConfig::default());
    assert_eq!(leg_digest.unique_errors, 1, "{}", leg_digest.digest);
    assert!(
        leg_digest.digest.contains("right: `99`"),
        "{}",
        leg_digest.digest
    );
    let leg_doc = parse_triage(&triage_transcript(legacy, ExitOutcome::ExitCode(101), None))?;
    assert_eq!(
        leg_doc["frames"][0]["code"], "ASSERTION_FAILED",
        "{leg_doc}"
    );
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
    for piece in [
        "left: Err(TimeoutError)",
        "right: Ok(200)",
        "left: 42",
        "right: 99",
    ] {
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
        assert_eq!(
            doc["error_lines"], 0,
            "false positive in triage: {line} -> {doc}"
        );
        assert_eq!(
            doc["unique_frames"], 0,
            "false frame in triage: {line} -> {doc}"
        );
        assert_eq!(
            doc["drill_needed"], false,
            "unexpected drill_needed: {line} -> {doc}"
        );
    }
    Ok(())
}

#[test]
fn drill_needed_is_fail_closed_for_gaps_truncation_clipping_omissions_and_frame_caps() -> Result {
    // 1. LineMap gaps MUST set truncated=true and drill_needed=true even if transcript.truncated=false.
    let gapped = RedactedTranscript {
        capture: TranscriptCapture::Combined("INFO start\nerror: downstream HTTP 502\n".into()),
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
        capture: TranscriptCapture::Combined(
            "WARN upstream HTTP 503\nconnect ECONNREFUSED\n".into(),
        ),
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
    let partial =
        parse_triage(&tx.report_partial(LineMap::default(), 2, None, ReportMode::Triage))?;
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

#[test]
fn astra_review_counterexamples_cover_privacy_eviction_multicode_assert_help_utf8_and_priority()
-> Result {
    // P1 #1: Non-standard error[E42] + pointer must scrub private entities and enforce 160-byte cap.
    let e42 = "error[E42] tenant demo_bank\n  --> src/lib.rs:1:2\n";
    let e42_json = triage_transcript(e42, ExitOutcome::ExitCode(1), None);
    assert!(
        !e42_json.contains("demo_bank"),
        "leaked demo_bank: {e42_json}"
    );
    let e42_doc = parse_triage(&e42_json)?;
    assert_eq!(e42_doc["frames"][0]["file"], "src/lib.rs", "{e42_json}");
    assert_eq!(e42_doc["frames"][0]["line"], 1, "{e42_json}");

    let e42_long = format!(
        "error[E42] tenant demo_bank {}\n  --> src/lib.rs:1:2\n",
        "detail ".repeat(40)
    );
    let e42_long_json = triage_transcript(&e42_long, ExitOutcome::ExitCode(1), None);
    assert!(
        !e42_long_json.contains("demo_bank"),
        "leaked demo_bank: {e42_long_json}"
    );
    let e42_long_doc = parse_triage(&e42_long_json)?;
    assert_eq!(e42_long_doc["drill_needed"], true, "{e42_long_json}");
    assert!(
        e42_long_doc["frames"][0]["excerpt"]
            .as_str()
            .is_some_and(|s| s.len() <= 160),
        "{e42_long_json}"
    );

    let substance_free = "error: tenant demo_bank\n  --> src/lib.rs:1:2\n";
    let sf_json = triage_transcript(substance_free, ExitOutcome::ExitCode(1), None);
    assert!(
        !sf_json.contains("demo_bank"),
        "leaked demo_bank: {sf_json}"
    );
    assert_eq!(parse_triage(&sf_json)?["drill_needed"], true, "{sf_json}");

    // P1 #2: 21,000 `0 requests timed out` background lines must NOT evict real failures from Window.
    let mut win = Window::default();
    for i in 1..=10_500usize {
        win.push(&format!("INFO seq={i} 0 requests timed out status=200\n"));
    }
    win.push("WARN upstream HTTP 503\n");
    win.push("connect ECONNREFUSED\n");
    win.push("operation timed out\n");
    win.push("error: downstream HTTP 502\n");
    for i in 10_501..=21_000usize {
        win.push(&format!("INFO seq={i} 0 requests timed out status=200\n"));
    }
    let (kept, jumps) = win.finish();
    assert!(kept.len() <= CAPTURE_BYTES);
    let map = LineMap::new(jumps, kept.lines().count())?;
    for expected in [
        "WARN upstream HTTP 503",
        "connect ECONNREFUSED",
        "operation timed out",
        "error: downstream HTTP 502",
    ] {
        assert!(kept.contains(expected), "Window evicted {expected}");
    }
    let win_triage = parse_triage(
        &RedactedTranscript {
            capture: TranscriptCapture::Combined(kept),
            outcome: ExitOutcome::ExitCode(1),
            truncated: true,
        }
        .report(map, None, ReportMode::Triage),
    )?;
    for code in ["HTTP_503", "ECONNREFUSED", "ETIMEDOUT", "HTTP_502"] {
        assert!(has_code(&win_triage, code), "missing {code}: {win_triage}");
    }
    assert_eq!(win_triage["drill_needed"], true, "{win_triage}");

    // Negative & positive controls for generalized `0 <plural>` zero-counters.
    for benign in [
        "INFO seq=7 0 requests timed out status=200",
        "INFO 0 connections reset",
        "INFO 0 pods killed",
        "INFO 0 requests HTTP 503",
        "INFO 0 sockets ECONNREFUSED",
    ] {
        assert_eq!(
            build_digest(benign, "", &DigestConfig::default()).unique_errors,
            0,
            "{benign}"
        );
    }
    for real in [
        "worker 0 requests timed out",
        "1 requests timed out",
        "0 failed, 2 requests timed out",
    ] {
        let d = parse_triage(&triage_transcript(real, ExitOutcome::ExitCode(1), None))?;
        assert!(has_code(&d, "ETIMEDOUT"), "missed {real}: {d}");
    }

    // P1 #3: Multiple distinct OS codes on one line (ECONNREFUSED + ETIMEDOUT) all survive.
    let multi_os =
        "error: downstream HTTP 502 caused by connect ECONNREFUSED, retry operation timed out\n";
    let multi_doc = parse_triage(&triage_transcript(multi_os, ExitOutcome::ExitCode(1), None))?;
    for code in ["HTTP_502", "ECONNREFUSED", "ETIMEDOUT"] {
        assert!(has_code(&multi_doc, code), "missing {code} in {multi_doc}");
    }
    assert_eq!(multi_doc["error_lines"], 1, "{multi_doc}");
    let dup_os = "connect ECONNREFUSED: connection refused (os error 111)\n";
    let dup_doc = parse_triage(&triage_transcript(dup_os, ExitOutcome::ExitCode(1), None))?;
    assert_eq!(dup_doc["unique_frames"], 1, "{dup_doc}");
    assert!(has_code(&dup_doc, "ECONNREFUSED"), "{dup_doc}");

    // Adversarial single line with 64 distinct rustc codes deduplicates linearly and sets drill_needed.
    let many_codes: String = (1..=64).map(|n| format!("error[E{n:04}] ")).collect();
    let many_doc = parse_triage(&triage_transcript(
        &many_codes,
        ExitOutcome::ExitCode(1),
        None,
    ))?;
    assert_eq!(many_doc["unique_frames"], 64, "{many_doc}");
    assert_eq!(many_doc["frames"].as_array().map(Vec::len), Some(32));
    assert_eq!(many_doc["drill_needed"], true, "{many_doc}");

    // P1 #4: HTTP code in assert_eq! message must NOT destroy panic coordinates or left/right context.
    let http_assert = concat!(
        "thread 't' panicked at src/lib.rs:8:3:\n",
        "assertion `left == right` failed: upstream HTTP 503\n",
        "  left: 503\n",
        " right: 200\n",
    );
    let ha_doc = parse_triage(&triage_transcript(
        http_assert,
        ExitOutcome::ExitCode(101),
        None,
    ))?;
    assert_eq!(ha_doc["unclassified_errors"], 0, "{ha_doc}");
    assert_eq!(ha_doc["drill_needed"], false, "{ha_doc}");
    assert!(has_code(&ha_doc, "HTTP_503"), "{ha_doc}");
    let assert_frame = ha_doc["frames"]
        .as_array()
        .and_then(|fs| fs.iter().find(|f| f["code"] == "ASSERTION_FAILED"))
        .ok_or("missing ASSERTION_FAILED")?;
    assert_eq!(assert_frame["file"], "src/lib.rs", "{ha_doc}");
    assert_eq!(assert_frame["line"], 8, "{ha_doc}");
    assert_eq!(assert_frame["col"], 3, "{ha_doc}");
    let ha_ex = assert_frame["excerpt"]
        .as_str()
        .ok_or("missing assert excerpt")?;
    assert!(
        ha_ex.contains("left: 503") && ha_ex.contains("right: 200"),
        "{ha_ex}"
    );

    // Standalone assert_eq! with HTTP 503 also preserves left/right.
    let standalone_assert = concat!(
        "assertion `left == right` failed: upstream HTTP 503\n",
        "  left: 503\n",
        " right: 200\n",
    );
    let sa_doc = parse_triage(&triage_transcript(
        standalone_assert,
        ExitOutcome::ExitCode(101),
        None,
    ))?;
    let sa_frame = sa_doc["frames"]
        .as_array()
        .and_then(|fs| fs.iter().find(|f| f["code"] == "ASSERTION_FAILED"))
        .ok_or("missing standalone ASSERTION_FAILED")?;
    assert!(
        sa_frame["excerpt"]
            .as_str()
            .is_some_and(|e| e.contains("left: 503") && e.contains("right: 200")),
        "{sa_doc}"
    );

    // P2 #5: Standard rustc `help:` (without `= `) + suggestion lines survive digest, triage, and Window.
    let rustc_help = concat!(
        "error[E0425]: cannot find function `foo` in this scope\n",
        "  --> src/lib.rs:10:5\n",
        "   |\n",
        "10 |     foo();\n",
        "   |     ^^^ not found in this scope\n",
        "   |\n",
        "help: consider importing this function\n",
        "   |\n",
        " 1 + use crate::bar::foo;\n",
        "   |\n",
    );
    let help_digest = build_digest(rustc_help, "", &DigestConfig::default());
    assert_eq!(help_digest.unique_errors, 1, "{}", help_digest.digest);
    assert!(
        help_digest
            .digest
            .contains("help: consider importing this function")
            && help_digest.digest.contains("use crate::bar::foo;"),
        "{}",
        help_digest.digest
    );
    let help_doc = parse_triage(&triage_transcript(
        rustc_help,
        ExitOutcome::ExitCode(101),
        None,
    ))?;
    assert_eq!(help_doc["unclassified_errors"], 0, "{help_doc}");
    assert!(
        help_doc["frames"][0]["excerpt"]
            .as_str()
            .is_some_and(|e| e.contains("help: consider importing this function")),
        "{help_doc}"
    );
    let mut help_win = Window::default();
    let pad = "q".repeat(160);
    for i in 1..=2_000usize {
        help_win.push(&format!("INFO {i:04} {pad}\n"));
    }
    help_win.push(rustc_help);
    for i in 2_001..=4_000usize {
        help_win.push(&format!("INFO {i:04} {pad}\n"));
    }
    let (help_kept, _) = help_win.finish();
    assert!(help_kept.contains("help: consider importing this function"));
    assert!(help_kept.contains("use crate::bar::foo;"));

    // P2 #6: Long UTF-8 line in digest retains trailing diagnostic marker within max_line_chars.
    let mut long_utf8 = String::new();
    for i in 1..=1_500usize {
        long_utf8.push_str(&format!("INFO {i:04} status=200 ok\n"));
    }
    long_utf8.push_str(&format!("WARN {} HTTP 503\n", "я".repeat(120)));
    for i in 1_501..=3_000usize {
        long_utf8.push_str(&format!("INFO {i:04} status=200 ok\n"));
    }
    let utf8_digest = build_digest(&long_utf8, "", &DigestConfig::default());
    assert_eq!(utf8_digest.unique_errors, 1, "{}", utf8_digest.digest);
    let err_row = utf8_digest
        .digest
        .lines()
        .find(|l| l.starts_with("L1501 "))
        .ok_or("missing L1501")?;
    assert!(
        err_row.contains("[HTTP_503]"),
        "missing marker in {err_row}"
    );
    let body = err_row
        .split_once("[occurrences=1] ")
        .map_or(err_row, |(_, b)| b);
    assert!(
        body.len() <= DigestConfig::default().max_line_chars,
        "len={} {body}",
        body.len()
    );

    // P2 #7: Root cause (ECONNREFUSED) beats 32 HTTP 400..431 frames regardless of order.
    let mut http_flood = String::new();
    for code in 400..=431u16 {
        http_flood.push_str(&format!("WARN downstream HTTP {code}\n"));
    }
    for log in [
        format!("connect ECONNREFUSED\n{http_flood}"),
        format!("{http_flood}connect ECONNREFUSED\n"),
    ] {
        let prio_doc = parse_triage(&triage_transcript(&log, ExitOutcome::ExitCode(1), None))?;
        assert_eq!(prio_doc["unique_frames"], 33, "{prio_doc}");
        assert_eq!(prio_doc["frames"].as_array().map(Vec::len), Some(32));
        assert_eq!(prio_doc["drill_needed"], true, "{prio_doc}");
        assert!(
            has_code(&prio_doc, "ECONNREFUSED"),
            "evicted ECONNREFUSED: {prio_doc}"
        );
    }
    Ok(())
}

#[test]
fn astra_wave2_quoted_scrub_safe_server_codes_entity_zero_and_delimited_http() -> Result {
    // #1: Quoted / wrapped entity nouns & private keys must not leak in assert or triage excerpts.
    let quoted_assert = "assertion failed\n  left: \"tenant demo_bank\"\n right: \"ok\"\n";
    let qa_json = triage_transcript(quoted_assert, ExitOutcome::ExitCode(101), None);
    assert!(
        !qa_json.contains("demo_bank"),
        "leaked demo_bank in {qa_json}"
    );
    let qa_doc = parse_triage(&qa_json)?;
    assert_eq!(qa_doc["frames"][0]["code"], "ASSERTION_FAILED", "{qa_json}");
    assert_eq!(qa_doc["drill_needed"], false, "{qa_json}");
    let qa_ex = qa_doc["frames"][0]["excerpt"]
        .as_str()
        .ok_or("missing excerpt")?;
    assert!(
        qa_ex.contains("left: <redacted>") && qa_ex.contains("right: \"ok\""),
        "{qa_ex}"
    );

    for wrapped in [
        "assertion failed\n  left: 'tenant demo_bank'\n right: 'ok'\n",
        "assertion failed\n  left: `tenant demo_bank`\n right: `ok`\n",
        "assertion failed\n  left: \"tenant demo bank\"\n right: \"ok\"\n",
        "assertion failed\n  left: (\"tenant demo_bank\")\n right: \"ok\"\n",
        "assertion failed\n  left: Ok(\"tenant demo_bank\")\n right: \"ok\"\n",
        "assertion failed\n  left: \"tenant=demo_bank\"\n right: \"ok\"\n",
        "assertion failed\n  left: \"tenant: demo_bank\"\n right: \"ok\"\n",
        "assertion failed\n  left: {\"tenant\": \"demo_bank\"}\n right: \"ok\"\n",
        "assertion failed\n  left: \"\\\"tenant demo_bank\\\"\"\n right: \"ok\"\n",
        "assertion failed\n  left: \"{\\\"tenant\\\": \\\"demo_bank\\\"}\"\n right: \"ok\"\n",
        "ERROR left=\"tenant=demo_bank\" mismatch\n",
        "ERROR ctx=1,tenant=demo_bank mismatch\n",
    ] {
        let out = triage_transcript(wrapped, ExitOutcome::ExitCode(1), None);
        assert!(!out.contains("demo_bank"), "leaked in {wrapped} -> {out}");
        assert!(!out.contains("demo bank"), "leaked in {wrapped} -> {out}");
    }
    // Closest valid controls: closed literal `"tenant"` / `(tenant)` and predicate do not eat siblings.
    let closed_lit = "assertion failed\n  left: \"tenant\"\n right: \"ok\"\n";
    let cl_doc = parse_triage(&triage_transcript(
        closed_lit,
        ExitOutcome::ExitCode(101),
        None,
    ))?;
    assert!(
        cl_doc["frames"][0]["excerpt"]
            .as_str()
            .is_some_and(|e| e.contains("right: \"ok\"")),
        "{cl_doc}"
    );
    let paren_role = "ERROR (tenant) retry=7\n";
    assert!(triage_transcript(paren_role, ExitOutcome::ExitCode(1), None).contains("retry=7"));

    // #2: Agent mode preserves closed-world safe diagnostic codes after `server:` without leaking arbitrary values.
    let mut agent_log = "INFO ready\n".repeat(3_000);
    agent_log.push_str("server: ECONNREFUSED\nserver: timed out\nerror: HTTP 502\n");
    let agent_out = RedactedTranscript {
        capture: TranscriptCapture::Combined(agent_log),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    }
    .report(LineMap::default(), None, ReportMode::Agent);
    assert!(agent_out.contains("[x3000] INFO ready"), "{agent_out}");
    for marker in ["ECONNREFUSED", "timed out", "HTTP 502"] {
        assert!(agent_out.contains(marker), "lost {marker} in {agent_out}");
    }

    let mut agent_family = "INFO ready\n".repeat(100);
    agent_family.push_str(concat!(
        "server: HTTP 503\n",
        "peer: connection refused\n",
        "host: ETIMEDOUT\n",
        "server: timed out for tenant demo_bank\n",
        "server: demo_bank ECONNREFUSED\n",
        "ERROR server: secret_host_alpha\n",
        "ERROR server: ECONNREFUSED_demo_bank\n",
        "ERROR server: \"ECONNREFUSED demo_bank\"\n",
        "ERROR server: \"timed demo_bank\"\n",
        "ERROR server: timed retry=4\n",
        "ERROR password: ECONNREFUSED\n",
        "ERROR tok",
        "en=ETIMEDOUT\n",
        "ERROR secret: timed out\n",
    ));
    let fam_out = RedactedTranscript {
        capture: TranscriptCapture::Combined(agent_family),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    }
    .report(LineMap::default(), None, ReportMode::Agent);
    for secret in ["demo_bank", "secret_host_alpha", "server: timed retry=4"] {
        assert!(!fam_out.contains(secret), "leaked {secret} in {fam_out}");
    }
    assert!(fam_out.contains("retry=4"), "lost hint in {fam_out}");
    for marker in [
        "HTTP 503",
        "connection refused",
        "ETIMEDOUT",
        "ECONNREFUSED",
        "timed out",
    ] {
        assert!(fam_out.contains(marker), "lost {marker} in {fam_out}");
    }
    // Secret keys NEVER reveal even closed-world tokens.
    let secret_only = "ERROR password: ECONNREFUSED\nERROR secret: timed out\n";
    let secret_triage = triage_transcript(secret_only, ExitOutcome::ExitCode(1), None);
    assert!(
        !secret_triage.contains("\"excerpt\":\"ERROR password: ECONNREFUSED\""),
        "{secret_triage}"
    );
    let secret_agent = RedactedTranscript {
        capture: TranscriptCapture::Combined(format!("{}{secret_only}", "INFO ready\n".repeat(40))),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    }
    .report(LineMap::default(), None, ReportMode::Agent);
    assert!(
        !secret_agent.contains("password: ECONNREFUSED")
            && !secret_agent.contains("secret: timed out"),
        "secret key leaked diagnostic value: {secret_agent}"
    );

    // #3: 0-indexed entity failures (`worker 0 timed out`) are NOT zero-count metrics.
    let w0 = "worker 0 timed out\nerror: downstream HTTP 502\n";
    assert_eq!(
        build_digest(w0, "", &DigestConfig::default()).unique_errors,
        2
    );
    let w0_doc = parse_triage(&triage_transcript(w0, ExitOutcome::ExitCode(1), None))?;
    assert!(has_code(&w0_doc, "ETIMEDOUT"), "{w0_doc}");
    assert!(has_code(&w0_doc, "HTTP_502"), "{w0_doc}");
    assert_eq!(w0_doc["drill_needed"], false, "{w0_doc}");

    for real in [
        "worker 0 timed out",
        "node 0 failed",
        "shard 0 ECONNREFUSED",
        "attempt 0 HTTP 503",
        "pod 0 killed",
        "server 0 timed out",
        "worker 0 requests timed out",
    ] {
        assert_eq!(
            build_digest(real, "", &DigestConfig::default()).unique_errors,
            1,
            "missed 0-indexed entity failure: {real}"
        );
    }
    for benign in [
        "INFO 0 requests timed out",
        "INFO 0 timed out",
        "INFO worker: 0 errors",
        "INFO worker (0 errors)",
        "INFO server: 0 timed out",
        "INFO 0 workers timed out",
    ] {
        assert_eq!(
            build_digest(benign, "", &DigestConfig::default()).unique_errors,
            0,
            "false positive on zero counter: {benign}"
        );
    }

    // #4: Delimiter-adjacent HTTP codes (`HTTP 503,ECONNREFUSED`, JSON, etc.) survive cleanly.
    let comma_http = "error: HTTP 503,ECONNREFUSED retry timed out\n";
    let ch_doc = parse_triage(&triage_transcript(
        comma_http,
        ExitOutcome::ExitCode(1),
        None,
    ))?;
    for code in ["HTTP_503", "ECONNREFUSED", "ETIMEDOUT"] {
        assert!(has_code(&ch_doc, code), "missing {code} in {ch_doc}");
    }
    assert_eq!(ch_doc["drill_needed"], false, "{ch_doc}");

    for http_case in [
        "error: status=503,ECONNREFUSED",
        "error: status=503,retry=1",
        "error: ECONNREFUSED,HTTP 503",
        "error: (HTTP 503;HTTP 502)",
        r#"{"status":503,"error":"ECONNREFUSED"}"#,
        r#"{"status": 503}"#,
        "error: status = 503",
    ] {
        let doc = parse_triage(&triage_transcript(
            http_case,
            ExitOutcome::ExitCode(1),
            None,
        ))?;
        assert!(
            has_code(&doc, "HTTP_503"),
            "missed HTTP_503 in {http_case}: {doc}"
        );
    }
    for benign_http in [
        "INFO status=5030",
        "INFO status=503ms",
        "INFO status 500 ms",
        "INFO status=503/1000",
        "INFO HTTP, 503",
        "INFO 0 HTTP 503, ok",
        "INFO HTTP 503: 0",
    ] {
        assert_eq!(
            build_digest(benign_http, "", &DigestConfig::default()).unique_errors,
            0,
            "false positive HTTP: {benign_http}"
        );
    }
    Ok(())
}

#[test]
fn astra_wave2_fixed_point_digest_window_boundary_order_and_linear_zero_scan() -> Result {
    // #5: Fixed-point truncation keeps ALL codes even when inserting tag pushes earlier code past cut.
    let line_110 = format!("WARN {} HTTP 503 ECONNREFUSED\n", "я".repeat(110));
    let raw_110 = format!(
        "{}{line_110}{}",
        "INFO ok\n".repeat(40),
        "INFO ok\n".repeat(40)
    );
    let d_110 = build_digest(&raw_110, "", &DigestConfig::default());
    let row_110 = d_110
        .digest
        .lines()
        .find(|l| l.starts_with("L41 "))
        .ok_or("missing L41")?;
    assert!(
        row_110.contains("HTTP_503") && row_110.contains("ECONNREFUSED"),
        "late truncation lost code in: {row_110}"
    );
    let body_110 = row_110
        .split_once("[occurrences=1] ")
        .map_or(row_110, |(_, b)| b);
    assert!(
        body_110.len() <= DigestConfig::default().max_line_chars,
        "exceeded max_line_chars: len={} {body_110}",
        body_110.len()
    );

    // Adversarial `=0` near truncation cut terminates monotonically and preserves real trailing code.
    let adv_cut = format!(
        "WARN {} ECONNREFUSED=0 {} ECONNREFUSED\n",
        "a".repeat(198),
        "b".repeat(35)
    );
    let d_adv = build_digest(&adv_cut, "", &DigestConfig::default());
    assert!(d_adv.digest.contains("ECONNREFUSED"), "{}", d_adv.digest);

    // #6: Window initializes block state in head so a block landing exactly at byte 196608 continues in middle.
    let head_cap = CAPTURE_BYTES * 3 / 8;
    assert_eq!(head_cap, 196_608);
    let rustc_head = "error[E0308]: mismatched types\n";
    let pad_bytes = head_cap - rustc_head.len();
    let mut boundary_win = Window::default();
    let unit = "INFO regular line padding 0123456789abcdef\n";
    let full_units = pad_bytes / unit.len();
    for _ in 0..full_units {
        boundary_win.push(unit);
    }
    let rem = pad_bytes - full_units * unit.len();
    if rem > 0 {
        boundary_win.push(&format!("{}\n", "p".repeat(rem - 1)));
    }
    boundary_win.push(rustc_head);
    boundary_win.push("  --> src/lib.rs:1:2\n");
    boundary_win.push("help: retry\n");
    for i in 0..10_000usize {
        boundary_win.push(&format!(
            "INFO normal line {i:05} padding text 0123456789\n"
        ));
    }
    let (b_kept, b_jumps) = boundary_win.finish();
    assert!(b_kept.len() <= CAPTURE_BYTES);
    assert!(
        b_kept.contains("error[E0308]: mismatched types\n  --> src/lib.rs:1:2\nhelp: retry\n"),
        "Window split rustc block across byte 196608 boundary"
    );
    let b_map = LineMap::new(b_jumps, b_kept.lines().count())?;
    let b_triage = parse_triage(
        &RedactedTranscript {
            capture: TranscriptCapture::Combined(b_kept),
            outcome: ExitOutcome::ExitCode(101),
            truncated: true,
        }
        .report(b_map, None, ReportMode::Triage),
    )?;
    let e0308 = b_triage["frames"]
        .as_array()
        .and_then(|fs| fs.iter().find(|f| f["code"] == "E0308"))
        .ok_or("missing E0308")?;
    assert_eq!(e0308["file"], "src/lib.rs", "{b_triage}");
    assert_eq!(e0308["line"], 1, "{b_triage}");
    assert_eq!(e0308["col"], 2, "{b_triage}");
    assert!(
        e0308["excerpt"]
            .as_str()
            .is_some_and(|e| e.contains("help: retry")),
        "{b_triage}"
    );

    // Panic + assert crossing byte 196608 boundary also stays contiguous.
    let panic_head = "thread 't' panicked at src/lib.rs:8:3:\n";
    let p_pad = head_cap - panic_head.len();
    let mut panic_win = Window::default();
    let p_units = p_pad / unit.len();
    for _ in 0..p_units {
        panic_win.push(unit);
    }
    let p_rem = p_pad - p_units * unit.len();
    if p_rem > 0 {
        panic_win.push(&format!("{}\n", "q".repeat(p_rem - 1)));
    }
    panic_win.push(panic_head);
    panic_win.push("assertion `left == right` failed\n");
    panic_win.push("  left: 42\n");
    panic_win.push(" right: 99\n");
    for i in 0..10_000usize {
        panic_win.push(&format!(
            "INFO tail pad {i:05} 0123456789abcdef0123456789\n"
        ));
    }
    let (p_kept, _) = panic_win.finish();
    assert!(
        p_kept.contains("  left: 42\n right: 99\n"),
        "Window split assert block across byte 196608 boundary"
    );

    // Middle error + single arrow preserves original 4-line total width (70001..=70004),
    // matching `broxy-cli::raw_log_and_json::long_build_preserves_cause_context_tail_and_redaction`.
    let mut cli_win = Window::default();
    for _ in 0..70_000usize {
        cli_win.push("building\n");
    }
    let secret_ref = RefHandle::build(RefKind::Secret, "0123456789abcdef", b"sec")?;
    cli_win.push(&format!("error: MIDDLE {}\n", secret_ref.as_str()));
    cli_win.push("  --> src/start.rs:5\n");
    for _ in 0..70_000usize {
        cli_win.push("building\n");
    }
    cli_win.push("panic: FINAL_CAUSE\n");
    let (cli_kept, cli_jumps) = cli_win.finish();
    assert!(cli_kept.len() <= CAPTURE_BYTES);
    let cli_map = LineMap::new(cli_jumps, cli_kept.lines().count())?;
    let mut cli_store = LogStore::new();
    let cli_handle = RefHandle::build(RefKind::Log, "fedcba9876543210", b"log")?;
    let cli_tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(cli_kept),
        outcome: ExitOutcome::ExitCode(7),
        truncated: true,
    };
    let _ = cli_tx.report(
        cli_map,
        Some((&mut cli_store, cli_handle.clone(), 1)),
        ReportMode::Plain,
    );
    let cli_all = cli_store.slice_raw_at(cli_handle.as_str(), 1, 140_003, 2)?;
    let cli_notice = cli_all.truncation_notice.as_deref().unwrap_or("");
    assert!(
        cli_notice.contains("70001..=70004"),
        "expected exact 70001..=70004 width, got {cli_notice}"
    );

    // #7: Same-line codes preserve first-appearance order instead of lexicographic eviction.
    let mut same_line = String::from("WARN HTTP 503");
    for code in 400..=431u16 {
        same_line.push_str(&format!(" HTTP {code}"));
    }
    same_line.push('\n');
    let sl_doc = parse_triage(&triage_transcript(
        &same_line,
        ExitOutcome::ExitCode(1),
        None,
    ))?;
    assert_eq!(sl_doc["unique_frames"], 33, "{sl_doc}");
    assert_eq!(sl_doc["frames"].as_array().map(Vec::len), Some(32));
    assert_eq!(sl_doc["drill_needed"], true, "{sl_doc}");
    assert_eq!(sl_doc["frames"][0]["code"], "HTTP_503", "{sl_doc}");
    assert!(
        has_code(&sl_doc, "HTTP_503"),
        "evicted first code: {sl_doc}"
    );

    let mut same_line_rustc = String::from("error[E0999]");
    for n in 1..=32u16 {
        same_line_rustc.push_str(&format!(" error[E{n:04}]"));
    }
    same_line_rustc.push('\n');
    let slr_doc = parse_triage(&triage_transcript(
        &same_line_rustc,
        ExitOutcome::ExitCode(1),
        None,
    ))?;
    assert_eq!(slr_doc["frames"][0]["code"], "E0999", "{slr_doc}");

    // #8: Repeated hyphenated tokens and zero-count chains run linearly (O(N), no quadratic blowup).
    let repeated_small = "ECONNREFUSED-".repeat(1_000);
    let repeated_large = "ECONNREFUSED-".repeat(8_000);
    let zero_chain = format!("{} ", "ECONNREFUSED=0 ".repeat(4_000));
    let t0 = std::time::Instant::now();
    let d_small = parse_triage(&triage_transcript(
        &repeated_small,
        ExitOutcome::ExitCode(1),
        None,
    ))?;
    let _small_elapsed = t0.elapsed();
    let t1 = std::time::Instant::now();
    let d_large = parse_triage(&triage_transcript(
        &repeated_large,
        ExitOutcome::ExitCode(1),
        None,
    ))?;
    let large_elapsed = t1.elapsed();
    let d_zero = parse_triage(&triage_transcript(&zero_chain, ExitOutcome::Success, None))?;
    assert!(has_code(&d_small, "ECONNREFUSED"), "{d_small}");
    assert!(has_code(&d_large, "ECONNREFUSED"), "{d_large}");
    assert_eq!(d_zero["error_lines"], 0, "{d_zero}");
    assert!(
        large_elapsed < std::time::Duration::from_secs(2),
        "quadratic regression on repeated ECONNREFUSED-: {large_elapsed:?}"
    );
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

    #[test]
    fn multiline_blocks_scrub_private_entities_and_preserve_root_causes(
        noise_before in 0usize..12,
        noise_after in 0usize..12,
        tenant in "[a-z]{4,10}_bank",
        http_code in 400u16..=599,
        left_val in 1u32..500,
        right_val in 501u32..1000,
    ) {
        let mut raw = String::new();
        for i in 0..noise_before {
            raw.push_str(&format!("INFO seq={i} 0 requests timed out status=200\n"));
        }
        raw.push_str(&format!(
            "error[E42] tenant {tenant}\n  --> src/lib.rs:1:2\n\
             thread 't' panicked at src/lib.rs:8:3:\n\
             assertion `left == right` failed: upstream HTTP {http_code}\n  left: {left_val}\n right: {right_val}\n\
             connect ECONNREFUSED, retry operation timed out\n"
        ));
        for i in 0..noise_after {
            raw.push_str(&format!("INFO tail={i} 0 sockets ECONNREFUSED status=204\n"));
        }
        let digest = build_digest(&raw, "", &DigestConfig::default());
        prop_assert_eq!(digest.unique_errors, 3, "digest={}", digest.digest);
        let json = triage_transcript(&raw, ExitOutcome::ExitCode(1), None);
        prop_assert!(!json.contains(&tenant), "leaked {} in {}", tenant, json);
        let doc: Value = serde_json::from_str(&json)?;
        prop_assert!(has_code(&doc, "ASSERTION_FAILED"), "{}", json);
        prop_assert!(has_code(&doc, &format!("HTTP_{http_code}")), "{}", json);
        prop_assert!(has_code(&doc, "ECONNREFUSED"), "{}", json);
        prop_assert!(has_code(&doc, "ETIMEDOUT"), "{}", json);
        let assert_ex = doc["frames"]
            .as_array()
            .and_then(|fs| fs.iter().find(|f| f["code"] == "ASSERTION_FAILED"))
            .and_then(|f| f["excerpt"].as_str())
            .unwrap_or("");
        prop_assert!(
            assert_ex.contains(&format!("left: {left_val}"))
                && assert_ex.contains(&format!("right: {right_val}")),
            "lost left/right in {}",
            json
        );
    }
}

#[test]
fn adjacent_diagnostics_keep_quoted_values_private() -> Result {
    for text in [
        "FATAL organization=demo_bank",
        "FATAL tenant \"not demo_bank\"",
        "FATAL customer 'is demo_bank'",
        "FATAL user `of demo_bank`",
    ] {
        let summary = triage_transcript(text, ExitOutcome::ExitCode(1), None);
        assert!(!summary.contains("demo_bank"), "{summary}");
    }
    Ok(())
}

#[test]
fn adjacent_diagnostics_keep_wrapped_http_codes() -> Result {
    for token in ["[503]", "(503)", "{503}", "\"503\""] {
        let data = format!("WARN HTTP {token}\nconnect ECONNREFUSED\n");
        let triage = parse_triage(&triage_transcript(&data, ExitOutcome::ExitCode(1), None))?;
        assert!(has_code(&triage, "HTTP_503") && has_code(&triage, "ECONNREFUSED"));
    }
    for token in ["[200]", "(200)", ",503", "|503", "503ms"] {
        let data = format!("WARN HTTP {token}\n");
        let triage = parse_triage(&triage_transcript(&data, ExitOutcome::Success, None))?;
        assert_eq!(triage["error_lines"], 0);
    }
    Ok(())
}

#[test]
fn adjacent_diagnostics_keep_the_first_token_when_the_suffix_is_full() -> Result {
    let mut line = String::from("ECONNREFUSED HTTP 503");
    for status in 400..432 {
        line.push_str(&format!(" HTTP {status}"));
    }
    line.push_str("\nnext\nline\nof\ncontext\n");
    let report = build_digest(&line, "", &DigestConfig::default());
    let head = report
        .digest
        .lines()
        .find(|s| s.contains("occurrences="))
        .ok_or("no error")?;
    assert!(
        head.contains("ECONNREFUSED") && head.contains("503"),
        "{head}"
    );
    assert!(head.split_once("] ").ok_or("prefix")?.1.len() <= 240);
    Ok(())
}

#[test]
fn adjacent_diagnostics_restart_the_block_at_a_fresh_rustc_header() {
    let panic = "thread 'test' panicked at src/lib.rs:3:4:\n";
    let compiler =
        "error[E0308]: mismatched types\n  --> src/lib.rs:1:2\n  |\n1 | x\nhelp: retry\n";
    let mut window = Window::default();
    let pad = CAPTURE_BYTES * 3 / 8 - panic.len();
    window.push(&"x\n".repeat(pad / 2 - 1));
    window.push(if pad % 2 == 1 { "xx\n" } else { "x\n" });
    window.push(panic);
    window.push(compiler);
    window.push(&"ordinary data\n".repeat(32_000));
    let (kept, _) = window.finish();
    assert!(kept.contains(compiler));
}

#[test]
fn neighboring_markers_retain_each_family_in_a_full_headline() -> Result {
    for count in [15, 32] {
        for padding in [0, 240] {
            let mut line = format!("WARN {} ECONNREFUSED HTTP 503", "x".repeat(padding));
            for status in 400..400 + count {
                line.push_str(&format!(" HTTP {status}"));
            }
            let report = build_digest(&line, "", &DigestConfig::default());
            let head = report
                .digest
                .lines()
                .find(|s| s.contains("occurrences="))
                .ok_or("no error")?;
            assert!(
                head.contains("ECONNREFUSED") && head.contains("503"),
                "{head}"
            );
            assert!(head.split_once("] ").ok_or("prefix")?.1.len() <= 240);
            if count == 15 {
                for status in 400..415 {
                    assert!(head.contains(&status.to_string()), "{head}");
                }
            }
        }
    }
    Ok(())
}

#[test]
fn neighboring_markers_only_suppress_the_counted_http_status() -> Result {
    for code in ["[503]", "(503)", "{503}", "\"503\"", "'503'", "`503`"] {
        for sep in [": ", "="] {
            let counter = format!("INFO HTTP {code}{sep}0\n");
            let doc = parse_triage(&triage_transcript(&counter, ExitOutcome::Success, None))?;
            assert_eq!(doc["error_lines"], 0, "{counter}");
            for (num, emitted) in [("0", false), ("1", true), ("0.1", true)] {
                // Separate the fields: "0 ECONNREFUSED" is itself a valid zero counter.
                for mixed in [
                    format!("INFO HTTP {code}{sep}{num}; ECONNREFUSED\n"),
                    format!("ECONNREFUSED HTTP {code}{sep}{num}\n"),
                ] {
                    let doc =
                        parse_triage(&triage_transcript(&mixed, ExitOutcome::ExitCode(1), None))?;
                    assert!(has_code(&doc, "ECONNREFUSED"));
                    assert_eq!(has_code(&doc, "HTTP_503"), emitted, "{mixed}");
                }
            }
        }
    }
    Ok(())
}

#[test]
fn neighboring_markers_do_not_split_assertions_quoting_rustc() -> Result {
    for prefix in ["thread 'test' panicked at src/lib.rs:3:4:\n", ""] {
        let data = format!(
            "{prefix}assertion `left == right` failed: expected error[E0308]\n  left: 42\n right: 99\na\nb\nc\nd\n"
        );
        let report = build_digest(&data, "", &DigestConfig::default());
        let errors = report
            .digest
            .split_once("[ERRORS]\n")
            .ok_or("missing block")?
            .1;
        let block = errors.split("\n[").next().ok_or("missing context")?;
        assert!(
            block.contains("left: 42") && block.contains("right: 99"),
            "{block}"
        );
        assert_eq!(block.matches("occurrences=").count(), 1, "{block}");
    }
    Ok(())
}
