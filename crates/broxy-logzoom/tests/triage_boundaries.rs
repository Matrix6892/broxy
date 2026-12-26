//! Regression, adversarial boundary, 10-adjacent-trace accuracy, privacy, and replay parity tests
//! for `broxy-logzoom` triage source attribution and strict test-failure classification.

use broxy_logzoom::{
    ExitOutcome, LogStore, LogStoreConfig, RedactedTranscript, ReportMode, TranscriptCapture,
    domain::window::LineMap,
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

fn parse_json(raw: &str) -> Result<Value> {
    Ok(serde_json::from_str(raw)?)
}

fn frames_of(doc: &Value) -> Result<&[Value]> {
    doc["frames"]
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| "missing frames array".into())
}

fn triage_separated_with_replay(
    stdout: &str,
    stderr: &str,
    outcome: ExitOutcome,
    map: LineMap,
) -> Result<(String, Value)> {
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, "0123456789abcdef", b"log")?;
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Separated {
            stdout: stdout.to_owned(),
            stderr: stderr.to_owned(),
        },
        outcome,
        truncated: false,
    };
    let live = tx.report(map, Some((&mut store, handle.clone(), 1)), ReportMode::Triage);
    let replay = store.triage_at(handle.as_str(), 2)?;
    assert_eq!(
        live, replay,
        "live triage and LogStore::triage_at replay diverged!\nlive:   {live}\nreplay: {replay}"
    );
    let doc = parse_json(&live)?;
    Ok((live, doc))
}

#[test]
fn blocker1_incomplete_python_traceback_never_poisons_stderr_same_stream_or_replay() -> Result {
    // Exact Astra blocker (1): incomplete Python traceback in stdout + Rust/service ECONNREFUSED in stderr.
    let stdout = concat!(
        "Traceback (most recent call last):\n",
        "  File \"src/billing.py\", line 14, in charge\n",
        "    return gateway.post(req)\n",
    );
    let stderr = "ERROR runner ECONNREFUSED in src/worker.rs:81:7\n";
    let (raw, doc) = triage_separated_with_replay(
        stdout,
        stderr,
        ExitOutcome::ExitCode(1),
        LineMap::default(),
    )?;
    let frames = frames_of(&doc)?;
    let conn = frames
        .iter()
        .find(|f| f["code"] == "ECONNREFUSED")
        .ok_or_else(|| format!("missing ECONNREFUSED in {raw}"))?;
    assert_eq!(conn["file"], "src/worker.rs", "stole stdout file: {raw}");
    assert_eq!(conn["line"], 81, "stole stdout line: {raw}");
    assert_eq!(conn["col"], 7, "stole stdout col: {raw}");
    assert_eq!(
        doc["drill_needed"], true,
        "incomplete stdout traceback must set drill_needed=true: {raw}"
    );

    // Same setup WITHOUT trailing newline in stdout (Evidence inserts '\n' at stderr_start).
    let (raw_nonl, doc_nonl) = triage_separated_with_replay(
        stdout.trim_end_matches('\n'),
        stderr.trim_end_matches('\n'),
        ExitOutcome::ExitCode(1),
        LineMap::default(),
    )?;
    let conn_nonl = frames_of(&doc_nonl)?
        .iter()
        .find(|f| f["code"] == "ECONNREFUSED")
        .ok_or_else(|| format!("missing ECONNREFUSED: {raw_nonl}"))?;
    assert_eq!(conn_nonl["file"], "src/worker.rs", "{raw_nonl}");
    assert_eq!(conn_nonl["line"], 81, "{raw_nonl}");
    assert_eq!(conn_nonl["col"], 7, "{raw_nonl}");

    // Even when stderr has NO coordinates of its own, it must NEVER borrow src/billing.py:14.
    let (raw_noloc, doc_noloc) = triage_separated_with_replay(
        stdout,
        "ERROR runner ECONNREFUSED\n",
        ExitOutcome::ExitCode(1),
        LineMap::default(),
    )?;
    let conn_noloc = frames_of(&doc_noloc)?
        .iter()
        .find(|f| f["code"] == "ECONNREFUSED")
        .ok_or_else(|| format!("missing ECONNREFUSED: {raw_noloc}"))?;
    assert!(conn_noloc["file"].is_null(), "borrowed stdout file: {raw_noloc}");
    assert!(conn_noloc["line"].is_null(), "borrowed stdout line: {raw_noloc}");

    // Even in ONE combined stream, incomplete Python traceback MUST NOT swallow non-Python ERROR!
    let combined = format!("{stdout}{stderr}");
    let combined_raw = triage_transcript(&combined, ExitOutcome::ExitCode(1), None);
    let combined_doc = parse_json(&combined_raw)?;
    let combined_conn = frames_of(&combined_doc)?
        .iter()
        .find(|f| f["code"] == "ECONNREFUSED")
        .ok_or_else(|| format!("missing ECONNREFUSED: {combined_raw}"))?;
    assert_eq!(combined_conn["file"], "src/worker.rs", "{combined_raw}");
    assert_eq!(combined_conn["line"], 81, "{combined_raw}");
    assert_eq!(combined_conn["col"], 7, "{combined_raw}");
    assert_eq!(combined_doc["drill_needed"], true, "{combined_raw}");

    // Combined stream with incomplete traceback + coordinate-less ERROR also cannot steal src/billing.py.
    let combined_noloc = format!("{stdout}ERROR runner ECONNREFUSED\n");
    let cnl_raw = triage_transcript(&combined_noloc, ExitOutcome::ExitCode(1), None);
    let cnl_doc = parse_json(&cnl_raw)?;
    let cnl_conn = frames_of(&cnl_doc)?
        .iter()
        .find(|f| f["code"] == "ECONNREFUSED")
        .ok_or_else(|| format!("missing ECONNREFUSED: {cnl_raw}"))?;
    assert!(cnl_conn["file"].is_null(), "{cnl_raw}");
    assert!(cnl_conn["line"].is_null(), "{cnl_raw}");

    // Headless Python `File "..."` in stdout must NEVER attach to SyntaxError/ValueError in stderr.
    let headless_out = "  File \"src/billing.py\", line 14\n    def broken(:\n               ^\n";
    let (h_raw, h_doc) = triage_separated_with_replay(
        headless_out,
        "SyntaxError: invalid syntax\n",
        ExitOutcome::ExitCode(1),
        LineMap::default(),
    )?;
    let syn = frames_of(&h_doc)?
        .iter()
        .find(|f| f["code"] == "SYNTAX_ERROR")
        .ok_or_else(|| format!("missing SYNTAX_ERROR: {h_raw}"))?;
    assert!(syn["file"].is_null(), "crossed stdout->stderr: {h_raw}");
    assert!(syn["line"].is_null(), "crossed stdout->stderr: {h_raw}");

    // LineMap gap between traceback frames and exception prevents cross-gap coordinate borrowing.
    let gapped = format!("{stdout}ValueError: bad input\n");
    let map = LineMap::new(vec![(4, 25)], 4)?;
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(gapped),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let gap_raw = tx.report(map, None, ReportMode::Triage);
    let gap_doc = parse_json(&gap_raw)?;
    let val = frames_of(&gap_doc)?
        .iter()
        .find(|f| f["code"] == "VALUE_ERROR")
        .ok_or_else(|| format!("missing VALUE_ERROR: {gap_raw}"))?;
    assert!(val["file"].is_null(), "crossed LineMap gap: {gap_raw}");
    assert_eq!(gap_doc["truncated"], true, "{gap_raw}");
    assert_eq!(gap_doc["drill_needed"], true, "{gap_raw}");
    Ok(())
}

#[test]
fn blocker1_go_boundaries_streams_mismatched_names_foreign_files_and_gaps() -> Result {
    // 1. Unfinished Go test in stdout + Rust ECONNREFUSED in stderr.
    let go_out = "=== RUN   TestBilling\n    billing_test.go:14: expected 1, got 2\n";
    let rust_err = "ERROR runner ECONNREFUSED in src/worker.rs:81:7\n";
    let (r1, d1) = triage_separated_with_replay(
        go_out,
        rust_err,
        ExitOutcome::ExitCode(1),
        LineMap::default(),
    )?;
    let f1 = frames_of(&d1)?;
    assert_eq!(f1.len(), 1, "{r1}");
    assert_eq!(f1[0]["code"], "ECONNREFUSED", "{r1}");
    assert_eq!(f1[0]["file"], "src/worker.rs", "{r1}");
    assert_eq!(f1[0]["line"], 81, "{r1}");
    assert_eq!(f1[0]["col"], 7, "{r1}");

    // 2. Unfinished Go test in stdout + `--- FAIL: TestWorker` in stderr -> must NOT steal billing_test.go:14.
    let (r2, d2) = triage_separated_with_replay(
        go_out,
        "--- FAIL: TestWorker (0.01s)\n",
        ExitOutcome::ExitCode(1),
        LineMap::default(),
    )?;
    let fail2 = frames_of(&d2)?
        .iter()
        .find(|f| f["code"] == "TEST_FAILED")
        .ok_or_else(|| format!("missing TEST_FAILED: {r2}"))?;
    assert!(fail2["file"].is_null(), "stole stdout Go file: {r2}");
    assert!(fail2["line"].is_null(), "stole stdout Go line: {r2}");

    // 3. Orphan indented Go line in stdout + `--- FAIL: TestWorker` in stderr -> must NOT cross stream.
    let (r3, d3) = triage_separated_with_replay(
        "    billing_test.go:14: orphan\n",
        "--- FAIL: TestWorker (0.01s)\n",
        ExitOutcome::ExitCode(1),
        LineMap::default(),
    )?;
    let fail3 = frames_of(&d3)?
        .iter()
        .find(|f| f["code"] == "TEST_FAILED")
        .ok_or_else(|| format!("missing TEST_FAILED: {r3}"))?;
    assert!(fail3["file"].is_null(), "crossed stdout->stderr: {r3}");

    // 4. Unfinished Go goroutine stack in stdout + `--- FAIL: TestWorker` in stderr (and in same stream!).
    let goroutine = "goroutine 1 [running]:\nmain.charge()\n\tsrc/billing.go:14 +0x2a\n";
    let (r4, d4) = triage_separated_with_replay(
        goroutine,
        "--- FAIL: TestWorker (0.01s)\n",
        ExitOutcome::ExitCode(1),
        LineMap::default(),
    )?;
    let fail4 = frames_of(&d4)?
        .iter()
        .find(|f| f["code"] == "TEST_FAILED")
        .ok_or_else(|| format!("missing TEST_FAILED: {r4}"))?;
    assert!(fail4["file"].is_null(), "stole goroutine stack: {r4}");

    let same_goroutine = format!("{goroutine}--- FAIL: TestWorker (0.01s)\n");
    let sg_doc = parse_json(&triage_transcript(
        &same_goroutine,
        ExitOutcome::ExitCode(1),
        None,
    ))?;
    let sg_fail = frames_of(&sg_doc)?
        .iter()
        .find(|f| f["code"] == "TEST_FAILED")
        .ok_or("missing TEST_FAILED")?;
    assert!(
        sg_fail["file"].is_null(),
        "Go test failure stole goroutine stack frame: {sg_doc}"
    );

    // 5. Same stream mismatched test owner: TestBilling logged, TestWorker failed -> NO cross-test theft!
    let mismatch = concat!(
        "=== RUN   TestBilling\n",
        "    billing_test.go:14: setup note\n",
        "--- FAIL: TestWorker (0.01s)\n",
    );
    let m_doc = parse_json(&triage_transcript(mismatch, ExitOutcome::ExitCode(1), None))?;
    assert!(
        frames_of(&m_doc)?[0]["file"].is_null(),
        "TestWorker stole TestBilling coordinates: {m_doc}"
    );

    // 6. Indented Python/Rust file inside Go test output is NOT a Go test location.
    let foreign_in_go = concat!(
        "=== RUN   TestWorker\n",
        "    File \"src/billing.py\", line 14\n",
        "    src/worker.rs:81:7\n",
        "--- FAIL: TestWorker (0.01s)\n",
    );
    let fg_doc = parse_json(&triage_transcript(
        foreign_in_go,
        ExitOutcome::ExitCode(1),
        None,
    ))?;
    assert!(
        frames_of(&fg_doc)?[0]["file"].is_null(),
        "Go --- FAIL stole non-.go file: {fg_doc}"
    );

    // 7. LineMap gap right before `--- FAIL: TestBilling` prevents stealing across the gap.
    let gapped_go = format!("{go_out}--- FAIL: TestBilling (0.01s)\n");
    let map = LineMap::new(vec![(3, 40)], 3)?;
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(gapped_go),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let gg_doc = parse_json(&tx.report(map, None, ReportMode::Triage))?;
    assert!(frames_of(&gg_doc)?[0]["file"].is_null(), "{gg_doc}");
    assert_eq!(gg_doc["truncated"], true, "{gg_doc}");
    assert_eq!(gg_doc["drill_needed"], true, "{gg_doc}");
    Ok(())
}

#[test]
fn blocker1_all_forward_and_backward_context_kinds_obey_stream_seams_and_store_truncation() -> Result
{
    // 1. Rust panic header in stdout + assertion in stderr must NOT merge.
    let (r_panic, d_panic) = triage_separated_with_replay(
        "thread 'billing' panicked at src/billing.rs:14:2:\n",
        "assertion `left == right` failed\n  left: 1\n right: 2\n",
        ExitOutcome::ExitCode(101),
        LineMap::default(),
    )?;
    let assert_f = frames_of(&d_panic)?
        .iter()
        .find(|f| f["code"] == "ASSERTION_FAILED")
        .ok_or_else(|| format!("missing ASSERTION_FAILED: {r_panic}"))?;
    assert!(
        assert_f["file"].is_null(),
        "stderr assert stole stdout panic header: {r_panic}"
    );
    assert_eq!(d_panic["drill_needed"], true, "truncated stdout panic must flag drill_needed: {r_panic}");

    // 2. Rust assert header in stdout + `left:`/`right:` in stderr must NOT pull across streams.
    let (r_assert, d_assert) = triage_separated_with_replay(
        "assertion `left == right` failed\n",
        "  left: 42\n right: 99\n",
        ExitOutcome::ExitCode(101),
        LineMap::default(),
    )?;
    let ex = frames_of(&d_assert)?[0]["excerpt"].as_str().unwrap_or("");
    assert!(
        !ex.contains("left: 42") && !ex.contains("right: 99"),
        "assert pulled left/right across stdout->stderr: {r_assert}"
    );

    // 3. rustc `error[E0308]` in stdout + `  --> src/worker.rs:81:7` in stderr must NOT merge.
    let (r_rustc, d_rustc) = triage_separated_with_replay(
        "error[E0308]: mismatched types\n",
        "  --> src/worker.rs:81:7\n   |\n81 | x\n   | ^ expected `u32`, found `&str`\n",
        ExitOutcome::ExitCode(101),
        LineMap::default(),
    )?;
    let e308 = frames_of(&d_rustc)?
        .iter()
        .find(|f| f["code"] == "E0308")
        .ok_or_else(|| format!("missing E0308: {r_rustc}"))?;
    assert!(e308["file"].is_null(), "E0308 stole stderr pointer: {r_rustc}");
    assert!(
        !e308["excerpt"]
            .as_str()
            .unwrap_or("")
            .contains("expected `u32`"),
        "E0308 pulled stderr snippet: {r_rustc}"
    );

    // 4. Unclassified `error: custom` in stdout + `  --> src/worker.rs:81:7` in stderr must NOT merge.
    let (r_uncl, d_uncl) = triage_separated_with_replay(
        "error: custom compile issue\n",
        "  --> src/worker.rs:81:7\n",
        ExitOutcome::ExitCode(1),
        LineMap::default(),
    )?;
    assert!(
        frames_of(&d_uncl)?[0]["file"].is_null(),
        "unclassified stole stderr pointer: {r_uncl}"
    );

    // 5. Pytest `E   assert` in stdout + `tests/other.py:99: AssertionError` in stderr must NOT merge.
    let (r_pyt, d_pyt) = triage_separated_with_replay(
        "E       assert -58 == 42\n",
        "tests/other.py:99: AssertionError\n",
        ExitOutcome::ExitCode(1),
        LineMap::default(),
    )?;
    let frames_pyt = frames_of(&d_pyt)?;
    assert!(
        frames_pyt
            .iter()
            .any(|f| f["code"] == "ASSERTION_FAILED" && f["file"].is_null()),
        "stdout pytest E assert stole stderr footer: {r_pyt}"
    );
    assert!(
        frames_pyt
            .iter()
            .any(|f| f["code"] == "ASSERTION_FAILED" && f["file"] == "tests/other.py" && f["line"] == 99),
        "stderr pytest footer missing: {r_pyt}"
    );

    // 6. Store budget truncation with separated streams preserves replay safety and honest truncation.
    let mut tiny_store = LogStore::with_config(LogStoreConfig {
        max_total_bytes: 96,
        ..Default::default()
    });
    let h = RefHandle::build(RefKind::Log, "fedcba9876543210", b"log")?;
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Separated {
            stdout: "Traceback (most recent call last):\n  File \"src/billing.py\", line 14\n"
                .into(),
            stderr: "ERROR runner ECONNREFUSED in src/worker.rs:81:7\n".into(),
        },
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let live = parse_json(&tx.report(
        LineMap::default(),
        Some((&mut tiny_store, h.clone(), 1)),
        ReportMode::Triage,
    ))?;
    let replay = parse_json(&tiny_store.triage_at(h.as_str(), 2)?)?;
    assert_eq!(live["truncated"], true, "{live}");
    assert_eq!(live["drill_needed"], true, "{live}");
    assert_eq!(replay["truncated"], true, "{replay}");
    assert_eq!(replay["drill_needed"], true, "{replay}");
    Ok(())
}

#[test]
fn blocker2_coded_python_exceptions_never_leak_private_constants_and_preserve_drill_needed()
-> Result {
    // Exact Astra blocker (2): ValueError: invalid literal for int() with private string constant.
    let cases = [
        (
            "VALUE_ERROR",
            "ValueError: invalid literal for int() with base 10: 'ACME_PRIVATE_CARD_9911'",
            "ACME_PRIVATE_CARD_9911",
        ),
        (
            "KEY_ERROR",
            "KeyError: 'HELVETIA_SECRET_ACCOUNT_KEY'",
            "HELVETIA_SECRET_ACCOUNT_KEY",
        ),
        (
            "TYPE_ERROR",
            "TypeError: unsupported operand 'PRIVATE_CLIENT_TOKEN'",
            "PRIVATE_CLIENT_TOKEN",
        ),
        (
            "ENOENT",
            "FileNotFoundError: [Errno 2] No such file or directory: 'PRIVATE_DB_DUMP.sql'",
            "PRIVATE_DB_DUMP.sql",
        ),
        (
            "ASSERTION_FAILED",
            "AssertionError: expected 'PRIVATE_EXPECTED_SECRET'",
            "PRIVATE_EXPECTED_SECRET",
        ),
        (
            "RUNTIME_ERROR",
            "RuntimeError: bad state for 'PRIVATE_MERCHANT_42'",
            "PRIVATE_MERCHANT_42",
        ),
    ];

    for (expected_code, exc_line, secret) in cases {
        let tb = format!(
            concat!(
                "Traceback (most recent call last):\n",
                "  File \"src/app/runner.py\", line 84, in execute\n",
                "    return parse_rate(raw)\n",
                "  File \"src/app/parser.py\", line 27, in parse_rate\n",
                "    return int(raw)\n",
                "{exc_line}\n",
            ),
            exc_line = exc_line
        );
        let json = triage_transcript(&tb, ExitOutcome::ExitCode(1), None);
        assert!(
            !json.contains(secret),
            "leaked private constant {secret} in traceback JSON: {json}"
        );
        let doc = parse_json(&json)?;
        let frames = frames_of(&doc)?;
        assert_eq!(frames.len(), 1, "{json}");
        assert_eq!(frames[0]["code"], expected_code, "{json}");
        assert_eq!(frames[0]["file"], "src/app/parser.py", "{json}");
        assert_eq!(frames[0]["line"], 27, "{json}");
        assert!(
            frames[0]["excerpt"].is_null(),
            "coded Python exception must not attach raw exception text: {json}"
        );
        assert_eq!(doc["unclassified_errors"], 0, "{json}");
        assert_eq!(doc["drill_needed"], false, "{json}");

        // Standalone exception line also must never leak its constant.
        let standalone = triage_transcript(&format!("{exc_line}\n"), ExitOutcome::ExitCode(1), None);
        assert!(
            !standalone.contains(secret),
            "leaked private constant {secret} in standalone JSON: {standalone}"
        );
    }

    // Pytest `E   assert` and `FAILED nodeid - Exception` must not leak private string constants either.
    let pytest_secret = concat!(
        "E       assert raw_key == 'PRIVATE_PYTEST_SECRET_77'\n\n",
        "tests/test_auth.py:18: AssertionError\n",
        "FAILED tests/test_auth.py::test_login - ValueError: invalid literal for int() with base 10: 'PRIVATE_SUMMARY_SECRET_88'\n",
    );
    let pyt_json = triage_transcript(pytest_secret, ExitOutcome::ExitCode(1), None);
    for secret in ["PRIVATE_PYTEST_SECRET_77", "PRIVATE_SUMMARY_SECRET_88"] {
        assert!(!pyt_json.contains(secret), "leaked {secret}: {pyt_json}");
    }
    let pyt_doc = parse_json(&pyt_json)?;
    assert!(
        frames_of(&pyt_doc)?
            .iter()
            .any(|f| f["code"] == "ASSERTION_FAILED" && f["file"] == "tests/test_auth.py" && f["line"] == 18),
        "{pyt_json}"
    );
    assert!(
        frames_of(&pyt_doc)?
            .iter()
            .any(|f| f["code"] == "VALUE_ERROR"),
        "{pyt_json}"
    );

    // Clipped exception line still honestly reports `drill_needed: true` without leaking.
    let clipped = "Traceback (most recent call last):\n  File \"src/app/parser.py\", line 27\n    int(x)\nValueError: invalid literal 'PRIVATE_CLIP'… [line clipped]\n";
    let clip_json = triage_transcript(clipped, ExitOutcome::ExitCode(1), None);
    assert!(!clip_json.contains("PRIVATE_CLIP"), "{clip_json}");
    assert_eq!(parse_json(&clip_json)?["drill_needed"], true, "{clip_json}");

    // Unclassified custom Python exception keeps scrubbed cause & repo coordinates without leaking entities.
    let custom_tb = concat!(
        "Traceback (most recent call last):\n",
        "  File \"src/app/ledger.py\", line 51, in verify\n",
        "    raise LedgerDriftError(msg)\n",
        "LedgerDriftError: balance_drift_7 for tenant=helvetia_bank\n",
    );
    let custom_json = triage_transcript(custom_tb, ExitOutcome::ExitCode(1), None);
    assert!(!custom_json.contains("helvetia_bank"), "{custom_json}");
    let custom_doc = parse_json(&custom_json)?;
    assert_eq!(custom_doc["unclassified_errors"], 1, "{custom_json}");
    assert_eq!(frames_of(&custom_doc)?[0]["code"], "UNCLASSIFIED", "{custom_json}");
    assert_eq!(frames_of(&custom_doc)?[0]["file"], "src/app/ledger.py", "{custom_json}");
    assert_eq!(frames_of(&custom_doc)?[0]["line"], 51, "{custom_json}");
    assert!(
        frames_of(&custom_doc)?[0]["excerpt"]
            .as_str()
            .is_some_and(|e| e.contains("balance_drift_7")),
        "{custom_json}"
    );
    Ok(())
}

#[test]
fn blocker3_strict_pytest_grammar_keeps_unknown_failed_lines_honest_and_useful() -> Result {
    // Exact Astra blocker (3): non-pytest `FAILED ...` MUST NOT become bare `TEST_FAILED`.
    let migration = "FAILED schema migration: checksum mismatch in journal 147\n";
    let mig_json = triage_transcript(migration, ExitOutcome::ExitCode(1), None);
    let mig_doc = parse_json(&mig_json)?;
    let mig_frames = frames_of(&mig_doc)?;
    assert_eq!(mig_frames.len(), 1, "{mig_json}");
    assert_eq!(mig_frames[0]["code"], "UNCLASSIFIED", "falsely tagged TEST_FAILED: {mig_json}");
    assert_eq!(mig_doc["unclassified_errors"], 1, "{mig_json}");
    assert!(
        mig_frames[0]["excerpt"]
            .as_str()
            .is_some_and(|e| e.contains("schema migration: checksum mismatch in journal 147")),
        "lost unknown error cause: {mig_json}"
    );

    // Family of non-pytest `FAILED ...` lines that must remain honest UNCLASSIFIED (never TEST_FAILED).
    for non_pytest in [
        "FAILED backup verification: block 91 corrupt\n",
        "FAILED 0/5 checks\n",
        "FAILED src/migrate.py: checksum mismatch\n",
        "FAILED tests/test_a.py::test_b failed unexpectedly in prose\n",
        "test schema migration FAILED: checksum mismatch\n",
        "--- FAIL: schema migration: checksum mismatch in journal 147\n",
    ] {
        let json = triage_transcript(non_pytest, ExitOutcome::ExitCode(1), None);
        let doc = parse_json(&json)?;
        assert!(
            !frames_of(&doc)?.iter().any(|f| f["code"] == "TEST_FAILED"),
            "falsely classified as TEST_FAILED: {non_pytest:?} -> {json}"
        );
        assert_eq!(doc["unclassified_errors"], 1, "{non_pytest:?} -> {json}");
    }

    // Substance-free `FAILED tenant=helvetia_bank` scrubs entity and sets drill_needed=true honestly.
    let redacted_fail = triage_transcript("FAILED tenant=helvetia_bank\n", ExitOutcome::ExitCode(1), None);
    assert!(!redacted_fail.contains("helvetia_bank"), "{redacted_fail}");
    let rf_doc = parse_json(&redacted_fail)?;
    assert!(!frames_of(&rf_doc)?.iter().any(|f| f["code"] == "TEST_FAILED"), "{redacted_fail}");
    assert_eq!(rf_doc["drill_needed"], true, "{redacted_fail}");

    // Genuine pytest / cargo / go test failures MUST classify as TEST_FAILED.
    for valid_test_fail in [
        "FAILED tests/test_parser.py::test_parse_payload\n",
        "FAILED tests/test_parser.py::test_parse_payload - JSONDecodeError\n",
        "FAILED tests/test_parser.py::TestSuite::test_param[a - b] - AssertionError: boom\n",
        "tests/test_parser.py::test_parse_payload FAILED [100%]\n",
        "test ledger::tests::balance_drift ... FAILED\n",
        "test result: FAILED. 119 passed; 1 failed; 0 ignored\n",
        "--- FAIL: TestLedgerBalance (0.01s)\n",
        "    --- FAIL: TestParent/sub_case (0.00s)\n",
    ] {
        let json = triage_transcript(valid_test_fail, ExitOutcome::ExitCode(1), None);
        let doc = parse_json(&json)?;
        assert!(
            frames_of(&doc)?.iter().any(|f| f["code"] == "TEST_FAILED"),
            "missed valid TEST_FAILED: {valid_test_fail:?} -> {json}"
        );
    }
    Ok(())
}

#[test]
fn ten_adjacent_traces_zero_misattribution_across_go_python_pytest_and_timestamps() -> Result {
    // 1. 10 adjacent non-verbose `go test` failures (indented body comes AFTER each `--- FAIL:`).
    let mut go_nonverbose = String::new();
    for i in 0..10usize {
        go_nonverbose.push_str(&format!(
            "--- FAIL: TestCase{i} (0.01s)\n    case{i}_test.go:{}: expected {i}, got 99\n",
            10 + i * 10
        ));
    }
    let gnv_doc = parse_json(&triage_transcript(&go_nonverbose, ExitOutcome::ExitCode(1), None))?;
    let gnv_frames = frames_of(&gnv_doc)?;
    for i in 0..10usize {
        let expected_file = format!("case{i}_test.go");
        let expected_line = 10 + i * 10;
        assert!(
            gnv_frames
                .iter()
                .any(|f| f["code"] == "TEST_FAILED" && f["file"] == expected_file && f["line"] == expected_line),
            "non-verbose Go test {i} misattributed (expected {expected_file}:{expected_line}): {gnv_doc}"
        );
    }

    // 2. 10 interleaved `t.Parallel()` `go test -v` failures with reversed completion order.
    let mut go_parallel = String::new();
    for i in 0..10usize {
        go_parallel.push_str(&format!("=== RUN   TestPar{i}\n=== PAUSE TestPar{i}\n"));
    }
    for i in 0..10usize {
        go_parallel.push_str(&format!(
            "=== CONT  TestPar{i}\n    par{i}_test.go:{}: mismatch {i}\n",
            20 + i * 7
        ));
    }
    for i in (0..10usize).rev() {
        go_parallel.push_str(&format!("--- FAIL: TestPar{i} (0.01s)\n"));
    }
    let gp_doc = parse_json(&triage_transcript(&go_parallel, ExitOutcome::ExitCode(1), None))?;
    let gp_frames = frames_of(&gp_doc)?;
    for i in 0..10usize {
        let expected_file = format!("par{i}_test.go");
        let expected_line = 20 + i * 7;
        assert!(
            gp_frames
                .iter()
                .any(|f| f["code"] == "TEST_FAILED" && f["file"] == expected_file && f["line"] == expected_line),
            "parallel Go test {i} misattributed (expected {expected_file}:{expected_line}): {gp_doc}"
        );
    }

    // 3. 10 nested Go subtests (non-verbose AND verbose).
    let mut go_sub_nv = String::from("--- FAIL: TestParent (0.10s)\n");
    for i in 0..10usize {
        go_sub_nv.push_str(&format!(
            "    --- FAIL: TestParent/sub{i} (0.01s)\n        sub{i}_test.go:{}: bad sub {i}\n",
            30 + i * 3
        ));
    }
    let gsnv_doc = parse_json(&triage_transcript(&go_sub_nv, ExitOutcome::ExitCode(1), None))?;
    for i in 0..10usize {
        let expected_file = format!("sub{i}_test.go");
        let expected_line = 30 + i * 3;
        assert!(
            frames_of(&gsnv_doc)?
                .iter()
                .any(|f| f["code"] == "TEST_FAILED" && f["file"] == expected_file && f["line"] == expected_line),
            "non-verbose Go subtest {i} misattributed: {gsnv_doc}"
        );
    }

    let mut go_sub_v = String::from("=== RUN   TestParent\n");
    for i in 0..10usize {
        go_sub_v.push_str(&format!(
            "=== RUN   TestParent/sub{i}\n    sub{i}_test.go:{}: bad sub {i}\n",
            30 + i * 3
        ));
    }
    go_sub_v.push_str("--- FAIL: TestParent (0.10s)\n");
    for i in 0..10usize {
        go_sub_v.push_str(&format!("    --- FAIL: TestParent/sub{i} (0.01s)\n"));
    }
    let gsv_doc = parse_json(&triage_transcript(&go_sub_v, ExitOutcome::ExitCode(1), None))?;
    for i in 0..10usize {
        let expected_file = format!("sub{i}_test.go");
        let expected_line = 30 + i * 3;
        assert!(
            frames_of(&gsv_doc)?
                .iter()
                .any(|f| f["code"] == "TEST_FAILED" && f["file"] == expected_file && f["line"] == expected_line),
            "verbose Go subtest {i} misattributed: {gsv_doc}"
        );
    }

    // 4. 10 adjacent Python tracebacks with stdlib frames, incomplete tracebacks, headless SyntaxErrors,
    // private constants, and interleaved Rust/service errors!
    let mut py_mix = String::new();
    for i in 0..5usize {
        // Complete traceback whose deepest frame is in /usr/lib/... (must NOT clobber repo frame src/py{i}.py!)
        py_mix.push_str(&format!(
            concat!(
                "Traceback (most recent call last):\n",
                "  File \"src/entry_{i}.py\", line 5, in main\n",
                "    run()\n",
                "  File \"src/py_{i}.py\", line {line}, in parse\n",
                "    return json.loads(raw)\n",
                "  File \"/usr/lib/python3.12/json/decoder.py\", line 337, in decode\n",
                "    raise ValueError(msg)\n",
                "ValueError: invalid literal for int() with base 10: 'SECRET_PY_{i}'\n",
            ),
            i = i,
            line = 10 + i * 5
        ));
        // Incomplete traceback immediately followed by a Rust service error with its own coords!
        py_mix.push_str(&format!(
            concat!(
                "Traceback (most recent call last):\n",
                "  File \"src/stale_{i}.py\", line 99, in orphan\n",
                "    raise RuntimeError('should_not_double_count')\n",
                "ERROR runner ECONNREFUSED in src/worker_{i}.rs:{wline}:7\n",
            ),
            i = i,
            wline = 50 + i * 4
        ));
    }
    let py_raw = triage_transcript(&py_mix, ExitOutcome::ExitCode(1), None);
    for i in 0..5usize {
        assert!(!py_raw.contains(&format!("SECRET_PY_{i}")), "leaked secret: {py_raw}");
        assert!(!py_raw.contains("should_not_double_count"), "leaked body line: {py_raw}");
    }
    let py_doc = parse_json(&py_raw)?;
    let py_frames = frames_of(&py_doc)?;
    for i in 0..5usize {
        let py_file = format!("src/py_{i}.py");
        let py_line = 10 + i * 5;
        assert!(
            py_frames
                .iter()
                .any(|f| f["code"] == "VALUE_ERROR" && f["file"] == py_file && f["line"] == py_line),
            "Python traceback {i} lost repo frame {py_file}:{py_line} (stdlib clobber?): {py_raw}"
        );
        let rs_file = format!("src/worker_{i}.rs");
        let rs_line = 50 + i * 4;
        assert!(
            py_frames
                .iter()
                .any(|f| f["code"] == "ECONNREFUSED" && f["file"] == rs_file && f["line"] == rs_line && f["col"] == 7),
            "Service error {i} lost coords {rs_file}:{rs_line}:7: {py_raw}"
        );
    }

    // 5. 10 adjacent Pytest `E   ` blocks with `JSONDecodeError: ... line 1 column 1` (must NOT shadow repo `.py:line` or double-count!).
    let mut pyt_10 = String::new();
    for i in 0..10usize {
        pyt_10.push_str(&format!(
            concat!(
                "E       json.decoder.JSONDecodeError: Expecting value: line 1 column 1 (char 0)\n\n",
                "src/parser_{i}.py:{line}: JSONDecodeError\n",
            ),
            i = i,
            line = 20 + i * 3
        ));
    }
    let pyt10_doc = parse_json(&triage_transcript(&pyt_10, ExitOutcome::ExitCode(1), None))?;
    let pyt10_frames = frames_of(&pyt10_doc)?;
    for i in 0..10usize {
        let f_name = format!("src/parser_{i}.py");
        let line = 20 + i * 3;
        let hit = pyt10_frames
            .iter()
            .find(|f| f["code"] == "JSON_PARSE" && f["file"] == f_name && f["line"] == line)
            .ok_or_else(|| format!("pytest block {i} lost {f_name}:{line}: {pyt10_doc}"))?;
        assert_eq!(hit["count"], 1, "pytest block {i} double-counted: {pyt10_doc}");
    }

    // 6. Wall-clock timestamps `HH:MM:SS` must NEVER be parsed as `line: MM, col: SS` or shadow real paths!
    let mut ts_log = String::new();
    for i in 0..5usize {
        ts_log.push_str(&format!(
            "08:32:4{i} ERROR runner ECONNREFUSED in src/worker_{i}.rs:{}:7\n",
            70 + i
        ));
    }
    ts_log.push_str("08:32:59 ERROR upstream HTTP 503\n");
    let ts_doc = parse_json(&triage_transcript(&ts_log, ExitOutcome::ExitCode(1), None))?;
    let ts_frames = frames_of(&ts_doc)?;
    for i in 0..5usize {
        let f_name = format!("src/worker_{i}.rs");
        let line = 70 + i;
        assert!(
            ts_frames
                .iter()
                .any(|f| f["code"] == "ECONNREFUSED" && f["file"] == f_name && f["line"] == line && f["col"] == 7),
            "timestamp shadowed repo location {f_name}:{line}: {ts_doc}"
        );
    }
    let http503 = ts_frames
        .iter()
        .find(|f| f["code"] == "HTTP_503")
        .ok_or("missing HTTP_503")?;
    assert!(
        http503["line"].is_null() && http503["col"].is_null(),
        "timestamp 08:32:59 falsely parsed as line/col: {ts_doc}"
    );
    Ok(())
}

#[test]
fn go_panic_stack_and_empirical_60_trace_oracle_with_irreducible_limit() -> Result {
    // 1. Go panic + goroutine stack attaches first repo .go frame (skipping runtime/stdlib),
    // while never bleeding across stdout/stderr into a foreign stderr error.
    let go_panic = concat!(
        "panic: runtime error: index out of range [5] with length 3\n\n",
        "goroutine 1 [running]:\n",
        "runtime.gopanic()\n",
        "\t/usr/local/go/src/runtime/panic.go:770 +0x132\n",
        "billing/pkg.Charge(0x0)\n",
        "\tsrc/billing.go:14 +0x2a\n",
        "main.main()\n",
        "\tsrc/main.go:8 +0x19\n",
    );
    let (raw, doc) = triage_separated_with_replay(
        go_panic,
        "ERROR runner ECONNREFUSED in src/worker.rs:81:7\n",
        ExitOutcome::ExitCode(2),
        LineMap::default(),
    )?;
    let frames = frames_of(&doc)?;
    assert!(
        frames
            .iter()
            .any(|f| f["code"] == "ECONNREFUSED" && f["file"] == "src/worker.rs" && f["line"] == 81 && f["col"] == 7),
        "{raw}"
    );
    assert!(
        frames
            .iter()
            .any(|f| f["code"] == "UNCLASSIFIED" && f["file"] == "src/billing.go" && f["line"] == 14),
        "{raw}"
    );

    // 2. Quantitative 60-trace adversarial oracle across all 6 multi-trace families.
    let mut exact_hits = 0usize;
    let mut total_cases = 0usize;
    let mut misattributions = 0usize;

    // 10 non-verbose Go + 10 parallel Go + 10 nested subtests = 30 Go traces.
    let mut go_nv = String::new();
    for i in 0..10usize {
        go_nv.push_str(&format!("--- FAIL: TestNV{i} (0.01s)\n    nv{i}_test.go:{}: mismatch\n", 10 + i));
    }
    let nv_doc = parse_json(&triage_transcript(&go_nv, ExitOutcome::ExitCode(1), None))?;
    for i in 0..10usize {
        total_cases += 1;
        let expected_f = format!("nv{i}_test.go");
        let expected_l = 10 + i;
        if frames_of(&nv_doc)?.iter().any(|f| f["code"] == "TEST_FAILED" && f["file"] == expected_f && f["line"] == expected_l) {
            exact_hits += 1;
        } else {
            misattributions += 1;
        }
    }

    let mut go_par = String::new();
    for i in 0..10usize {
        go_par.push_str(&format!("=== RUN   TestP{i}\n=== PAUSE TestP{i}\n"));
    }
    for i in 0..10usize {
        go_par.push_str(&format!("=== CONT  TestP{i}\n    p{i}_test.go:{}: mismatch\n", 30 + i));
    }
    for i in (0..10usize).rev() {
        go_par.push_str(&format!("--- FAIL: TestP{i} (0.01s)\n"));
    }
    let par_doc = parse_json(&triage_transcript(&go_par, ExitOutcome::ExitCode(1), None))?;
    for i in 0..10usize {
        total_cases += 1;
        let expected_f = format!("p{i}_test.go");
        let expected_l = 30 + i;
        if frames_of(&par_doc)?.iter().any(|f| f["code"] == "TEST_FAILED" && f["file"] == expected_f && f["line"] == expected_l) {
            exact_hits += 1;
        } else {
            misattributions += 1;
        }
    }

    // 10 Python complete + stdlib-tail + 10 interleaved incomplete/service = 20 traces.
    let mut py_batch = String::new();
    for i in 0..10usize {
        py_batch.push_str(&format!(
            "Traceback (most recent call last):\n  File \"src/b{i}.py\", line {}, in run\n    f()\n  File \"/usr/lib/python3.12/json/decoder.py\", line 337, in decode\n    raise ValueError(x)\nValueError: invalid literal for int() with base 10: 'PRIV_{i}'\n",
            40 + i
        ));
    }
    let py_raw = triage_transcript(&py_batch, ExitOutcome::ExitCode(1), None);
    let py_doc = parse_json(&py_raw)?;
    for i in 0..10usize {
        total_cases += 1;
        assert!(!py_raw.contains(&format!("PRIV_{i}")));
        let expected_f = format!("src/b{i}.py");
        let expected_l = 40 + i;
        if frames_of(&py_doc)?.iter().any(|f| f["code"] == "VALUE_ERROR" && f["file"] == expected_f && f["line"] == expected_l && f["excerpt"].is_null()) {
            exact_hits += 1;
        } else {
            misattributions += 1;
        }
    }

    let mut split_batch_ok = 0usize;
    for i in 0..10usize {
        total_cases += 1;
        let out = format!(
            "Traceback (most recent call last):\n  File \"src/billing_{i}.py\", line {}, in charge\n    post()\n",
            10 + i
        );
        let err = format!("08:32:4{} ERROR runner ECONNREFUSED in src/worker_{i}.rs:{}:7\n", i % 10, 80 + i);
        let (_, d) = triage_separated_with_replay(&out, &err, ExitOutcome::ExitCode(1), LineMap::default())?;
        let exp_f = format!("src/worker_{i}.rs");
        let exp_l = 80 + i;
        if frames_of(&d)?.iter().any(|f| f["code"] == "ECONNREFUSED" && f["file"] == exp_f && f["line"] == exp_l && f["col"] == 7) {
            exact_hits += 1;
            split_batch_ok += 1;
        } else {
            misattributions += 1;
        }
    }

    // 10 Pytest E-blocks with JSONDecodeError `line 1 column 1` + 10 non-pytest FAILED checks = 20 traces.
    let mut pyt_batch = String::new();
    for i in 0..10usize {
        pyt_batch.push_str(&format!(
            "E       json.decoder.JSONDecodeError: Expecting value: line 1 column 1 (char 0)\n\nsrc/m{i}.py:{}: JSONDecodeError\n",
            60 + i
        ));
    }
    let pyt_doc = parse_json(&triage_transcript(&pyt_batch, ExitOutcome::ExitCode(1), None))?;
    for i in 0..10usize {
        total_cases += 1;
        let exp_f = format!("src/m{i}.py");
        let exp_l = 60 + i;
        if frames_of(&pyt_doc)?.iter().any(|f| f["code"] == "JSON_PARSE" && f["file"] == exp_f && f["line"] == exp_l && f["count"] == 1) {
            exact_hits += 1;
        } else {
            misattributions += 1;
        }
    }

    for i in 0..10usize {
        total_cases += 1;
        let line = format!("FAILED schema migration {i}: checksum mismatch in journal {}\n", 140 + i);
        let d = parse_json(&triage_transcript(&line, ExitOutcome::ExitCode(1), None))?;
        let fs = frames_of(&d)?;
        if fs.len() == 1
            && fs[0]["code"] == "UNCLASSIFIED"
            && fs[0]["excerpt"].as_str().is_some_and(|e| e.contains("checksum mismatch"))
        {
            exact_hits += 1;
        } else {
            misattributions += 1;
        }
    }

    println!(
        "TRIAGE_ORACLE total={total_cases} exact={exact_hits} misattributions={misattributions} split_replay_ok={split_batch_ok}/10"
    );
    assert_eq!(total_cases, 60);
    assert_eq!(exact_hits, 60);
    assert_eq!(misattributions, 0);

    // 3. Measured information-theoretic limit counterexample:
    // On a single merged PTY (`Combined`) with NO stream separation and NO `Traceback` header,
    // an orphan indented Python `File` frame immediately followed by `SyntaxError` is bit-identical
    // to a genuine CPython headless SyntaxError — proving why preserving `stderr_start` is necessary.
    let unframed_same_stream = "  File \"src/stale.py\", line 14\n    def broken(:\n               ^\nSyntaxError: invalid syntax\n";
    let merged_doc = parse_json(&triage_transcript(unframed_same_stream, ExitOutcome::ExitCode(1), None))?;
    assert_eq!(frames_of(&merged_doc)?[0]["file"], "src/stale.py");
    let (_, sep_doc) = triage_separated_with_replay(
        "  File \"src/stale.py\", line 14\n    def broken(:\n               ^\n",
        "SyntaxError: invalid syntax\n",
        ExitOutcome::ExitCode(1),
        LineMap::default(),
    )?;
    assert!(
        frames_of(&sep_doc)?[0]["file"].is_null(),
        "with stream separation the same bytes are unambiguously isolated: {sep_doc}"
    );
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(64)))]

    #[test]
    fn separated_stream_stdout_never_contaminates_stderr_and_replays_identically(
        stdout_kind in 0u8..6,
        stderr_kind in 0u8..4,
        billing_line in 1usize..500,
        worker_line in 1usize..500,
        worker_col in 1usize..80,
        secret in "[A-Z]{4,8}_SECRET_[0-9]{3,6}",
        trailing_nl in any::<bool>(),
    ) {
        let nl = if trailing_nl { "\n" } else { "" };
        let stdout = match stdout_kind {
            0 => format!("Traceback (most recent call last):\n  File \"src/billing.py\", line {billing_line}, in charge\n    return post(){nl}"),
            1 => format!("  File \"src/billing.py\", line {billing_line}\n    bad({nl}"),
            2 => format!("=== RUN   TestBilling\n    billing_test.go:{billing_line}: boom{nl}"),
            3 => format!("goroutine 1 [running]:\nmain.f()\n\tsrc/billing.go:{billing_line} +0x1a{nl}"),
            4 => format!("thread 't' panicked at src/billing.rs:{billing_line}:2:{nl}"),
            _ => format!("E       assert x == '{secret}'{nl}"),
        };
        let stderr = match stderr_kind {
            0 => format!("ERROR runner ECONNREFUSED in src/worker.rs:{worker_line}:{worker_col}\n"),
            1 => "ERROR runner ECONNREFUSED\n".to_owned(),
            2 => "--- FAIL: TestWorker (0.01s)\n".to_owned(),
            _ => format!("ValueError: invalid literal for int() with base 10: '{secret}'\n"),
        };

        let (raw, doc) = triage_separated_with_replay(
            &stdout,
            &stderr,
            ExitOutcome::ExitCode(1),
            LineMap::default(),
        )
        .expect("separated triage");

        prop_assert!(!raw.contains(&secret), "leaked {} in {}", secret, raw);
        let frames = doc["frames"].as_array().expect("frames");
        match stderr_kind {
            0 => {
                let f = frames.iter().find(|f| f["code"] == "ECONNREFUSED").expect("ECONNREFUSED");
                prop_assert_eq!(f["file"].as_str(), Some("src/worker.rs"), "{}", raw);
                prop_assert_eq!(f["line"].as_u64(), u64::try_from(worker_line).ok(), "{}", raw);
                prop_assert_eq!(f["col"].as_u64(), u64::try_from(worker_col).ok(), "{}", raw);
            }
            1 => {
                let f = frames.iter().find(|f| f["code"] == "ECONNREFUSED").expect("ECONNREFUSED");
                prop_assert!(f["file"].is_null(), "stole stdout file: {}", raw);
                prop_assert!(f["line"].is_null(), "stole stdout line: {}", raw);
            }
            2 => {
                let f = frames.iter().find(|f| f["code"] == "TEST_FAILED").expect("TEST_FAILED");
                prop_assert!(f["file"].is_null(), "stole stdout file: {}", raw);
                prop_assert!(f["line"].is_null(), "stole stdout line: {}", raw);
            }
            _ => {
                let f = frames.iter().find(|f| f["code"] == "VALUE_ERROR").expect("VALUE_ERROR");
                prop_assert!(f["file"].is_null(), "stole stdout file: {}", raw);
                prop_assert!(f["excerpt"].is_null(), "attached exception text: {}", raw);
            }
        }
    }

    #[test]
    fn parallel_go_tests_preserve_exact_coordinates_under_arbitrary_completion_order(
        order in Just((0usize..10).collect::<Vec<_>>()).prop_shuffle(),
        finish_order in Just((0usize..10).collect::<Vec<_>>()).prop_shuffle(),
        non_verbose in any::<bool>(),
    ) {
        let mut log = String::new();
        if non_verbose {
            for &i in &order {
                log.push_str(&format!(
                    "--- FAIL: TestG{i} (0.01s)\n    g{i}_test.go:{}: fail {i}\n",
                    10 + i * 5
                ));
            }
        } else {
            for i in 0..10usize {
                log.push_str(&format!("=== RUN   TestG{i}\n=== PAUSE TestG{i}\n"));
            }
            for &i in &order {
                log.push_str(&format!(
                    "=== CONT  TestG{i}\n    g{i}_test.go:{}: fail {i}\n",
                    10 + i * 5
                ));
            }
            for &i in &finish_order {
                log.push_str(&format!("--- FAIL: TestG{i} (0.01s)\n"));
            }
        }
        let doc: Value = serde_json::from_str(&triage_transcript(&log, ExitOutcome::ExitCode(1), None))
            .expect("json");
        let frames = doc["frames"].as_array().expect("frames");
        for i in 0..10usize {
            let expected_file = format!("g{i}_test.go");
            let expected_line = u64::try_from(10 + i * 5).ok();
            prop_assert!(
                frames.iter().any(|f| {
                    f["code"] == "TEST_FAILED"
                        && f["file"].as_str() == Some(expected_file.as_str())
                        && f["line"].as_u64() == expected_line
                }),
                "missing {}:{:?} in {}",
                expected_file,
                expected_line,
                doc
            );
        }
    }
}
