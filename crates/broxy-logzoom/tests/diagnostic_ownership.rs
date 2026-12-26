//! Regression, adversarial family, empirical oracle, and property tests for cross-language
//! diagnostic block ownership:
//! - Review #4: Coded Python/pytest/JS exceptions never trigger Rust assert/rustc excerpts or leak
//!   private exception messages in triage or replay (including indented lines after `RustcNote`,
//!   `Traceback`, and stacktrace continuations), while Rust assert left/right & rustc notes survive.
//! - Review #5: Strict pytest footer validation enforces both syntax and source-exception
//!   compatibility (`E   assert` vs `ValueError`), preserves independent errors, marks honest
//!   incompleteness, and replays identically.
//! - Review #6: Go test owner tracking supports Go `testing.rewrite` subnames (colons, `#00`,
//!   punctuation, unicode), resets unknown control owners fail-closed in Triage and >16 KiB Agent
//!   Digest, obeys stream/gap/package seams, and documents the `floor` boundary limit.

use broxy_logzoom::{
    DigestConfig, ExitOutcome, LogStore, RedactedTranscript, ReportMode, TranscriptCapture,
    build_digest, domain::window::LineMap, triage_transcript,
};
use broxy_vault::{RefHandle, RefKind};
use proptest::prelude::*;
use serde_json::Value;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

const AGENT_BUDGET: usize = 16 * 1024;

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

fn triage_combined_with_replay(raw: &str, outcome: ExitOutcome) -> Result<(String, Value)> {
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, "0123456789abcdef", b"log")?;
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(raw.to_owned()),
        outcome,
        truncated: false,
    };
    let live = tx.report(
        LineMap::default(),
        Some((&mut store, handle.clone(), 1)),
        ReportMode::Triage,
    );
    let replay = store.triage_at(handle.as_str(), 2)?;
    assert_eq!(
        live, replay,
        "live triage and LogStore::triage_at replay diverged!\nlive:   {live}\nreplay: {replay}"
    );
    let doc = parse_json(&live)?;
    Ok((live, doc))
}

fn triage_separated_with_replay(
    stdout: &str,
    stderr: &str,
    outcome: ExitOutcome,
) -> Result<(String, Value)> {
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, "fedcba9876543210", b"log")?;
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Separated {
            stdout: stdout.to_owned(),
            stderr: stderr.to_owned(),
        },
        outcome,
        truncated: false,
    };
    let live = tx.report(
        LineMap::default(),
        Some((&mut store, handle.clone(), 1)),
        ReportMode::Triage,
    );
    let replay = store.triage_at(handle.as_str(), 2)?;
    assert_eq!(
        live, replay,
        "separated live triage and replay diverged!\nlive:   {live}\nreplay: {replay}"
    );
    let doc = parse_json(&live)?;
    Ok((live, doc))
}

fn unfoldable_filler(count: usize) -> String {
    let mut out = String::with_capacity(count * 72);
    for i in 1..=count {
        out.push_str(&format!(
            "artifact step_{i:04} module_alpha_{:03} bytes={} checksum_ok\n",
            i % 97,
            1024 + i * 17
        ));
    }
    out
}

fn errors_section(digest: &str) -> Result<&str> {
    let (_, after) = digest
        .split_once("[ERRORS]\n")
        .ok_or_else(|| format!("missing [ERRORS] section in:\n{digest}"))?;
    Ok(after.split("\n[").next().unwrap_or(after))
}

fn run_agent_digest(capture: TranscriptCapture, map: LineMap) -> Result<String> {
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, "1122334455667788", b"log")?;
    let tx = RedactedTranscript {
        capture,
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let out = tx.report(map, Some((&mut store, handle, 1)), ReportMode::Agent);
    assert!(
        out.len() <= AGENT_BUDGET,
        "Agent digest exceeded 16 KiB: {}",
        out.len()
    );
    Ok(out)
}

#[test]
fn review4_coded_foreign_exceptions_never_trigger_rust_excerpt_or_leak_in_triage_and_replay()
-> Result {
    // 1. Exact Astra review #4 counterexample in live triage AND replay.
    let exact = "FAILED tests/a.py::test_x - AssertionError: assertion failed 'PRIVATE_42'\n";
    let (raw, doc) = triage_combined_with_replay(exact, ExitOutcome::ExitCode(1))?;
    assert!(!raw.contains("PRIVATE_42"), "leaked PRIVATE_42: {raw}");
    let frames = frames_of(&doc)?;
    assert_eq!(doc["unclassified_errors"], 0, "{raw}");
    assert!(
        frames.iter().any(|f| {
            f["code"] == "TEST_FAILED" && f["file"] == "tests/a.py" && f["excerpt"].is_null()
        }),
        "missing clean TEST_FAILED frame: {raw}"
    );
    assert!(
        frames.iter().any(|f| {
            f["code"] == "ASSERTION_FAILED" && f["file"] == "tests/a.py" && f["excerpt"].is_null()
        }),
        "missing clean ASSERTION_FAILED frame: {raw}"
    );

    // 2. Entire family of Python/pytest/JS/Node coded exceptions carrying Rust-like substrings
    // (`assertion failed`, `assertion \``, `error[E0308]`) and/or adjacent `left:`/`right:` traps.
    let foreign_cases = [
        (
            "FAILED tests/a.py::test_x - AssertionError: assertion failed 'PRIVATE_42'\n  left: 1\n right: 2\n",
            "PRIVATE_42",
            "ASSERTION_FAILED",
        ),
        (
            "FAILED tests/a.py::test_x - ValueError: assertion failed 'PRIVATE_43'\n",
            "PRIVATE_43",
            "VALUE_ERROR",
        ),
        (
            "FAILED tests/a.py::test_x - ValueError: error[E0308] 'PRIVATE_44'\n",
            "PRIVATE_44",
            "VALUE_ERROR",
        ),
        (
            "tests/a.py::test_x FAILED [100%] - AssertionError: assertion failed 'PRIVATE_45'\n",
            "PRIVATE_45",
            "TEST_FAILED",
        ),
        (
            "tests/a.py:12: AssertionError: assertion failed 'PRIVATE_46'\n",
            "PRIVATE_46",
            "ASSERTION_FAILED",
        ),
        (
            "AssertionError: assertion failed 'PRIVATE_47'\n  left: 1\n right: 2\n",
            "PRIVATE_47",
            "ASSERTION_FAILED",
        ),
        (
            "AssertionError [ERR_ASSERTION]: assertion failed 'PRIVATE_48'\n",
            "PRIVATE_48",
            "ASSERTION_FAILED",
        ),
        (
            "AssertionError [ERR_ASSERTION]: assertion failed 'PRIVATE_49'\n  left: 1\n right: 2\n",
            "PRIVATE_49",
            "ASSERTION_FAILED",
        ),
        (
            "Uncaught AssertionError: assertion failed 'PRIVATE_50'\n",
            "PRIVATE_50",
            "ASSERTION_FAILED",
        ),
        (
            "TypeError: assertion failed 'PRIVATE_51'\n",
            "PRIVATE_51",
            "TYPE_ERROR",
        ),
        (
            "TypeError [ERR_INVALID_ARG_TYPE]: assertion failed 'PRIVATE_52'\n",
            "PRIVATE_52",
            "TYPE_ERROR",
        ),
        (
            "Error: assertion failed 'PRIVATE_53'\n",
            "PRIVATE_53",
            "ASSERTION_FAILED",
        ),
        (
            "  × auth › login - AssertionError: assertion failed 'PRIVATE_54'\n",
            "PRIVATE_54",
            "ASSERTION_FAILED",
        ),
        (
            "  ● auth › login - AssertionError: assertion failed 'PRIVATE_55'\n",
            "PRIVATE_55",
            "ASSERTION_FAILED",
        ),
        (
            "FAIL tests/auth.test.ts - AssertionError: assertion failed 'PRIVATE_56'\n",
            "PRIVATE_56",
            "ASSERTION_FAILED",
        ),
        (
            "expect(received).toBe(expected) // assertion failed 'PRIVATE_57'\n",
            "PRIVATE_57",
            "ASSERTION_FAILED",
        ),
        (
            "ValueError: error[E0308] 'PRIVATE_58'\n",
            "PRIVATE_58",
            "VALUE_ERROR",
        ),
        (
            "AssertionError [ERR_ASSERTION]: error[E0308] 'PRIVATE_59'\n",
            "PRIVATE_59",
            "ASSERTION_FAILED",
        ),
        (
            "tests/a.py:12: ValueError: error[E0308] 'PRIVATE_60'\n",
            "PRIVATE_60",
            "VALUE_ERROR",
        ),
    ];

    for (input, secret, expected_code) in foreign_cases {
        let (out, d) = triage_combined_with_replay(input, ExitOutcome::ExitCode(1))?;
        assert!(!out.contains(secret), "leaked {secret} on {input:?}: {out}");
        let fs = frames_of(&d)?;
        assert!(
            fs.iter()
                .any(|f| f["code"] == expected_code && f["excerpt"].is_null()),
            "expected coded frame {expected_code} without excerpt on {input:?}: {out}"
        );
        assert!(
            !fs.iter().any(|f| f["code"] == "E0308"),
            "spurious rustc E0308 on foreign coded line {input:?}: {out}"
        );
    }

    // 3. Incomplete Rust panic header followed immediately by foreign coded pytest failure must
    // NOT attach the foreign line as a Rust assert excerpt or leak its secret.
    let cross_panic = concat!(
        "thread 'worker' panicked at src/worker.rs:19:4:\n",
        "FAILED tests/a.py::test_x - AssertionError: assertion failed 'PRIVATE_61'\n",
    );
    let (cp_raw, cp_doc) = triage_combined_with_replay(cross_panic, ExitOutcome::ExitCode(1))?;
    assert!(!cp_raw.contains("PRIVATE_61"), "leaked across panic header: {cp_raw}");
    assert_eq!(cp_doc["drill_needed"], true, "incomplete panic header must flag drill_needed: {cp_raw}");

    // 4. Positive controls: real Rust assert left/right, legacy panic, quoted rustc, and rustc
    // diagnostics retain full coordinates and scrubbed excerpts in live triage AND replay.
    let rust_modern = concat!(
        "thread 'tests::calc' panicked at crates/calc/src/lib.rs:42:9:\n",
        "assertion `left == right` failed: balance drift\n",
        "  left: 10\n",
        " right: 20\n",
    );
    let (rm_raw, rm_doc) = triage_combined_with_replay(rust_modern, ExitOutcome::ExitCode(101))?;
    let rm_frame = &frames_of(&rm_doc)?[0];
    assert_eq!(rm_frame["code"], "ASSERTION_FAILED", "{rm_raw}");
    assert_eq!(rm_frame["file"], "crates/calc/src/lib.rs", "{rm_raw}");
    assert_eq!(rm_frame["line"], 42, "{rm_raw}");
    assert_eq!(rm_frame["col"], 9, "{rm_raw}");
    assert!(
        rm_frame["excerpt"]
            .as_str()
            .is_some_and(|e| e.contains("left: 10") && e.contains("right: 20")),
        "lost Rust left/right: {rm_raw}"
    );
    assert_eq!(rm_doc["drill_needed"], false, "{rm_raw}");

    let rust_legacy = concat!(
        "thread 'main' panicked at 'assertion failed: `(left == right)`\n",
        "  left: `42`,\n",
        " right: `99`', src/legacy.rs:12:7\n",
    );
    let (rl_raw, rl_doc) = triage_combined_with_replay(rust_legacy, ExitOutcome::ExitCode(101))?;
    let rl_frame = &frames_of(&rl_doc)?[0];
    assert_eq!(rl_frame["file"], "src/legacy.rs", "{rl_raw}");
    assert_eq!(rl_frame["line"], 12, "{rl_raw}");
    assert_eq!(rl_frame["col"], 7, "{rl_raw}");
    assert!(
        rl_frame["excerpt"]
            .as_str()
            .is_some_and(|e| e.contains("42") && e.contains("99")),
        "lost legacy Rust left/right: {rl_raw}"
    );

    let rust_quoted_rustc = concat!(
        "assertion `left == right` failed: expected error[E0308]\n",
        "  left: 42\n",
        " right: 99\n",
    );
    let (rq_raw, rq_doc) =
        triage_combined_with_replay(rust_quoted_rustc, ExitOutcome::ExitCode(101))?;
    let rq_assert = frames_of(&rq_doc)?
        .iter()
        .find(|f| f["code"] == "ASSERTION_FAILED")
        .ok_or_else(|| format!("missing ASSERTION_FAILED: {rq_raw}"))?;
    assert!(
        rq_assert["excerpt"]
            .as_str()
            .is_some_and(|e| e.contains("left: 42") && e.contains("right: 99")),
        "assert quoting rustc lost left/right: {rq_raw}"
    );

    let rust_loc_assert = "src/calc.rs:15:3: assertion failed\n  left: 7\n right: 8\n";
    let (rla_raw, rla_doc) =
        triage_combined_with_replay(rust_loc_assert, ExitOutcome::ExitCode(101))?;
    let rla_f = &frames_of(&rla_doc)?[0];
    assert_eq!(rla_f["file"], "src/calc.rs", "{rla_raw}");
    assert_eq!(rla_f["line"], 15, "{rla_raw}");
    assert_eq!(rla_f["col"], 3, "{rla_raw}");
    assert!(
        rla_f["excerpt"]
            .as_str()
            .is_some_and(|e| e.contains("left: 7") && e.contains("right: 8")),
        "{rla_raw}"
    );
    Ok(())
}

#[test]
fn review4_indented_continuation_boundaries_block_leak_and_preserve_following_diagnostics() -> Result
{
    // 1. Exact Astra finding (4) on 3037dda in live triage, replay, and digest.
    let exact = concat!(
        "error[E0308]: mismatch\n",
        "  = note: x\n",
        "  FAILED tests/a.py::test_x - AssertionError: assertion failed 'PRIVATE_42'\n",
    );
    let (raw, doc) = triage_combined_with_replay(exact, ExitOutcome::ExitCode(1))?;
    assert!(!raw.contains("PRIVATE_42"), "leaked PRIVATE_42 via RustcNote: {raw}");
    let frames = frames_of(&doc)?;
    assert_eq!(doc["error_lines"], 2, "pytest failure was swallowed: {raw}");
    assert_eq!(doc["unclassified_errors"], 0, "{raw}");
    let e0308 = frames
        .iter()
        .find(|f| f["code"] == "E0308")
        .ok_or_else(|| format!("missing E0308: {raw}"))?;
    assert!(
        e0308["excerpt"]
            .as_str()
            .is_some_and(|e| e.contains("mismatch") && e.contains("note: x") && !e.contains("FAILED")),
        "E0308 excerpt absorbed pytest line: {raw}"
    );
    assert!(
        frames.iter().any(|f| {
            f["code"] == "TEST_FAILED" && f["file"] == "tests/a.py" && f["excerpt"].is_null()
        }),
        "missing pytest TEST_FAILED frame: {raw}"
    );
    assert!(
        frames.iter().any(|f| {
            f["code"] == "ASSERTION_FAILED" && f["file"] == "tests/a.py" && f["excerpt"].is_null()
        }),
        "missing pytest ASSERTION_FAILED frame: {raw}"
    );
    let exact_digest = build_digest(exact, "", &DigestConfig::default());
    assert_eq!(
        exact_digest.unique_errors, 2,
        "digest merged indented pytest into RustcNote:\n{}",
        exact_digest.digest
    );

    // 2. Family of indented diagnostic/foreign/peer lines after `= note:` / `note:` at any indent.
    for (tail_line, secret, expected_code) in [
        (
            "              FAILED tests/a.py::test_x - AssertionError: assertion failed 'PRIV_4A'",
            "PRIV_4A",
            Some("TEST_FAILED"),
        ),
        (
            "\tFAILED tests/a.py::test_x - AssertionError: assertion failed 'PRIV_4B'",
            "PRIV_4B",
            Some("TEST_FAILED"),
        ),
        (
            "    E   assert token == 'PRIV_4C'",
            "PRIV_4C",
            Some("ASSERTION_FAILED"),
        ),
        (
            "    ValueError: bad token 'PRIV_4D'",
            "PRIV_4D",
            Some("VALUE_ERROR"),
        ),
        (
            "    AssertionError [ERR_ASSERTION]: 'PRIV_4E'",
            "PRIV_4E",
            Some("ASSERTION_FAILED"),
        ),
        (
            "    --- FAIL: TestA/case:1 (0.01s)",
            "PRIV_4F",
            Some("TEST_FAILED"),
        ),
        (
            "    connection refused to 'PRIV_4G'",
            "PRIV_4G",
            Some("ECONNREFUSED"),
        ),
        (
            "    found `MyError` - AssertionError: assertion failed 'PRIV_4H'",
            "PRIV_4H",
            Some("ASSERTION_FAILED"),
        ),
        (
            "    child_test.go:7: setup 'PRIV_4I'",
            "PRIV_4I",
            None,
        ),
        (
            "  peer_non_error_output 'PRIV_4J'",
            "PRIV_4J",
            None,
        ),
    ] {
        let log = format!("error[E0308]: mismatch\n  = note: x\n{tail_line}\n");
        let (out, d) = triage_combined_with_replay(&log, ExitOutcome::ExitCode(1))?;
        assert!(!out.contains(secret), "leaked {secret} on {tail_line:?}: {out}");
        let fs = frames_of(&d)?;
        let rc = fs
            .iter()
            .find(|f| f["code"] == "E0308")
            .ok_or_else(|| format!("missing E0308 on {tail_line:?}: {out}"))?;
        assert!(
            rc["excerpt"].as_str().is_none_or(|e| !e.contains(secret)),
            "rustc excerpt leaked {secret}: {out}"
        );
        if let Some(code) = expected_code {
            assert!(
                fs.iter().any(|f| f["code"] == code && f["excerpt"].is_null()),
                "following error {code} lost or leaked on {tail_line:?}: {out}"
            );
        } else {
            assert_eq!(
                d["drill_needed"], false,
                "early peer-indent stop should not fake MAX_BLOCK_SCAN overflow: {out}"
            );
        }
    }

    // A negated component of a metric name must not suppress another real error.
    let metric = "INFO non_error_events=9\nINFO peer_non_error_output=2 ERROR failed\n";
    let (_, metric_doc) = triage_combined_with_replay(metric, ExitOutcome::ExitCode(1))?;
    assert_eq!(metric_doc["error_lines"], 1);

    // 3. Indented foreign block inside an incomplete Python Traceback stops the traceback cleanly
    // instead of swallowing the following pytest failure or leaking its secret.
    let tb_cross = concat!(
        "Traceback (most recent call last):\n",
        "  File \"src/app.py\", line 10, in run\n",
        "    compute()\n",
        "  FAILED tests/a.py::test_x - AssertionError: assertion failed 'PRIVATE_TB_42'\n",
    );
    let (tb_raw, tb_doc) = triage_combined_with_replay(tb_cross, ExitOutcome::ExitCode(1))?;
    assert!(!tb_raw.contains("PRIVATE_TB_42"), "leaked via Traceback: {tb_raw}");
    assert_eq!(tb_doc["drill_needed"], true, "incomplete traceback must flag drill_needed: {tb_raw}");
    assert!(
        frames_of(&tb_doc)?
            .iter()
            .any(|f| f["code"] == "TEST_FAILED" && f["file"] == "tests/a.py"),
        "Traceback swallowed indented pytest failure: {tb_raw}"
    );
    let tb_digest = build_digest(tb_cross, "", &DigestConfig::default());
    assert_eq!(
        tb_digest.unique_errors, 2,
        "digest merged indented pytest into Traceback:\n{}",
        tb_digest.digest
    );

    // 4. Positive controls: real multi-line rustc notes (even with backticked `*Error` types!)
    // and Python tracebacks containing `test = ...` / `error[0] = 1` survive intact.
    let rustc_notes = concat!(
        "error[E0308]: mismatched types\n",
        "  --> crates/app/src/lib.rs:42:13\n",
        "   = note: expected enum `Result<Config, ParseError>`\n",
        "              found enum `Result<&str, ParseError>`\n",
        "              `MyError: Clone`\n",
    );
    let (rn_raw, rn_doc) = triage_combined_with_replay(rustc_notes, ExitOutcome::ExitCode(101))?;
    assert_eq!(rn_doc["unique_frames"], 1, "{rn_raw}");
    assert_eq!(rn_doc["drill_needed"], false, "{rn_raw}");
    let rn_ex = frames_of(&rn_doc)?[0]["excerpt"]
        .as_str()
        .ok_or_else(|| format!("missing rustc excerpt: {rn_raw}"))?;
    assert!(
        rn_ex.contains("found enum `Result<&str, ParseError>`"),
        "lost valid rustc type continuation: {rn_raw}"
    );
    let rn_digest = build_digest(rustc_notes, "", &DigestConfig::default());
    assert_eq!(rn_digest.unique_errors, 1, "{}", rn_digest.digest);

    let py_code_lines = concat!(
        "Traceback (most recent call last):\n",
        "  File \"src/app.py\", line 14, in run\n",
        "    test = compute()\n",
        "    error[0] = test\n",
        "ValueError: invalid rate\n",
    );
    let (pc_raw, pc_doc) = triage_combined_with_replay(py_code_lines, ExitOutcome::ExitCode(1))?;
    assert_eq!(pc_doc["unique_frames"], 1, "{pc_raw}");
    assert_eq!(pc_doc["drill_needed"], false, "{pc_raw}");
    assert_eq!(frames_of(&pc_doc)?[0]["code"], "VALUE_ERROR", "{pc_raw}");
    assert_eq!(frames_of(&pc_doc)?[0]["file"], "src/app.py", "{pc_raw}");
    assert_eq!(frames_of(&pc_doc)?[0]["line"], 14, "{pc_raw}");
    Ok(())
}

#[test]
fn review5_pytest_footer_validation_preserves_independent_errors_incompleteness_and_replay() -> Result
{
    // 1. Exact Astra review #5 counterexample (adjacent AND blank-line separated).
    for input in [
        "E   assert 1 == 2\nsrc/other.py:7: error: missing return\n",
        "E   assert 1 == 2\n\nsrc/other.py:7: error: missing return\n",
        "E   assert 1 == 2\nE   +  where 2 = compute()\nsrc/other.py:7: error: missing return\n",
    ] {
        let (raw, doc) = triage_combined_with_replay(input, ExitOutcome::ExitCode(1))?;
        let frames = frames_of(&doc)?;
        assert_eq!(doc["error_lines"], 2, "expected 2 independent error lines: {raw}");
        assert_eq!(doc["unique_frames"], 2, "expected 2 independent frames: {raw}");
        assert_eq!(doc["unclassified_errors"], 1, "{raw}");
        assert_eq!(
            doc["drill_needed"], true,
            "footerless pytest E-block must mark drill_needed=true: {raw}"
        );
        let assert_f = frames
            .iter()
            .find(|f| f["code"] == "ASSERTION_FAILED")
            .ok_or_else(|| format!("missing ASSERTION_FAILED: {raw}"))?;
        assert!(
            assert_f["file"].is_null() && assert_f["line"].is_null(),
            "pytest E-block stole foreign mypy coordinates: {raw}"
        );
        let mypy_f = frames
            .iter()
            .find(|f| f["code"] == "UNCLASSIFIED")
            .ok_or_else(|| format!("second error was swallowed: {raw}"))?;
        assert_eq!(mypy_f["file"], "src/other.py", "{raw}");
        assert_eq!(mypy_f["line"], 7, "{raw}");
        assert!(
            mypy_f["excerpt"]
                .as_str()
                .is_some_and(|e| e.contains("missing return")),
            "lost second error cause: {raw}"
        );

        // Digest must also keep them as 2 distinct ErrorBlocks (never merge into one block).
        let digest = build_digest(input, "", &DigestConfig::default());
        assert_eq!(
            digest.unique_errors, 2,
            "digest merged foreign mypy line into pytest block:\n{}",
            digest.digest
        );
    }

    // 2. Family of non-pytest `.py:<line>: ...` tails that MUST NOT be accepted as pytest footers.
    for (tail_line, expect_second_error) in [
        ("src/other.py:7:12: error: incompatible return value type", true),
        ("src/other.py:7: ERROR connection refused", true),
        ("src/other.py:7: warning: unused coroutine", false),
        ("src/other.py:7: F401 unused import", false),
        ("src/other.py:7: in test_helper", false),
        ("src/other.py:0: AssertionError", true),
        ("src/other.py:7: Failed to open config", true),
    ] {
        let log = format!("E   assert 1 == 2\n{tail_line}\n");
        let (raw, doc) = triage_combined_with_replay(&log, ExitOutcome::ExitCode(1))?;
        assert_eq!(
            doc["drill_needed"], true,
            "tail {tail_line:?} falsely completed pytest block: {raw}"
        );
        let assert_f = frames_of(&doc)?
            .iter()
            .find(|f| f["code"] == "ASSERTION_FAILED")
            .ok_or_else(|| format!("missing ASSERTION_FAILED for {tail_line:?}: {raw}"))?;
        assert!(
            assert_f["file"].is_null() && assert_f["line"].is_null(),
            "tail {tail_line:?} poisoned ASSERTION_FAILED coords: {raw}"
        );
        if expect_second_error {
            assert!(
                doc["error_lines"].as_u64().unwrap_or(0) >= 2,
                "second error lost for {tail_line:?}: {raw}"
            );
        }
    }

    // 3. Separate coded exception line with `: <msg>` tail (`src/other.py:7: ValueError: 'PRIVATE_77'`)
    // must NOT be hijacked as a pytest footer and must NOT leak its private constant.
    let sep_exc = "E   assert 1 == 2\nsrc/other.py:7: ValueError: bad token 'PRIVATE_77'\n";
    let (se_raw, se_doc) = triage_combined_with_replay(sep_exc, ExitOutcome::ExitCode(1))?;
    assert!(!se_raw.contains("PRIVATE_77"), "leaked PRIVATE_77: {se_raw}");
    assert_eq!(se_doc["drill_needed"], true, "{se_raw}");
    let se_frames = frames_of(&se_doc)?;
    assert!(
        se_frames
            .iter()
            .any(|f| f["code"] == "ASSERTION_FAILED" && f["file"].is_null()),
        "{se_raw}"
    );
    assert!(
        se_frames.iter().any(|f| {
            f["code"] == "VALUE_ERROR"
                && f["file"] == "src/other.py"
                && f["line"] == 7
                && f["excerpt"].is_null()
        }),
        "{se_raw}"
    );

    // 4. Truncated `E   assert 1 == 2` at EOF or stream seam marks honest incompleteness.
    let (eof_raw, eof_doc) =
        triage_combined_with_replay("E   assert 1 == 2\n", ExitOutcome::ExitCode(1))?;
    assert_eq!(eof_doc["drill_needed"], true, "{eof_raw}");
    let (seam_raw, seam_doc) = triage_separated_with_replay(
        "E   assert 1 == 2\n",
        "tests/test_x.py:12: AssertionError\n",
        ExitOutcome::ExitCode(1),
    )?;
    assert_eq!(seam_doc["drill_needed"], true, "{seam_raw}");

    // 5. Positive controls: genuine pytest `ReprFileLocation` footers keep exact coords & drill_needed=false.
    for (log, expected_code, expected_file, expected_line) in [
        (
            "E       assert -58 == 42\n\ntests/test_parser.py:12: AssertionError\n",
            "ASSERTION_FAILED",
            "tests/test_parser.py",
            12,
        ),
        (
            "E       json.decoder.JSONDecodeError: Expecting value: line 1 column 1 (char 0)\n\nsrc/app/parser.py:27: JSONDecodeError\n",
            "JSON_PARSE",
            "src/app/parser.py",
            27,
        ),
        (
            "E       Failed: timeout expired\n\ntests/test_wait.py:9: Failed\n",
            "ETIMEDOUT",
            "tests/test_wait.py",
            9,
        ),
        (
            "E       sqlalchemy.exc.OperationalError: deadlock\n\nsrc/db/repo.py:44: sqlalchemy.exc.OperationalError\n",
            "UNCLASSIFIED",
            "src/db/repo.py",
            44,
        ),
    ] {
        let (ok_raw, ok_doc) = triage_combined_with_replay(log, ExitOutcome::ExitCode(1))?;
        let ok_frames = frames_of(&ok_doc)?;
        assert_eq!(ok_frames.len(), 1, "footer should stay single block: {ok_raw}");
        assert_eq!(ok_frames[0]["code"], expected_code, "{ok_raw}");
        assert_eq!(ok_frames[0]["file"], expected_file, "{ok_raw}");
        assert_eq!(ok_frames[0]["line"], expected_line, "{ok_raw}");
        assert_eq!(ok_doc["drill_needed"], false, "{ok_raw}");
    }

    // 6. Exact Astra finding (5) on 3037dda + incompatible footer family:
    // `E   assert 1 == 2` + `src/other.py:7: ValueError` MUST NOT merge, steal coords, or claim
    // `drill_needed=false` (adjacent, blank-separated, or multi-line).
    for mismatched in [
        "E   assert 1 == 2\nsrc/other.py:7: ValueError\n",
        "E   assert 1 == 2\n\nsrc/other.py:7: ValueError\n",
        "E   assert 1 == 2\nE   +  where 2 = compute()\nsrc/other.py:7: ValueError\n",
        "E   assert x == 'PRIVATE_88'\nsrc/other.py:7: ValueError\n",
    ] {
        let (m_raw, m_doc) = triage_combined_with_replay(mismatched, ExitOutcome::ExitCode(1))?;
        assert!(!m_raw.contains("PRIVATE_88"), "leaked PRIVATE_88: {m_raw}");
        assert_eq!(m_doc["error_lines"], 2, "expected 2 separate errors: {m_raw}");
        assert_eq!(m_doc["unique_frames"], 2, "expected 2 separate frames: {m_raw}");
        assert_eq!(m_doc["drill_needed"], true, "mismatched footer faked completeness: {m_raw}");
        let m_frames = frames_of(&m_doc)?;
        assert!(
            m_frames
                .iter()
                .any(|f| f["code"] == "ASSERTION_FAILED" && f["file"].is_null() && f["line"].is_null()),
            "ASSERTION_FAILED stole ValueError coords: {m_raw}"
        );
        assert!(
            m_frames.iter().any(|f| {
                f["code"] == "VALUE_ERROR"
                    && f["file"] == "src/other.py"
                    && f["line"] == 7
                    && f["excerpt"].is_null()
            }),
            "independent ValueError lost coords: {m_raw}"
        );
    }

    for (mismatch_log, first_code, second_code) in [
        (
            "E   ValueError: bad input\nsrc/other.py:7: AssertionError\n",
            "VALUE_ERROR",
            "ASSERTION_FAILED",
        ),
        (
            "E   ValueError: bad input\nsrc/other.py:7: KeyError\n",
            "VALUE_ERROR",
            "KEY_ERROR",
        ),
        (
            "E   json.decoder.JSONDecodeError: bad\nsrc/other.py:7: ValueError\n",
            "JSON_PARSE",
            "VALUE_ERROR",
        ),
        (
            "E   AssertionError: got ValueError\nsrc/other.py:7: ValueError\n",
            "ASSERTION_FAILED",
            "VALUE_ERROR",
        ),
        (
            "E   ValueError: msg\nE   AssertionError: nested\nsrc/other.py:7: AssertionError\n",
            "VALUE_ERROR",
            "ASSERTION_FAILED",
        ),
        (
            "E   MyValueError: boom\nsrc/other.py:7: ValueError\n",
            "UNCLASSIFIED",
            "VALUE_ERROR",
        ),
        (
            "E   pkg_a.CustomError: boom\nsrc/other.py:7: pkg_b.CustomError\n",
            "UNCLASSIFIED",
            "UNCLASSIFIED",
        ),
    ] {
        let (ml_raw, ml_doc) =
            triage_combined_with_replay(mismatch_log, ExitOutcome::ExitCode(1))?;
        assert_eq!(ml_doc["drill_needed"], true, "{mismatch_log:?} -> {ml_raw}");
        let ml_frames = frames_of(&ml_doc)?;
        assert!(
            ml_frames
                .iter()
                .any(|f| f["code"] == first_code && f["file"].is_null()),
            "first error stole coords on {mismatch_log:?}: {ml_raw}"
        );
        assert!(
            ml_frames
                .iter()
                .any(|f| f["code"] == second_code && f["file"] == "src/other.py" && f["line"] == 7),
            "second error lost coords on {mismatch_log:?}: {ml_raw}"
        );
    }

    // 7. Additional positive pytest controls: multi-line AssertionError, SyntaxError, qualified outcome.
    for (log, expected_code, expected_file, expected_line) in [
        (
            "E       AssertionError: custom msg\nE       assert 1 == 2\n\ntests/test_a.py:15: AssertionError\n",
            "ASSERTION_FAILED",
            "tests/test_a.py",
            15,
        ),
        (
            "E         File \"src/bad.py\", line 10\nE           def broken(\nE                      ^\nE       SyntaxError: invalid syntax\n\nsrc/bad.py:10: SyntaxError\n",
            "SYNTAX_ERROR",
            "src/bad.py",
            10,
        ),
        (
            "E       _pytest.outcomes.Failed: timeout expired\n\ntests/test_wait.py:9: Failed\n",
            "ETIMEDOUT",
            "tests/test_wait.py",
            9,
        ),
    ] {
        let (pos_raw, pos_doc) = triage_combined_with_replay(log, ExitOutcome::ExitCode(1))?;
        let pos_frames = frames_of(&pos_doc)?;
        assert_eq!(pos_frames.len(), 1, "{pos_raw}");
        assert_eq!(pos_frames[0]["code"], expected_code, "{pos_raw}");
        assert_eq!(pos_frames[0]["file"], expected_file, "{pos_raw}");
        assert_eq!(pos_frames[0]["line"], expected_line, "{pos_raw}");
        assert_eq!(pos_doc["drill_needed"], false, "{pos_raw}");
    }
    Ok(())
}

#[test]
fn review6a_agent_digest_go_owner_matching_nested_parallel_seams_and_limit() -> Result {
    // 1. Exact Astra review #6a: >16 KiB unfoldable filler + TestA setup + --- FAIL: TestB.
    for trailing in [
        "",
        "FAIL\nFAIL\texample.org/ledger\t0.14s\nexit status 1\n",
    ] {
        let raw = format!(
            "{}=== RUN   TestA\n    a_test.go:7: setup note\n--- FAIL: TestB (0.01s)\n{trailing}",
            unfoldable_filler(320)
        );
        assert!(raw.len() > AGENT_BUDGET);
        let out = run_agent_digest(TranscriptCapture::Combined(raw), LineMap::default())?;
        let errs = errors_section(&out)?;
        assert!(errs.contains("--- FAIL: TestB (0.01s)"), "{errs}");
        assert!(
            !errs.contains("TestA") && !errs.contains("a_test.go:7") && !errs.contains("setup note"),
            "TestB causal block stole TestA context:\n{errs}"
        );
        if !trailing.is_empty() {
            assert!(
                !out.contains("a_test.go:7") && !out.contains("setup note"),
                "TestA context leaked into digest:\n{out}"
            );
        }
    }

    // 2. Adversarial long body (>600 indented lines of TestA before --- FAIL: TestB) must never
    // lose sight of `=== RUN   TestA` and fall back to orphan theft.
    let mut long_a = unfoldable_filler(320);
    long_a.push_str("=== RUN   TestA\n");
    for i in 1..=620usize {
        long_a.push_str(&format!("    a_test.go:{i}: verbose setup line {i}\n"));
    }
    long_a.push_str("--- FAIL: TestB (0.01s)\nFAIL\nFAIL\texample.org/pkg\t0.20s\nexit status 1\n");
    let long_out = run_agent_digest(TranscriptCapture::Combined(long_a), LineMap::default())?;
    let long_errs = errors_section(&long_out)?;
    assert!(long_errs.contains("--- FAIL: TestB (0.01s)"), "{long_errs}");
    assert!(
        !long_errs.contains("a_test.go:") && !long_errs.contains("TestA"),
        "long TestA body tricked orphan fallback into TestB:\n{long_errs}"
    );

    // 3. Original valid Go test context survives (>16 KiB Agent digest).
    let valid_go = format!(
        "{}=== RUN   TestLedgerBalance\n    ledger_test.go:42: expected balance 42, got -58\n--- FAIL: TestLedgerBalance (0.01s)\nFAIL\n",
        unfoldable_filler(320)
    );
    let valid_out = run_agent_digest(TranscriptCapture::Combined(valid_go), LineMap::default())?;
    let valid_errs = errors_section(&valid_out)?;
    assert!(valid_errs.contains("=== RUN   TestLedgerBalance"), "{valid_errs}");
    assert!(
        valid_errs.contains("ledger_test.go:42: expected balance 42, got -58"),
        "{valid_errs}"
    );
    assert!(valid_errs.contains("--- FAIL: TestLedgerBalance (0.01s)"), "{valid_errs}");

    // 4. Nested Go subtests:
    // (a) Child fails after parent logged setup -> child gets ONLY child context.
    let sub_child = format!(
        "{}=== RUN   TestParent\n    parent_test.go:5: parent setup\n=== RUN   TestParent/sub1\n    sub1_test.go:20: sub1 mismatch\n--- FAIL: TestParent/sub1 (0.01s)\nFAIL\nFAIL\texample.org/pkg\t0.1s\nexit status 1\n",
        unfoldable_filler(320)
    );
    let sc_out = run_agent_digest(TranscriptCapture::Combined(sub_child), LineMap::default())?;
    let sc_errs = errors_section(&sc_out)?;
    assert!(sc_errs.contains("=== RUN   TestParent/sub1"), "{sc_errs}");
    assert!(sc_errs.contains("sub1_test.go:20: sub1 mismatch"), "{sc_errs}");
    assert!(!sc_errs.contains("parent_test.go:5"), "child stole parent setup:\n{sc_errs}");

    // (b) Child runs & PASSES, then parent fails -> parent recovers its own line, NOT child's.
    let sub_parent = format!(
        "{}=== RUN   TestParent\n    parent_test.go:5: parent boom\n=== RUN   TestParent/ok_sub\n    ok_sub_test.go:11: fine\n--- PASS: TestParent/ok_sub (0.00s)\n--- FAIL: TestParent (0.02s)\nFAIL\nFAIL\texample.org/pkg\t0.1s\nexit status 1\n",
        unfoldable_filler(320)
    );
    let sp_out = run_agent_digest(TranscriptCapture::Combined(sub_parent), LineMap::default())?;
    let sp_errs = errors_section(&sp_out)?;
    assert!(sp_errs.contains("=== RUN   TestParent"), "{sp_errs}");
    assert!(sp_errs.contains("parent_test.go:5: parent boom"), "{sp_errs}");
    assert!(!sp_errs.contains("ok_sub_test.go:11"), "parent stole passed subtest:\n{sp_errs}");

    // (c) Non-verbose nested subtest forward body stays attached to subtest.
    let sub_nv = format!(
        "{}--- FAIL: TestParent (0.10s)\n    --- FAIL: TestParent/sub1 (0.01s)\n        sub1_test.go:20: sub1 boom\nFAIL\n",
        unfoldable_filler(320)
    );
    let snv_out = run_agent_digest(TranscriptCapture::Combined(sub_nv), LineMap::default())?;
    let snv_errs = errors_section(&snv_out)?;
    assert!(snv_errs.contains("--- FAIL: TestParent/sub1 (0.01s)"), "{snv_errs}");
    assert!(snv_errs.contains("sub1_test.go:20: sub1 boom"), "{snv_errs}");

    // 5. Parallel Go tests (`=== PAUSE` / `=== CONT` / `=== NAME`): interleaved TestA and TestB,
    // TestB fails -> TestB recovers its own context without stealing TestA's lines.
    for pass_a in [false, true] {
        let pass_line = if pass_a { "--- PASS: TestA (0.01s)\n" } else { "" };
        let par = format!(
            "{}=== RUN   TestA\n=== PAUSE TestA\n=== RUN   TestB\n=== PAUSE TestB\n=== CONT  TestB\n    b_test.go:9: b failed\n=== CONT  TestA\n    a_test.go:7: a note\n{pass_line}--- FAIL: TestB (0.02s)\nFAIL\nFAIL\texample.org/pkg\t0.1s\nexit status 1\n",
            unfoldable_filler(320)
        );
        let par_out = run_agent_digest(TranscriptCapture::Combined(par), LineMap::default())?;
        let par_errs = errors_section(&par_out)?;
        assert!(par_errs.contains("b_test.go:9: b failed"), "lost parallel owner B:\n{par_errs}");
        assert!(
            !par_errs.contains("a_test.go:7") && !par_errs.contains("TestA"),
            "parallel TestB stole TestA (pass_a={pass_a}):\n{par_errs}"
        );
    }

    // 6. Seam isolation: stdout/stderr seam, LineMap gap, package boundary, and goroutine stack.
    let stream_sep = run_agent_digest(
        TranscriptCapture::Separated {
            stdout: format!(
                "{}=== RUN   TestB\n    b_test.go:9: stdout only\n",
                unfoldable_filler(320)
            ),
            stderr: "--- FAIL: TestB (0.01s)\n".into(),
        },
        LineMap::default(),
    )?;
    let sep_errs = errors_section(&stream_sep)?;
    assert!(sep_errs.contains("--- FAIL: TestB (0.01s)"), "{sep_errs}");
    assert!(
        !sep_errs.contains("b_test.go:9: stdout only"),
        "crossed stdout->stderr seam:\n{sep_errs}"
    );

    let gapped_raw = format!(
        "{}=== RUN   TestB\n    b_test.go:9: before gap\n--- FAIL: TestB (0.01s)\nFAIL\n",
        unfoldable_filler(320)
    );
    let line_count = gapped_raw.lines().count();
    let gap_map = LineMap::new(vec![(323, 50)], line_count)?;
    let gap_out = run_agent_digest(TranscriptCapture::Combined(gapped_raw), gap_map)?;
    let gap_errs = errors_section(&gap_out)?;
    assert!(gap_out.contains("capture truncated"), "{gap_out}");
    assert!(
        !gap_errs.contains("b_test.go:9: before gap"),
        "crossed LineMap gap:\n{gap_errs}"
    );

    let pkg_boundary = format!(
        "{}=== RUN   TestB\n    old_pkg_test.go:9: old pkg\nPASS\nok\texample.org/pkg1\t0.01s\n--- FAIL: TestB (0.01s)\nFAIL\nFAIL\texample.org/pkg2\t0.1s\nexit status 1\n",
        unfoldable_filler(320)
    );
    let pkg_out = run_agent_digest(TranscriptCapture::Combined(pkg_boundary), LineMap::default())?;
    let pkg_errs = errors_section(&pkg_out)?;
    assert!(
        !pkg_errs.contains("old_pkg_test.go:9"),
        "crossed Go package boundary:\n{pkg_errs}"
    );

    let goroutine_orphan = format!(
        "{}goroutine 1 [running]:\nmain.charge()\n\tsrc/billing.go:14 +0x2a\n--- FAIL: TestB (0.01s)\nFAIL\nFAIL\texample.org/pkg\t0.1s\nexit status 1\n",
        unfoldable_filler(320)
    );
    let gor_out =
        run_agent_digest(TranscriptCapture::Combined(goroutine_orphan), LineMap::default())?;
    let gor_errs = errors_section(&gor_out)?;
    assert!(
        !gor_errs.contains("src/billing.go:14"),
        "stole goroutine stack frame:\n{gor_errs}"
    );

    // 7. Measured architectural limit witness: when two `--- FAIL:` lines appear back-to-back
    // after interleaved `=== CONT` logs, stateless `collect_preceding(..., floor)` cannot cross
    // `floor = last_end.max(stream_floor)` without risking stream-seam violations. It guarantees
    // zero cross-test theft in Digest, while `triage` (full-segment GoSegmentState) recovers both.
    let back_to_back = format!(
        "{}=== RUN   TestA\n=== PAUSE TestA\n=== RUN   TestB\n=== PAUSE TestB\n=== CONT  TestA\n    a_test.go:7: a boom\n=== CONT  TestB\n    b_test.go:9: b boom\n--- FAIL: TestA (0.01s)\n--- FAIL: TestB (0.02s)\nFAIL\nFAIL\texample.org/pkg\t0.1s\nexit status 1\n",
        unfoldable_filler(320)
    );
    let b2b_digest =
        run_agent_digest(TranscriptCapture::Combined(back_to_back.clone()), LineMap::default())?;
    let b2b_errs = errors_section(&b2b_digest)?;
    let (a_block, b_block) = b2b_errs
        .split_once("--- FAIL: TestB (0.02s)")
        .ok_or_else(|| format!("missing TestB block:\n{b2b_errs}"))?;
    assert!(a_block.contains("a_test.go:7: a boom"), "{a_block}");
    assert!(!a_block.contains("b_test.go:9"), "TestA stole TestB:\n{a_block}");
    assert!(!b_block.contains("a_test.go:7"), "TestB stole TestA:\n{b_block}");
    let b2b_triage = parse_json(&triage_transcript(
        &back_to_back,
        ExitOutcome::ExitCode(1),
        None,
    ))?;
    let b2b_frames = frames_of(&b2b_triage)?;
    assert!(
        b2b_frames
            .iter()
            .any(|f| f["code"] == "TEST_FAILED" && f["file"] == "a_test.go" && f["line"] == 7),
        "{b2b_triage}"
    );
    assert!(
        b2b_frames
            .iter()
            .any(|f| f["code"] == "TEST_FAILED" && f["file"] == "b_test.go" && f["line"] == 9),
        "{b2b_triage}"
    );
    Ok(())
}

#[test]
fn review6_go_subtest_colons_atypical_names_and_unknown_owner_reset_in_triage_and_digest() -> Result
{
    // 1. Exact Astra finding (6) on 3037dda in BOTH Triage (live + replay) AND >16 KiB Agent Digest.
    let exact_go = concat!(
        "=== RUN   TestA\n",
        "=== RUN   TestA/case:1\n",
        "    child_test.go:7: setup\n",
        "--- FAIL: TestA (0.01s)\n",
    );
    let (tr_raw, tr_doc) = triage_combined_with_replay(exact_go, ExitOutcome::ExitCode(1))?;
    let tr_frames = frames_of(&tr_doc)?;
    assert_eq!(tr_frames.len(), 1, "{tr_raw}");
    assert_eq!(tr_frames[0]["code"], "TEST_FAILED", "{tr_raw}");
    assert!(
        tr_frames[0]["file"].is_null() && tr_frames[0]["line"].is_null(),
        "TestA stole child_test.go:7 from TestA/case:1 in triage: {tr_raw}"
    );

    let digest_raw = format!(
        "{}{exact_go}FAIL\nFAIL\texample.org/pkg\t0.1s\nexit status 1\n",
        unfoldable_filler(320)
    );
    assert!(digest_raw.len() > AGENT_BUDGET);
    let dg_out = run_agent_digest(TranscriptCapture::Combined(digest_raw), LineMap::default())?;
    let dg_errs = errors_section(&dg_out)?;
    assert!(dg_errs.contains("--- FAIL: TestA (0.01s)"), "{dg_errs}");
    assert!(
        !dg_errs.contains("child_test.go:7") && !dg_errs.contains("TestA/case:1"),
        "TestA stole child_test.go:7 from TestA/case:1 in digest:\n{dg_errs}"
    );

    // 2. Atypical valid Go `testing.rewrite` subnames: parent never steals child, AND when child
    // fails it classifies as TEST_FAILED and recovers its own location in both Triage and Digest.
    for subname in [
        "TestA/case:1",
        "TestA/#00",
        "TestA/127.0.0.1:8080",
        "TestA/a:1/b=2[0]",
        "TestA/http-200+ok(v1.2)",
        "TestA/кейс:1",
    ] {
        let parent_fails = format!(
            "=== RUN   TestA\n    parent_test.go:5: parent boom\n=== RUN   {subname}\n    child_test.go:7: setup\n--- PASS: {subname} (0.00s)\n--- FAIL: TestA (0.01s)\n"
        );
        let (pf_raw, pf_doc) =
            triage_combined_with_replay(&parent_fails, ExitOutcome::ExitCode(1))?;
        let pf_f = &frames_of(&pf_doc)?[0];
        assert_eq!(pf_f["code"], "TEST_FAILED", "{subname} -> {pf_raw}");
        assert_eq!(pf_f["file"], "parent_test.go", "{subname} -> {pf_raw}");
        assert_eq!(pf_f["line"], 5, "{subname} -> {pf_raw}");

        let pf_digest = run_agent_digest(
            TranscriptCapture::Combined(format!(
                "{}{parent_fails}FAIL\nFAIL\texample.org/pkg\t0.1s\nexit status 1\n",
                unfoldable_filler(320)
            )),
            LineMap::default(),
        )?;
        let pf_errs = errors_section(&pf_digest)?;
        assert!(pf_errs.contains("parent_test.go:5: parent boom"), "{subname}:\n{pf_errs}");
        assert!(!pf_errs.contains("child_test.go:7"), "{subname} leaked into parent:\n{pf_errs}");

        let child_fails = format!(
            "=== RUN   TestA\n    parent_test.go:5: parent setup\n=== RUN   {subname}\n    child_test.go:7: child boom\n--- FAIL: {subname} (0.01s)\n"
        );
        let (cf_raw, cf_doc) =
            triage_combined_with_replay(&child_fails, ExitOutcome::ExitCode(1))?;
        let cf_f = &frames_of(&cf_doc)?[0];
        assert_eq!(cf_f["code"], "TEST_FAILED", "child {subname} missed TEST_FAILED: {cf_raw}");
        assert_eq!(cf_f["file"], "child_test.go", "child {subname} lost file: {cf_raw}");
        assert_eq!(cf_f["line"], 7, "child {subname} lost line: {cf_raw}");

        let cf_digest = run_agent_digest(
            TranscriptCapture::Combined(format!(
                "{}{child_fails}FAIL\nFAIL\texample.org/pkg\t0.1s\nexit status 1\n",
                unfoldable_filler(320)
            )),
            LineMap::default(),
        )?;
        let cf_errs = errors_section(&cf_digest)?;
        assert!(cf_errs.contains(&format!("--- FAIL: {subname} (0.01s)")), "{cf_errs}");
        assert!(cf_errs.contains("child_test.go:7: child boom"), "{subname}:\n{cf_errs}");
        assert!(!cf_errs.contains("parent_test.go:5"), "child {subname} stole parent:\n{cf_errs}");
    }

    // 3. Unknown / malformed Go control headers MUST reset active owner fail-closed in BOTH Triage
    // and >16 KiB Agent Digest so parent never steals lines logged under an unknown owner.
    for unknown_ctl in [
        "=== RUN   TestA/case with space",
        "=== RUN   TestA/",
        "=== RUN   123:bad",
        "=== RUN   ",
        "=== CONT  TestA/bad space",
        "--- PASS: TestA/bad space (0.00s)",
    ] {
        let log = format!(
            "=== RUN   TestA\n{unknown_ctl}\n    child_test.go:7: setup\n--- FAIL: TestA (0.01s)\n"
        );
        let (u_raw, u_doc) = triage_combined_with_replay(&log, ExitOutcome::ExitCode(1))?;
        let u_f = &frames_of(&u_doc)?[0];
        assert!(
            u_f["file"].is_null() && u_f["line"].is_null(),
            "unknown owner {unknown_ctl:?} let TestA steal child_test.go:7 in triage: {u_raw}"
        );

        let u_digest = run_agent_digest(
            TranscriptCapture::Combined(format!(
                "{}{log}FAIL\nFAIL\texample.org/pkg\t0.1s\nexit status 1\n",
                unfoldable_filler(320)
            )),
            LineMap::default(),
        )?;
        let u_errs = errors_section(&u_digest)?;
        assert!(
            !u_errs.contains("child_test.go:7"),
            "unknown owner {unknown_ctl:?} let TestA steal child_test.go:7 in digest:\n{u_errs}"
        );
    }

    // 4. Non-Go prose `--- FAIL:` lines still remain honest UNCLASSIFIED (never TEST_FAILED).
    for non_go in [
        "--- FAIL: schema:migration\n",
        "--- FAIL: src/other.py:7\n",
        "--- FAIL: TestA/case:1: extra prose\n",
    ] {
        let (ng_raw, ng_doc) = triage_combined_with_replay(non_go, ExitOutcome::ExitCode(1))?;
        assert!(
            !frames_of(&ng_doc)?.iter().any(|f| f["code"] == "TEST_FAILED"),
            "non-Go line misclassified as TEST_FAILED: {non_go:?} -> {ng_raw}"
        );
    }
    Ok(())
}

#[test]
fn astra_review1_case4_traceback_code_after_file_preserves_coords_and_stops_on_foreign_pytest()
-> Result {
    // 1. Exact Astra #1 case 4 + code-after-File variants (multi-frame, caret, indented, error arg).
    for tb in [
        "Traceback (most recent call last):\n  File \"src/a.py\", line 7, in f\n    expect(x)\nValueError: bad\n",
        "Traceback (most recent call last):\n  File \"src/a.py\", line 7, in f\n    expect(x)\n    ^^^^^^^^^\nValueError: bad\n",
        "Traceback (most recent call last):\n  File \"src/a.py\", line 7, in f\n    expect(error)\nValueError: bad\n",
        "Traceback (most recent call last):\n  File \"src/a.py\", line 7, in f\n    run()\n  File \"/usr/lib/python3.12/helper.py\", line 40, in run\n    expect(x)\nValueError: bad\n",
        "  Traceback (most recent call last):\n    File \"src/a.py\", line 7, in f\n      expect(x)\n  ValueError: bad\n",
    ] {
        let (raw, doc) = triage_combined_with_replay(tb, ExitOutcome::ExitCode(1))?;
        let frames = frames_of(&doc)?;
        assert_eq!(doc["unique_frames"], 1, "{tb:?} -> {raw}");
        assert_eq!(doc["unclassified_errors"], 0, "{tb:?} -> {raw}");
        assert_eq!(doc["drill_needed"], false, "{tb:?} -> {raw}");
        assert_eq!(frames[0]["code"], "VALUE_ERROR", "{tb:?} -> {raw}");
        assert_eq!(frames[0]["file"], "src/a.py", "{tb:?} -> {raw}");
        assert_eq!(frames[0]["line"], 7, "{tb:?} -> {raw}");

        let digest = build_digest(tb, "", &DigestConfig::default());
        assert_eq!(digest.unique_errors, 1, "digest split traceback on {tb:?}:\n{}", digest.digest);
        let errs = errors_section(&digest.digest)?;
        assert!(errs.contains("File \"src/a.py\", line 7, in f"), "{errs}");
        assert!(errs.contains("ValueError: bad"), "{errs}");

        let agent = run_agent_digest(
            TranscriptCapture::Combined(format!("{}{tb}", unfoldable_filler(320))),
            LineMap::default(),
        )?;
        let agent_errs = errors_section(&agent)?;
        assert!(agent_errs.contains("File \"src/a.py\", line 7, in f"), "{agent_errs}");
        assert!(agent_errs.contains("ValueError: bad"), "{agent_errs}");
    }

    // 2. Headless traceback with `    expect(x)` right after `File` still recovers coords.
    let headless = "  File \"src/a.py\", line 7, in f\n    expect(x)\nValueError: bad\n";
    let (h_raw, h_doc) = triage_combined_with_replay(headless, ExitOutcome::ExitCode(1))?;
    let h_frames = frames_of(&h_doc)?;
    assert_eq!(h_frames.len(), 1, "{h_raw}");
    assert_eq!(h_frames[0]["code"], "VALUE_ERROR", "{h_raw}");
    assert_eq!(h_frames[0]["file"], "src/a.py", "{h_raw}");
    assert_eq!(h_frames[0]["line"], 7, "{h_raw}");
    let h_digest = build_digest(headless, "", &DigestConfig::default());
    assert_eq!(h_digest.unique_errors, 1, "{}", h_digest.digest);
    assert!(errors_section(&h_digest.digest)?.contains("File \"src/a.py\", line 7, in f"));

    // 3. Foreign pytest FAILED (peer indent OR deeper indent after File) and peer `expect(`
    // MUST still stop the traceback cleanly without swallowing or leaking secrets.
    for (tb_cross, secret, expected_code) in [
        (
            "Traceback (most recent call last):\n  File \"src/a.py\", line 7, in f\n    expect(x)\n  FAILED tests/a.py::test_x - AssertionError: assertion failed 'PRIVATE_A4_1'\n",
            "PRIVATE_A4_1",
            "TEST_FAILED",
        ),
        (
            "Traceback (most recent call last):\n  File \"src/a.py\", line 7, in f\n    FAILED tests/a.py::test_x - AssertionError: assertion failed 'PRIVATE_A4_2'\n",
            "PRIVATE_A4_2",
            "TEST_FAILED",
        ),
        (
            "Traceback (most recent call last):\n  File \"src/a.py\", line 7, in f\n    compute()\n  expect(received).toBe(expected) // assertion failed 'PRIVATE_A4_3'\n",
            "PRIVATE_A4_3",
            "ASSERTION_FAILED",
        ),
        (
            "Traceback (most recent call last):\n  File \"src/a.py\", line 7, in f\n    compute()\n    expect(received).toBe(expected) // assertion failed 'PRIVATE_A4_4'\n",
            "PRIVATE_A4_4",
            "ASSERTION_FAILED",
        ),
    ] {
        let (c_raw, c_doc) = triage_combined_with_replay(tb_cross, ExitOutcome::ExitCode(1))?;
        assert!(!c_raw.contains(secret), "leaked {secret}: {c_raw}");
        assert_eq!(c_doc["drill_needed"], true, "{c_raw}");
        assert!(
            frames_of(&c_doc)?
                .iter()
                .any(|f| f["code"] == expected_code && f["excerpt"].is_null()),
            "missing {expected_code}: {c_raw}"
        );
        let c_digest = build_digest(tb_cross, "", &DigestConfig::default());
        assert_eq!(c_digest.unique_errors, 2, "{}", c_digest.digest);
    }
    Ok(())
}

#[test]
fn astra_review1_case5_digest_enforces_pytest_footer_compatibility_preserving_mypy_and_assert()
-> Result {
    // 1. Exact Astra #1 case 5 (adjacent, blank-separated, multi-line) + mismatch family in digest & triage.
    for (mismatched, expected_frames) in [
        ("E   assert 1 == 2\nsrc/other.py:7: ValueError\n", 2),
        ("E   assert 1 == 2\n\nsrc/other.py:7: ValueError\n", 2),
        ("E   assert 1 == 2\nE   +  where 2 = compute()\n\nsrc/other.py:7: ValueError\n", 2),
        ("E   ValueError: bad input\n\nsrc/other.py:7: AssertionError\n", 2),
        ("E   ValueError: msg\nE   AssertionError: nested\nsrc/other.py:7: AssertionError\n", 3),
        ("E   json.decoder.JSONDecodeError: bad\n\nsrc/other.py:7: ValueError\n", 2),
        ("E   assert 1 == 2\nsrc/other.py:7: error: missing return\n", 2),
        ("E   assert 1 == 2\n\nsrc/other.py:7: error: missing return\n", 2),
    ] {
        let (tr_raw, tr_doc) = triage_combined_with_replay(mismatched, ExitOutcome::ExitCode(1))?;
        assert_eq!(tr_doc["unique_frames"], expected_frames, "{mismatched:?} -> {tr_raw}");
        assert_eq!(tr_doc["drill_needed"], true, "{mismatched:?} -> {tr_raw}");

        let digest = build_digest(mismatched, "", &DigestConfig::default());
        assert_eq!(
            digest.unique_errors, 2,
            "digest merged incompatible pytest footer on {mismatched:?}:\n{}",
            digest.digest
        );
        let errs = errors_section(&digest.digest)?;
        assert_eq!(
            errs.lines().filter(|l| l.starts_with('L')).count(),
            2,
            "expected 2 distinct [ERRORS] blocks for {mismatched:?}:\n{errs}"
        );

        let agent = run_agent_digest(
            TranscriptCapture::Combined(format!("{}{mismatched}", unfoldable_filler(320))),
            LineMap::default(),
        )?;
        let agent_errs = errors_section(&agent)?;
        assert_eq!(
            agent_errs.lines().filter(|l| l.starts_with('L')).count(),
            2,
            "Agent digest merged incompatible footer for {mismatched:?}:\n{agent_errs}"
        );
    }

    // 2. Positive controls: real compatible pytest footers remain ONE block in digest AND triage.
    for compatible in [
        "E   assert 1 == 2\nsrc/other.py:7: AssertionError\n",
        "E   assert 1 == 2\n\nsrc/other.py:7: AssertionError\n",
        "E       json.decoder.JSONDecodeError: bad\n\nsrc/app/parser.py:27: JSONDecodeError\n",
        "E       _pytest.outcomes.Failed: timeout expired\n\ntests/test_wait.py:9: Failed\n",
        "E         File \"src/bad.py\", line 10\nE           def broken(\nE                      ^\nE       SyntaxError: invalid syntax\n\nsrc/bad.py:10: SyntaxError\n",
    ] {
        let (ok_raw, ok_doc) = triage_combined_with_replay(compatible, ExitOutcome::ExitCode(1))?;
        assert_eq!(frames_of(&ok_doc)?.len(), 1, "{compatible:?} -> {ok_raw}");
        assert_eq!(ok_doc["drill_needed"], false, "{compatible:?} -> {ok_raw}");

        let digest = build_digest(compatible, "", &DigestConfig::default());
        assert_eq!(
            digest.unique_errors, 1,
            "digest split genuine pytest footer on {compatible:?}:\n{}",
            digest.digest
        );
    }
    Ok(())
}

#[test]
fn astra_review1_case6_digest_preserves_go_segment_owner_across_inner_errors() -> Result {
    // 1. Exact Astra #1 case 6 in Plain digest, >16 KiB Agent digest, AND triage + replay.
    let exact = concat!(
        "=== RUN   TestA/case:1\n",
        "    child_test.go:6: failed\n",
        "        details\n",
        "    child_test.go:7: want 4\n",
        "--- FAIL: TestA (0.01s)\n",
    );
    let (tr_raw, tr_doc) = triage_combined_with_replay(exact, ExitOutcome::ExitCode(1))?;
    let test_failed = frames_of(&tr_doc)?
        .iter()
        .find(|f| f["code"] == "TEST_FAILED")
        .ok_or_else(|| format!("missing TEST_FAILED: {tr_raw}"))?;
    assert!(
        test_failed["file"].is_null() && test_failed["line"].is_null(),
        "TestA stole child loc in triage: {tr_raw}"
    );

    let plain = build_digest(exact, "", &DigestConfig::default());
    let plain_errs = errors_section(&plain.digest)?;
    assert!(plain_errs.contains("--- FAIL: TestA (0.01s)"), "{plain_errs}");
    assert!(
        !plain_errs.contains("child_test.go:7") && !plain_errs.contains("want 4"),
        "Plain digest attached child_test.go:7 to parent TestA:\n{plain_errs}"
    );

    let agent = run_agent_digest(
        TranscriptCapture::Combined(format!(
            "{}{exact}FAIL\nFAIL\texample.org/pkg\t0.1s\nexit status 1\n",
            unfoldable_filler(320)
        )),
        LineMap::default(),
    )?;
    let agent_errs = errors_section(&agent)?;
    assert!(agent_errs.contains("--- FAIL: TestA (0.01s)"), "{agent_errs}");
    assert!(
        !agent_errs.contains("child_test.go:7") && !agent_errs.contains("want 4"),
        "Agent digest attached child_test.go:7 to parent TestA:\n{agent_errs}"
    );

    // 2. Parent with own context + subtest with inner error: parent keeps ONLY parent context.
    let parent_and_child = format!(
        "=== RUN   TestA\n    parent_test.go:5: parent context\n{exact}"
    );
    let pc_plain = build_digest(&parent_and_child, "", &DigestConfig::default());
    let pc_errs = errors_section(&pc_plain.digest)?;
    let (_, parent_block) = pc_errs
        .split_once("--- FAIL: TestA (0.01s)")
        .ok_or_else(|| format!("missing TestA block:\n{pc_errs}"))?;
    assert!(parent_block.contains("parent_test.go:5: parent context"), "{parent_block}");
    assert!(
        !parent_block.contains("child_test.go:7") && !parent_block.contains("want 4"),
        "parent TestA stole child line after inner error:\n{parent_block}"
    );

    // 3. Positive control: when subtest itself fails after inner error, it keeps its own line 7.
    let child_fails = concat!(
        "=== RUN   TestA/case:1\n",
        "    child_test.go:6: failed\n",
        "        details\n",
        "    child_test.go:7: want 4\n",
        "--- FAIL: TestA/case:1 (0.01s)\n",
    );
    let cf_agent = run_agent_digest(
        TranscriptCapture::Combined(format!(
            "{}{child_fails}FAIL\nFAIL\texample.org/pkg\t0.1s\nexit status 1\n",
            unfoldable_filler(320)
        )),
        LineMap::default(),
    )?;
    let cf_errs = errors_section(&cf_agent)?;
    let (_, child_block) = cf_errs
        .split_once("--- FAIL: TestA/case:1 (0.01s)")
        .ok_or_else(|| format!("missing TestA/case:1 block:\n{cf_errs}"))?;
    assert!(child_block.contains("=== RUN   TestA/case:1"), "{child_block}");
    assert!(child_block.contains("child_test.go:7: want 4"), "{child_block}");

    // 4. Back-to-back parallel Go failures now recover BOTH owners cleanly with zero cross-theft.
    let b2b = format!(
        "{}=== RUN   TestA\n=== PAUSE TestA\n=== RUN   TestB\n=== PAUSE TestB\n=== CONT  TestA\n    a_test.go:7: a boom\n=== CONT  TestB\n    b_test.go:9: b boom\n--- FAIL: TestA (0.01s)\n--- FAIL: TestB (0.02s)\nFAIL\nFAIL\texample.org/pkg\t0.1s\nexit status 1\n",
        unfoldable_filler(320)
    );
    let b2b_agent = run_agent_digest(TranscriptCapture::Combined(b2b), LineMap::default())?;
    let b2b_errs = errors_section(&b2b_agent)?;
    let (a_block, b_block) = b2b_errs
        .split_once("--- FAIL: TestB (0.02s)")
        .ok_or_else(|| format!("missing TestB:\n{b2b_errs}"))?;
    assert!(a_block.contains("a_test.go:7: a boom") && !a_block.contains("b_test.go:9"), "{a_block}");
    assert!(b_block.contains("b_test.go:9: b boom") && !b_block.contains("a_test.go:7"), "{b_block}");
    Ok(())
}

#[test]
fn empirical_cross_language_ownership_oracle() -> Result {
    let mut total = 0usize;
    let mut exact = 0usize;
    let mut leaks = 0usize;
    let mut misattributions = 0usize;

    // 15 foreign coded exception leak probes across Python/pytest/JS/Node.
    for i in 0..15usize {
        total += 1;
        let secret = format!("PRIV_ORACLE_{i:02}");
        let log = match i % 5 {
            0 => format!("FAILED tests/m{i}.py::test_x - AssertionError: assertion failed '{secret}'\n"),
            1 => format!("AssertionError [ERR_ASSERTION]: assertion failed '{secret}'\n  left: 1\n right: 2\n"),
            2 => format!("Uncaught TypeError: assertion failed '{secret}'\n"),
            3 => format!("FAILED tests/m{i}.py::test_x - ValueError: error[E0308] '{secret}'\n"),
            _ => format!("  × suite_{i} - AssertionError: assertion failed '{secret}'\n"),
        };
        let (raw, doc) = triage_combined_with_replay(&log, ExitOutcome::ExitCode(1))?;
        let leaked = raw.contains(&secret);
        let bad_excerpt = frames_of(&doc)?.iter().any(|f| !f["excerpt"].is_null());
        if leaked {
            leaks += 1;
        } else if bad_excerpt {
            misattributions += 1;
        } else {
            exact += 1;
        }
    }

    // 15 pytest E-block + non-pytest `.py:line:` probes (zero stolen coordinates, drill_needed=true).
    for i in 0..15usize {
        total += 1;
        let line = 10 + i;
        let log = format!("E   assert {i} == 99\nsrc/mod_{i}.py:{line}: error: missing return\n");
        let (_, doc) = triage_combined_with_replay(&log, ExitOutcome::ExitCode(1))?;
        let fs = frames_of(&doc)?;
        let ok_assert = fs
            .iter()
            .any(|f| f["code"] == "ASSERTION_FAILED" && f["file"].is_null() && f["line"].is_null());
        let ok_mypy = fs.iter().any(|f| {
            f["code"] == "UNCLASSIFIED"
                && f["file"] == format!("src/mod_{i}.py")
                && f["line"] == line
        });
        if ok_assert && ok_mypy && doc["drill_needed"] == true {
            exact += 1;
        } else {
            misattributions += 1;
        }
    }

    // 15 Agent digest Go owner mismatch probes (>16 KiB filler, zero stolen TestA context).
    for i in 0..15usize {
        total += 1;
        let raw = format!(
            "{}=== RUN   TestAlpha{i}\n    alpha{i}_test.go:{}: setup note {i}\n--- FAIL: TestBeta{i} (0.01s)\nFAIL\nFAIL\texample.org/pkg\t0.1s\nexit status 1\n",
            unfoldable_filler(320),
            5 + i
        );
        let out = run_agent_digest(TranscriptCapture::Combined(raw), LineMap::default())?;
        let errs = errors_section(&out)?;
        let has_beta = errs.contains(&format!("--- FAIL: TestBeta{i} (0.01s)"));
        let stole_alpha = errs.contains(&format!("TestAlpha{i}"))
            || errs.contains(&format!("alpha{i}_test.go"));
        if has_beta && !stole_alpha {
            exact += 1;
        } else {
            misattributions += 1;
        }
    }

    println!(
        "OWNERSHIP_ORACLE total={total} exact={exact} leaks={leaks} misattributions={misattributions}"
    );
    assert_eq!(total, 45);
    assert_eq!(exact, 45);
    assert_eq!(leaks, 0);
    assert_eq!(misattributions, 0);
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(64)))]

    #[test]
    fn prop_foreign_coded_exceptions_never_leak_secrets_even_with_rust_tokens_or_left_right(
        kind in 0u8..8,
        secret in "[A-Z]{4,8}_PRIV_[0-9]{3,6}",
        with_left_right in any::<bool>(),
        quote_rustc in any::<bool>(),
    ) {
        let rust_bait = if quote_rustc {
            format!("error[E0308] assertion failed '{secret}'")
        } else {
            format!("assertion failed '{secret}'")
        };
        let head = match kind {
            0 => format!("FAILED tests/a.py::test_x - AssertionError: {rust_bait}\n"),
            1 => format!("FAILED tests/a.py::test_x - ValueError: {rust_bait}\n"),
            2 => format!("tests/a.py::test_x FAILED [100%] - AssertionError: {rust_bait}\n"),
            3 => format!("tests/a.py:12: AssertionError: {rust_bait}\n"),
            4 => format!("AssertionError [ERR_ASSERTION]: {rust_bait}\n"),
            5 => format!("Uncaught TypeError: {rust_bait}\n"),
            6 => format!("  × auth › login - AssertionError: {rust_bait}\n"),
            _ => format!("Error: {rust_bait}\n"),
        };
        let log = if with_left_right {
            format!("{head}  left: 1\n right: 2\n")
        } else {
            head
        };
        let (raw, doc) = triage_combined_with_replay(&log, ExitOutcome::ExitCode(1))
            .expect("triage + replay");
        prop_assert!(!raw.contains(&secret), "leaked {} in {}", secret, raw);
        let frames = doc["frames"].as_array().expect("frames");
        prop_assert!(
            frames.iter().all(|f| f["excerpt"].is_null()),
            "foreign coded line attached excerpt: {}",
            raw
        );
    }

    #[test]
    fn prop_agent_digest_go_never_steals_foreign_test_context_and_keeps_matching_owner(
        a_id in 1usize..50,
        b_delta in 1usize..50,
        line_no in 1usize..200,
        matched in any::<bool>(),
        pass_other in any::<bool>(),
    ) {
        let b_id = a_id + b_delta;
        let fail_name = if matched { format!("TestA{a_id}") } else { format!("TestB{b_id}") };
        let pass_row = if pass_other {
            format!("=== RUN   TestPass{b_id}\n--- PASS: TestPass{b_id} (0.00s)\n")
        } else {
            String::new()
        };
        let raw = format!(
            "{}=== RUN   TestA{a_id}\n    a{a_id}_test.go:{line_no}: note_marker_{a_id}\n{pass_row}--- FAIL: {fail_name} (0.01s)\nFAIL\nFAIL\texample.org/pkg\t0.1s\nexit status 1\n",
            unfoldable_filler(320)
        );
        let out = run_agent_digest(TranscriptCapture::Combined(raw), LineMap::default())
            .expect("agent digest");
        let errs = errors_section(&out).expect("errors section");
        let needle = format!("a{a_id}_test.go:{line_no}: note_marker_{a_id}");
        if matched {
            prop_assert!(errs.contains(&needle), "lost matching owner context:\n{}", errs);
        } else {
            prop_assert!(!errs.contains(&needle), "stole foreign TestA context:\n{}", errs);
            prop_assert!(
                !errs.contains(&format!("TestA{a_id}")),
                "stole foreign TestA header:\n{}",
                errs
            );
        }
    }

    #[test]
    fn prop_rustc_note_never_swallows_indented_foreign_errors_or_leaks_secrets(
        indent_choice in 0u8..4,
        kind in 0u8..5,
        secret in "[A-Z]{4,8}_NOTE_[0-9]{3,5}",
    ) {
        let indent = match indent_choice {
            0 => "  ",
            1 => "    ",
            2 => "              ",
            _ => "\t",
        };
        let foreign = match kind {
            0 => format!("FAILED tests/a.py::test_x - AssertionError: assertion failed '{secret}'"),
            1 => format!("E   assert token == '{secret}'"),
            2 => format!("ValueError: bad token '{secret}'"),
            3 => format!("AssertionError [ERR_ASSERTION]: '{secret}'"),
            _ => format!("connection refused '{secret}'"),
        };
        let log = format!("error[E0308]: mismatch\n  = note: x\n{indent}{foreign}\n");
        let (raw, doc) =
            triage_combined_with_replay(&log, ExitOutcome::ExitCode(1)).expect("triage + replay");
        prop_assert!(!raw.contains(&secret), "leaked {} in {}", secret, raw);
        prop_assert_eq!(doc["error_lines"].as_u64(), Some(2), "swallowed foreign line: {}", raw);
    }

    #[test]
    fn prop_go_subtest_with_colon_or_unknown_owner_never_leaks_into_parent(
        sub_id in 1usize..100,
        line_no in 1usize..200,
        unknown in any::<bool>(),
    ) {
        let sub_hdr = if unknown {
            format!("=== RUN   TestA/case {sub_id}")
        } else {
            format!("=== RUN   TestA/case:{sub_id}")
        };
        let snippet = format!(
            "=== RUN   TestA\n{sub_hdr}\n    child_test.go:{line_no}: child_mark_{sub_id}\n--- FAIL: TestA (0.01s)\n"
        );
        let (_, doc) =
            triage_combined_with_replay(&snippet, ExitOutcome::ExitCode(1)).expect("triage");
        let frames = doc["frames"].as_array().expect("frames");
        prop_assert!(
            frames.iter().all(|f| f["file"].is_null() && f["line"].is_null()),
            "parent TestA stole child loc in triage: {}",
            doc
        );
        let full = format!(
            "{}{snippet}FAIL\nFAIL\texample.org/pkg\t0.1s\nexit status 1\n",
            unfoldable_filler(320)
        );
        let digest = run_agent_digest(TranscriptCapture::Combined(full), LineMap::default())
            .expect("agent digest");
        let errs = errors_section(&digest).expect("errors");
        prop_assert!(
            !errs.contains(&format!("child_test.go:{line_no}")),
            "parent TestA stole child line in digest:\n{}",
            errs
        );
    }

    #[test]
    fn prop_astra_review1_traceback_expect_pytest_digest_and_go_inner_error(
        line_no in 1usize..200,
        with_blank in any::<bool>(),
        sub_id in 1usize..100,
    ) {
        // Case 4: `expect(x)` in code-after-File position stays inside Traceback in triage & digest.
        let tb = format!(
            "Traceback (most recent call last):\n  File \"src/a.py\", line {line_no}, in f\n    expect(x)\nValueError: bad\n"
        );
        let (_, tb_doc) = triage_combined_with_replay(&tb, ExitOutcome::ExitCode(1)).expect("tb");
        prop_assert_eq!(tb_doc["unique_frames"].as_u64(), Some(1));
        prop_assert_eq!(tb_doc["frames"][0]["line"].as_u64(), u64::try_from(line_no).ok());
        let tb_digest = build_digest(&tb, "", &DigestConfig::default());
        prop_assert_eq!(tb_digest.unique_errors, 1);

        // Case 5: incompatible pytest footer splits in BOTH triage and digest (with/without blank).
        let sep = if with_blank { "\n\n" } else { "\n" };
        let py = format!("E   assert 1 == 2{sep}src/other.py:{line_no}: ValueError\n");
        let py_digest = build_digest(&py, "", &DigestConfig::default());
        prop_assert_eq!(py_digest.unique_errors, 2);

        // Case 6: inner Go error inside subtest never leaks trailing child line into parent TestA.
        let go_line2 = line_no + 1;
        let go = format!(
            "=== RUN   TestA/case:{sub_id}\n    child_test.go:{line_no}: failed\n        details\n    child_test.go:{go_line2}: want 4\n--- FAIL: TestA (0.01s)\n"
        );
        let go_digest = build_digest(&go, "", &DigestConfig::default());
        let go_errs = errors_section(&go_digest.digest).expect("go errors");
        prop_assert!(
            !go_errs.contains(&format!("child_test.go:{go_line2}")),
            "parent TestA stole child line after inner error:\n{}",
            go_errs
        );
    }
}
