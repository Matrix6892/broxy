//! Regression, adversarial family, empirical oracle, and property tests for cross-language
//! diagnostic block ownership:
//! - Review #4: Coded Python/pytest/JS exceptions never trigger Rust assert/rustc excerpts or leak
//!   private exception messages in triage or replay, while Rust assert left/right & coords survive.
//! - Review #5: Strict pytest footer validation rejects non-pytest `.py:<line>: ...` tails (mypy,
//!   ruff, flake8, app logs), preserves independent errors, marks honest incompleteness, and replays.
//! - Review #6a: Agent digest matches Go test owners (`=== RUN`/`=== PAUSE`/`=== CONT`/`=== NAME`/
//!   `--- PASS:`/`--- SKIP:`), handles nested/parallel tests, obeys stream/gap/package seams, and
//!   documents the exact `floor` boundary limit for back-to-back failing `--- FAIL:` lines.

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
}
