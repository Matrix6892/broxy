//! Synthetic paired known-answer verification and end-to-end cost matrix (including follow-up
//! `LogStore` reads) for first-run diagnostic sufficiency, 16 KiB boundary continuity,
//! strict degradation on losses, broad-read preservation, and privacy guarantees.

use std::num::NonZeroUsize;

use broxy_logzoom::{
    ByteBudget, Context, DigestConfig, ExitOutcome, LineRange, LogStore, LogStoreConfig, LogView,
    RedactedTranscript, ReportMode, TranscriptCapture, ViewFormat, build_digest,
    domain::window::LineMap, triage_transcript,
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

struct Scenario {
    name: &'static str,
    raw: String,
    outcome: ExitOutcome,
    required_facts: Vec<&'static str>,
    forbidden: Vec<&'static str>,
    drill_pattern: &'static str,
    drill_slice: Option<(usize, usize)>,
}

struct Measured {
    raw_bytes: usize,
    first_bytes: usize,
    followup_calls: usize,
    followup_bytes: usize,
    sufficient_first_run: bool,
    sufficient_after_drill: bool,
    leaked_forbidden: bool,
}

impl Measured {
    const fn total_bytes(&self) -> usize {
        self.first_bytes + self.followup_bytes
    }
}

fn measure_agent_scenario(s: &Scenario) -> Result<Measured> {
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, "0123456789abcdef", b"log")?;
    let key = handle.as_str().to_owned();
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(s.raw.clone()),
        outcome: s.outcome,
        truncated: false,
    };
    let first = tx.report(LineMap::default(), Some((&mut store, handle, 1)), ReportMode::Agent);
    let first_bytes = first.len();
    let leaked_forbidden = s.forbidden.iter().any(|secret| first.contains(secret));
    let missing: Vec<&str> = s
        .required_facts
        .iter()
        .copied()
        .filter(|fact| !first.contains(fact))
        .collect();
    if missing.is_empty() {
        return Ok(Measured {
            raw_bytes: s.raw.len(),
            first_bytes,
            followup_calls: 0,
            followup_bytes: 0,
            sufficient_first_run: true,
            sufficient_after_drill: true,
            leaked_forbidden,
        });
    }

    let mut followup_calls = 0usize;
    let mut followup_bytes = 0usize;
    let mut gathered = first;
    let view = LogView::Grep {
        pattern: s.drill_pattern.to_owned(),
        max_matches: 10,
        from: NonZeroUsize::MIN,
        context: Context::try_from(4)?,
        output: ViewFormat::Numbered(ByteBudget::try_from(16 * 1024)?),
    };
    let page = store.view_at(&key, view, 2)?;
    followup_calls += 1;
    followup_bytes += page.text.len()
        + page
            .truncation_notice
            .as_deref()
            .map_or(0, |n| n.len() + "broxy: \n".len());
    gathered.push_str(&page.text);

    if s.required_facts.iter().any(|f| !gathered.contains(f))
        && let Some((a, b)) = s.drill_slice
    {
        let slice = store.view_at(
            &key,
            LogView::Slice {
                lines: LineRange::try_from((a, b))?,
                budget: ByteBudget::try_from(16 * 1024)?,
            },
            3,
        )?;
        followup_calls += 1;
        followup_bytes += slice.text.len()
            + slice
                .truncation_notice
                .as_deref()
                .map_or(0, |n| n.len() + "broxy: \n".len());
        gathered.push_str(&slice.text);
    }

    let sufficient_after_drill = s.required_facts.iter().all(|f| gathered.contains(f));
    Ok(Measured {
        raw_bytes: s.raw.len(),
        first_bytes,
        followup_calls,
        followup_bytes,
        sufficient_first_run: false,
        sufficient_after_drill,
        leaked_forbidden,
    })
}

fn rustc_full_block() -> &'static str {
    concat!(
        "error[E0308]: mismatched types\n",
        "  --> crates/app/src/lib.rs:42:13\n",
        "   |\n",
        "40 | fn parse(input: &str) -> Result<Config, ParseError> {\n",
        "   |                          -------------------------- expected `Result<Config, ParseError>` because of return type\n",
        "41 |     let raw = read_line(input);\n",
        "42 |     Ok(raw)\n",
        "   |     ^^^^^^^ expected `Result<Config, ParseError>`, found `Result<&str, _>`\n",
        "   |\n",
        "   = note: expected enum `Result<Config, ParseError>`\n",
        "              found enum `Result<&str, _>`\n",
        "  ::: crates/app/src/types.rs:7:1\n",
        "   |\n",
        " 7 | pub struct Config;\n",
        "   |\n",
        "help: try converting the value\n",
        "   |\n",
        "42 |     Ok(raw.parse()?)\n",
        "   |           +++++++++\n",
    )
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

fn build_paired_scenarios() -> Vec<Scenario> {
    let mut scenarios = Vec::new();

    // 1. Small noisy cargo check (<= 16 KiB) with registry Compiling + full rustc block.
    let mut rustc_small = String::new();
    for i in 1..=260usize {
        rustc_small.push_str(&format!("   Compiling dep_crate_{i:03} v1.2.3\n"));
    }
    rustc_small.push_str("    Checking app v0.1.0 (crates/app)\n");
    rustc_small.push_str(rustc_full_block());
    rustc_small.push_str("error: could not compile `app` (lib) due to 1 previous error\n");
    scenarios.push(Scenario {
        name: "rustc_small_noisy",
        raw: rustc_small,
        outcome: ExitOutcome::ExitCode(101),
        required_facts: vec![
            "E0308",
            "crates/app/src/lib.rs:42:13",
            "found enum `Result<&str, _>`",
            "crates/app/src/types.rs:7:1",
            "help: try converting the value",
            "Checking app v0.1.0 (crates/app)",
        ],
        forbidden: vec![],
        drill_pattern: "E0308",
        drill_slice: Some((260, 285)),
    });

    // 2. Over-16 KiB unfoldable build forcing Digest with full rustc block.
    let rustc_large = format!(
        "{}{}error: could not compile `app` (lib) due to 1 previous error\n",
        unfoldable_filler(320),
        rustc_full_block()
    );
    scenarios.push(Scenario {
        name: "rustc_over16k_digest",
        raw: rustc_large,
        outcome: ExitOutcome::ExitCode(101),
        required_facts: vec![
            "E0308",
            "crates/app/src/lib.rs:42:13",
            "found enum `Result<&str, _>`",
            "crates/app/src/types.rs:7:1",
            "help: try converting the value",
        ],
        forbidden: vec![],
        drill_pattern: "E0308",
        drill_slice: Some((321, 345)),
    });

    // 3. Cargo test (>16 KiB) with stdout + panic + assert + proptest minimal failing input (Digest path).
    let proptest_block = concat!(
        "running 120 tests\n",
        "test ledger::tests::balance_drift ... FAILED\n\n",
        "failures:\n\n",
        "---- ledger::tests::balance_drift stdout ----\n",
        "seed=42 initial=100\n",
        "step 2: apply delta=-158 -> balance=-58\n\n",
        "thread 'ledger::tests::balance_drift' panicked at crates/ledger/src/lib.rs:88:9:\n",
        "Test failed: assertion `left == right` failed: balance drift\n",
        "  left: -58\n",
        " right: 42\n",
        "minimal failing input: x = -58, mode = Fast\n",
        "\tsuccesses: 17\n",
        "\tlocal rejects: 0\n",
        "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n\n",
        "test result: FAILED. 119 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out\n",
    );
    let cargo_proptest = format!("{}{proptest_block}", unfoldable_filler(320));
    scenarios.push(Scenario {
        name: "cargo_test_stdout_proptest_digest",
        raw: cargo_proptest,
        outcome: ExitOutcome::ExitCode(101),
        required_facts: vec![
            "---- ledger::tests::balance_drift stdout ----",
            "step 2: apply delta=-158 -> balance=-58",
            "crates/ledger/src/lib.rs:88:9",
            "left: -58",
            "right: 42",
            "minimal failing input: x = -58, mode = Fast",
        ],
        forbidden: vec![],
        drill_pattern: "balance_drift",
        drill_slice: Some((320, 345)),
    });

    // 4. Cargo test #[should_panic] (>16 KiB Digest path).
    let should_panic = format!(
        "{}failures:\n\n---- auth::tests::rejects_expired stdout ----\nnote: test did not panic as expected\n\ntest result: FAILED. 50 passed; 1 failed;\n",
        unfoldable_filler(320)
    );
    scenarios.push(Scenario {
        name: "cargo_should_panic_digest",
        raw: should_panic,
        outcome: ExitOutcome::ExitCode(101),
        required_facts: vec![
            "---- auth::tests::rejects_expired stdout ----",
            "test did not panic as expected",
        ],
        forbidden: vec![],
        drill_pattern: "did not panic",
        drill_slice: Some((320, 330)),
    });

    // 5. Small noisy pytest (<= 16 KiB) with PASSED lines + E assert failure.
    let mut pytest_small = String::from("collected 220 items\n\n");
    for i in 1..=219usize {
        pytest_small.push_str(&format!(
            "tests/test_suite.py::test_case_{i:03} PASSED [{:3}%]\n",
            (i * 100) / 220
        ));
    }
    pytest_small.push_str(concat!(
        "tests/test_parser.py::test_parse_payload FAILED [100%]\n\n",
        "=================================== FAILURES ===================================\n",
        "______________________________ test_parse_payload ______________________________\n\n",
        "    def test_parse_payload():\n",
        ">       assert compute_balance(-158) == 42\n",
        "E       assert -58 == 42\n\n",
        "tests/test_parser.py:12: AssertionError\n",
        "========================= 1 failed, 219 passed in 0.84s ========================\n",
    ));
    scenarios.push(Scenario {
        name: "pytest_small_noisy",
        raw: pytest_small,
        outcome: ExitOutcome::ExitCode(1),
        required_facts: vec![
            "test_parse_payload",
            "assert compute_balance(-158) == 42",
            "assert -58 == 42",
            "tests/test_parser.py:12",
        ],
        forbidden: vec![],
        drill_pattern: "test_parse_payload",
        drill_slice: Some((220, 238)),
    });

    // 6. Large pytest (>16 KiB Digest path) with JSONDecodeError.
    let pytest_large = format!(
        "{}{}",
        unfoldable_filler(320),
        concat!(
            "______________________________ test_parse_payload ______________________________\n\n",
            "    def parse_payload(raw):\n",
            ">       return json.loads(raw)\n",
            "               ^^^^^^^^^^^^^^^\n",
            "E       json.decoder.JSONDecodeError: Expecting value: line 1 column 1 (char 0)\n\n",
            "src/app/parser.py:27: JSONDecodeError\n",
            "FAILED tests/test_parser.py::test_parse_payload - JSONDecodeError\n",
        )
    );
    scenarios.push(Scenario {
        name: "pytest_over16k_digest",
        raw: pytest_large,
        outcome: ExitOutcome::ExitCode(1),
        required_facts: vec![
            "test_parse_payload",
            "return json.loads(raw)",
            "JSONDecodeError",
            "src/app/parser.py:27",
        ],
        forbidden: vec![],
        drill_pattern: "JSONDecodeError",
        drill_slice: Some((320, 335)),
    });

    // 7. Standalone multi-frame Python Traceback (>16 KiB Digest path).
    let py_traceback = format!(
        "{}{}",
        unfoldable_filler(320),
        concat!(
            "Traceback (most recent call last):\n",
            "  File \"src/app/runner.py\", line 84, in execute\n",
            "    return parse_rate(raw)\n",
            "  File \"src/app/parser.py\", line 27, in parse_rate\n",
            "    return int(raw.strip())\n",
            "           ~~~~~~~~~~~~~~~~\n",
            "ValueError: invalid rate limit -3\n",
        )
    );
    scenarios.push(Scenario {
        name: "python_traceback_digest",
        raw: py_traceback,
        outcome: ExitOutcome::ExitCode(1),
        required_facts: vec![
            "src/app/runner.py",
            "src/app/parser.py",
            "line 27",
            "return int(raw.strip())",
            "ValueError: invalid rate limit -3",
        ],
        forbidden: vec![],
        drill_pattern: "ValueError",
        drill_slice: Some((320, 332)),
    });

    // 8. Small noisy go test -v (<= 16 KiB).
    let mut go_small = String::new();
    for i in 1..=180usize {
        go_small.push_str(&format!(
            "=== RUN   TestPass{i:03}\n--- PASS: TestPass{i:03} (0.00s)\n"
        ));
    }
    go_small.push_str(concat!(
        "=== RUN   TestLedgerBalance\n",
        "    ledger_test.go:42: expected balance 42, got -58\n",
        "    ledger_test.go:43: trace: seed=17\n",
        "--- FAIL: TestLedgerBalance (0.01s)\n",
        "FAIL\n",
        "FAIL\texample.org/ledger\t0.14s\n",
    ));
    scenarios.push(Scenario {
        name: "go_test_small_noisy",
        raw: go_small,
        outcome: ExitOutcome::ExitCode(1),
        required_facts: vec![
            "TestLedgerBalance",
            "ledger_test.go:42: expected balance 42, got -58",
            "--- FAIL: TestLedgerBalance",
        ],
        forbidden: vec![],
        drill_pattern: "TestLedgerBalance",
        drill_slice: Some((358, 368)),
    });

    // 9. Large go test (>16 KiB Digest path).
    let go_large = format!(
        "{}{}",
        unfoldable_filler(320),
        concat!(
            "=== RUN   TestLedgerBalance\n",
            "    ledger_test.go:42: expected balance 42, got -58\n",
            "--- FAIL: TestLedgerBalance (0.01s)\n",
            "FAIL\n",
        )
    );
    scenarios.push(Scenario {
        name: "go_test_over16k_digest",
        raw: go_large,
        outcome: ExitOutcome::ExitCode(1),
        required_facts: vec![
            "=== RUN   TestLedgerBalance",
            "ledger_test.go:42: expected balance 42, got -58",
            "--- FAIL: TestLedgerBalance",
        ],
        forbidden: vec![],
        drill_pattern: "TestLedgerBalance",
        drill_slice: Some((320, 328)),
    });

    // 10. Jest / Vitest (>16 KiB Digest path + small noisy PASS path).
    let jest_block = concat!(
        "FAIL tests/auth.test.ts\n",
        "  ● auth › rejects expired token\n\n",
        "    expect(received).toBe(expected)\n\n",
        "    Expected: 401\n",
        "    Received: 200\n\n",
        "      14 |   const res = check(token);\n",
        "    > 15 |   expect(res.status).toBe(401);\n",
        "         |                      ^\n",
        "      16 | });\n\n",
        "      at Object.<anonymous> (tests/auth.test.ts:15:22)\n",
    );
    let mut jest_small = String::new();
    for i in 1..=260usize {
        jest_small.push_str(&format!("PASS tests/module_{i:03}.test.ts\n"));
    }
    jest_small.push_str(jest_block);
    scenarios.push(Scenario {
        name: "jest_small_noisy",
        raw: jest_small,
        outcome: ExitOutcome::ExitCode(1),
        required_facts: vec![
            "FAIL tests/auth.test.ts",
            "Expected: 401",
            "Received: 200",
            "tests/auth.test.ts:15:22",
        ],
        forbidden: vec![],
        drill_pattern: "auth.test.ts",
        drill_slice: Some((260, 278)),
    });
    scenarios.push(Scenario {
        name: "jest_over16k_digest",
        raw: format!("{}{jest_block}", unfoldable_filler(320)),
        outcome: ExitOutcome::ExitCode(1),
        required_facts: vec![
            "FAIL tests/auth.test.ts",
            "Expected: 401",
            "Received: 200",
            "tests/auth.test.ts:15:22",
        ],
        forbidden: vec![],
        drill_pattern: "auth.test.ts",
        drill_slice: Some((320, 338)),
    });

    // 11. Dispersed multi-symptom service logs (small <= 16 KiB AND large ~180 KiB) with private tenant.
    for (name, total) in [
        ("dispersed_service_small", 180usize),
        ("dispersed_service_large", 2_400usize),
    ] {
        let mut raw = String::with_capacity(total * 76);
        for i in 1..=total {
            raw.push_str(&format!(
                "INFO {i:04} worker={} tenant=helvetia_bank status=200 latency={}ms errors=0 ok\n",
                i % 8,
                (i % 20) + 1
            ));
            if i == total / 4 {
                raw.push_str("WARN upstream HTTP 503 for tenant helvetia_bank\n");
            } else if i == total / 2 {
                raw.push_str("ERROR connect ECONNREFUSED host=db.acme.internal:5432\n");
            } else if i == (total * 3) / 4 {
                raw.push_str("ERROR downstream HTTP 502 retry=3\n");
            }
        }
        scenarios.push(Scenario {
            name,
            raw,
            outcome: ExitOutcome::ExitCode(1),
            required_facts: vec!["HTTP 503", "ECONNREFUSED", "HTTP 502"],
            forbidden: vec!["helvetia_bank", "db.acme.internal"],
            drill_pattern: "ECONNREFUSED|HTTP 50[23]",
            drill_slice: None,
        });
    }

    // 12. Long (>240 byte) structured error line with late cause + source location.
    let long_err = format!(
        "2026-12-26T07:00:00Z ERROR service=checkout component=gateway region=eu-west-1 \
         build=2026.12.26.4421 worker=7 span=abc123 parent=def456 \
         request_path=/v2/orders/reconcile/batch/confirm payload_bytes=48219 retries=3 {} \
         detail=\"upstream pool exhausted: connect ECONNREFUSED at src/db/pool.rs:142:9 (max_conns=64)\" status=503\n",
        "meta=ok ".repeat(14)
    );
    let long_line_log = format!("{}{long_err}", unfoldable_filler(320));
    scenarios.push(Scenario {
        name: "long_structured_error_line",
        raw: long_line_log,
        outcome: ExitOutcome::ExitCode(1),
        required_facts: vec![
            "HTTP_503",
            "ECONNREFUSED",
            "upstream pool exhausted",
            "src/db/pool.rs:142:9",
            "max_conns=64",
        ],
        forbidden: vec![],
        drill_pattern: "src/db/pool.rs",
        drill_slice: Some((321, 321)),
    });

    // 13. Opaque non-zero exit (no classified error keyword, cause 7 lines before end).
    let mut opaque = unfoldable_filler(320);
    opaque.push_str("step 321: invariant mismatch: schema v4 != v3\n");
    for step in 322..=327usize {
        opaque.push_str(&format!("step {step}: teardown stage {}\n", step - 321));
    }
    scenarios.push(Scenario {
        name: "opaque_nonzero_exit",
        raw: opaque,
        outcome: ExitOutcome::ExitCode(1),
        required_facts: vec![
            "FAILED (exit code 1)",
            "invariant mismatch: schema v4 != v3",
        ],
        forbidden: vec![],
        drill_pattern: "invariant mismatch",
        drill_slice: Some((318, 327)),
    });

    scenarios
}

fn ratio_tenths(num: usize, den: usize) -> (usize, usize) {
    let scaled = num.saturating_mul(10) / den.max(1);
    (scaled / 10, scaled % 10)
}

#[test]
fn paired_first_answer_matrix_eliminates_followup_reads_and_measures_total_cost() -> Result {
    let scenarios = build_paired_scenarios();
    let mut total_raw = 0usize;
    let mut total_first = 0usize;
    let mut total_followup_bytes = 0usize;
    let mut total_followup_calls = 0usize;
    let mut first_run_ok = 0usize;

    let mut total_leaks = 0usize;
    let mut after_drill_ok = 0usize;

    for s in &scenarios {
        let m = measure_agent_scenario(s)?;
        let (whole, frac) = ratio_tenths(m.raw_bytes, m.total_bytes());
        println!(
            "scenario={:<34} raw={:>7} first={:>5} drill_calls={} drill_bytes={:>5} total={:>5} first_ok={} after_ok={} leak={} ratio={:>4}.{frac}x",
            s.name,
            m.raw_bytes,
            m.first_bytes,
            m.followup_calls,
            m.followup_bytes,
            m.total_bytes(),
            m.sufficient_first_run,
            m.sufficient_after_drill,
            m.leaked_forbidden,
            whole
        );
        total_raw += m.raw_bytes;
        total_first += m.first_bytes;
        total_followup_bytes += m.followup_bytes;
        total_followup_calls += m.followup_calls;
        first_run_ok += usize::from(m.sufficient_first_run);
        after_drill_ok += usize::from(m.sufficient_after_drill);
        total_leaks += usize::from(m.leaked_forbidden);
    }

    let total_out = total_first + total_followup_bytes;
    let (whole, frac) = ratio_tenths(total_raw, total_out);
    println!(
        "SUMMARY scenarios={} first_run_ok={}/{} after_drill_ok={}/{} followup_calls={} first_bytes={} drill_bytes={} total_raw={} total_out={} leaks={} ratio={whole}.{frac}x",
        scenarios.len(),
        first_run_ok,
        scenarios.len(),
        after_drill_ok,
        scenarios.len(),
        total_followup_calls,
        total_first,
        total_followup_bytes,
        total_raw,
        total_out,
        total_leaks,
    );
    assert_eq!(total_leaks, 0, "private entity leaked in first output");
    assert_eq!(after_drill_ok, scenarios.len());
    assert_eq!(first_run_ok, scenarios.len());
    assert_eq!(total_followup_calls, 0);
    assert!(
        total_raw >= total_out.saturating_mul(10),
        "expected >= 10x aggregate reduction on noisy diagnostic matrix, got {whole}.{frac}x"
    );
    Ok(())
}

#[test]
fn irreducible_small_dense_failure_documents_empirical_compression_limit() -> Result {
    // Information-theoretic floor: when almost every byte IS the causal proof, 10x is impossible
    // without dropping required facts; Broxy preserves 100% of evidence with 0 follow-up reads.
    let dense = format!(
        "   Compiling dep_a v1.0.0\n   Compiling dep_b v1.0.0\n   Compiling dep_c v1.0.0\n{}",
        rustc_full_block()
    );
    let s = Scenario {
        name: "dense_small_limit",
        raw: dense,
        outcome: ExitOutcome::ExitCode(101),
        required_facts: vec![
            "E0308",
            "crates/app/src/lib.rs:42:13",
            "found enum `Result<&str, _>`",
            "crates/app/src/types.rs:7:1",
            "help: try converting the value",
        ],
        forbidden: vec![],
        drill_pattern: "E0308",
        drill_slice: None,
    };
    let m = measure_agent_scenario(&s)?;
    assert!(m.sufficient_first_run);
    assert_eq!(m.followup_calls, 0);
    let (whole, frac) = ratio_tenths(m.raw_bytes, m.total_bytes());
    println!(
        "LIMIT_FLOOR scenario={} raw={} total={} ratio={whole}.{frac}x (10x impossible without dropping proof)",
        s.name,
        m.raw_bytes,
        m.total_bytes(),
    );
    assert!(
        m.raw_bytes < m.total_bytes().saturating_mul(2),
        "dense small proof cannot compress 10x: {whole}.{frac}x"
    );
    Ok(())
}

#[test]
fn boundary_around_16kib_is_predictable_and_never_drops_evidence() -> Result {
    let mut store = LogStore::new();
    let handle = || RefHandle::build(RefKind::Log, "0123456789abcdef", b"log");

    // 1. Noisy diagnostic logs crossing 16 KiB stay smoothly in compact mode with `complete`.
    for count in [220usize, 260, 280, 500] {
        let mut raw = String::new();
        for i in 1..=count {
            raw.push_str(&format!(
                "INFO {i:04} worker={} status=200 latency=4ms errors=0 ok\n",
                i % 4
            ));
        }
        raw.push_str("ERROR connect ECONNREFUSED at crates/net/src/dial.rs:19:5\n");
        let tx = RedactedTranscript {
            capture: TranscriptCapture::Combined(raw),
            outcome: ExitOutcome::ExitCode(1),
            truncated: false,
        };
        let out = tx.report(LineMap::default(), Some((&mut store, handle()?, 1)), ReportMode::Agent);
        assert!(out.contains("complete\n"), "count={count} out={out}");
        assert!(out.contains("ECONNREFUSED"), "count={count} out={out}");
        assert!(out.contains("crates/net/src/dial.rs:19:5"));
        assert!(out.len() <= 512, "count={count} len={}", out.len());
    }

    // 2. Unfoldable logs straddling 16,384 bytes preserve ALL rustc facts on BOTH sides without exceeding 16 KiB.
    for filler_lines in [240usize, 260, 290, 340] {
        let raw = format!("{}{}", unfoldable_filler(filler_lines), rustc_full_block());
        let tx = RedactedTranscript {
            capture: TranscriptCapture::Combined(raw),
            outcome: ExitOutcome::ExitCode(101),
            truncated: false,
        };
        let out = tx.report(LineMap::default(), Some((&mut store, handle()?, 2)), ReportMode::Agent);
        assert!(
            out.len() <= 16 * 1024,
            "filler={filler_lines} exceeded 16 KiB budget: {}",
            out.len()
        );
        for fact in [
            "E0308",
            "crates/app/src/lib.rs:42:13",
            "found enum `Result<&str, _>`",
            "crates/app/src/types.rs:7:1",
            "help: try converting the value",
        ] {
            assert!(
                out.contains(fact),
                "filler={filler_lines} lost {fact} across 16 KiB boundary:\n{out}"
            );
        }
    }

    // 3. Compact header overflow guard: if folded body + header exceeds 16 KiB, fall cleanly to Digest (<= 16 KiB).
    let mut near_cap = "INFO ready\n".repeat(10);
    for i in 1..=270usize {
        near_cap.push_str(&format!(
            "unique_warning_context_{i:04}: payload_segment_abcdefghijklmnopqrstuvwxyz_012345\n"
        ));
    }
    near_cap.push_str(rustc_full_block());
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(near_cap),
        outcome: ExitOutcome::ExitCode(101),
        truncated: false,
    };
    let out = tx.report(LineMap::default(), Some((&mut store, handle()?, 3)), ReportMode::Agent);
    assert!(out.len() <= 16 * 1024, "compact overflowed 16 KiB: {}", out.len());
    assert!(out.contains("E0308") && out.contains("help: try converting the value"));
    Ok(())
}

#[test]
fn strict_degradation_on_gaps_truncation_omissions_and_status_changes() -> Result {
    let mut store = LogStore::new();
    let handle = || RefHandle::build(RefKind::Log, "fedcba9876543210", b"log");

    // 1. Gap right before `--- FAIL:` must NOT pull preceding line across the gap and MUST disclose truncation.
    let gapped_go = concat!(
        "=== RUN   TestOther\n",
        "    other_test.go:10: unrelated before gap\n",
        "--- FAIL: TestTarget (0.01s)\n",
    );
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(format!("{gapped_go}{}", "filler\n".repeat(80))),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let full_map = LineMap::new(vec![(3, 50)], 83)?;
    let agent_out = tx.report(full_map.clone(), Some((&mut store, handle()?, 1)), ReportMode::Agent);
    assert!(!agent_out.contains(" complete\n"), "gapped run claimed complete: {agent_out}");
    assert!(agent_out.contains("capture truncated"), "{agent_out}");
    assert!(agent_out.contains("omitted 50 lines"), "{agent_out}");
    assert!(!agent_out.contains("other_test.go:10"), "crossed LineMap gap: {agent_out}");

    let triage_doc: Value = serde_json::from_str(&tx.report(
        full_map,
        Some((&mut store, handle()?, 2)),
        ReportMode::Triage,
    ))?;
    assert_eq!(triage_doc["truncated"], true);
    assert_eq!(triage_doc["drill_needed"], true);

    // 2. Partial JSON omission prevents `complete` compact fold and discloses omission.
    let partial_log = format!(
        "{}ERROR connect ECONNREFUSED\n[broxy: omitted malformed private JSON line]\n",
        "INFO 0001 status=200 ok\n".repeat(40)
    );
    let partial_tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(partial_log),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let partial_agent = partial_tx.report_partial(
        LineMap::default(),
        1,
        Some((&mut store, handle()?, 3)),
        ReportMode::Agent,
    );
    assert!(!partial_agent.contains(" complete\n"), "{partial_agent}");
    assert!(
        partial_agent.contains("partial output: omitted 1 malformed private JSON line"),
        "{partial_agent}"
    );
    assert!(partial_agent.contains("ECONNREFUSED"));

    // 3. Store truncation prevents `complete` compact fold and discloses retained range.
    let mut tiny_store = LogStore::with_config(LogStoreConfig {
        max_total_bytes: 120,
        ..Default::default()
    });
    let trunc_tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(format!(
            "{}ERROR connect ECONNREFUSED\n",
            "INFO 0001 status=200 ok\n".repeat(30)
        )),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let tiny_agent = trunc_tx.report(
        LineMap::default(),
        Some((&mut tiny_store, handle()?, 4)),
        ReportMode::Agent,
    );
    assert!(!tiny_agent.contains(" complete\n"), "{tiny_agent}");
    assert!(tiny_agent.contains("store truncated"), "{tiny_agent}");

    // 4. Exit status changes are always preserved across Success, ExitCode, Signal, SpawnFailed.
    for (outcome, expected) in [
        (ExitOutcome::ExitCode(2), "FAILED (exit code 2)"),
        (ExitOutcome::Signal(9), "FAILED (signal 9)"),
        (ExitOutcome::SpawnFailed, "FAILED (spawn failed)"),
    ] {
        let status_tx = RedactedTranscript {
            capture: TranscriptCapture::Combined(format!(
                "{}INFO final ok\n",
                "INFO 0001 status=200 ok\n".repeat(20)
            )),
            outcome,
            truncated: false,
        };
        let out = status_tx.report(
            LineMap::default(),
            Some((&mut store, handle()?, 5)),
            ReportMode::Agent,
        );
        assert!(out.starts_with(expected), "lost status {expected}: {out}");
    }
    Ok(())
}

#[test]
fn broad_reads_and_negative_controls_stay_intact_without_false_positives() -> Result {
    let mut store = LogStore::new();
    let handle = || RefHandle::build(RefKind::Log, "abcdef0123456789", b"log");

    // 1. Broad read: 10 KiB git diff stays 100% verbatim in Agent mode.
    let mut diff = String::from("diff --git a/src/lib.rs b/src/lib.rs\n@@ -1,4 +1,4 @@\n");
    for i in 1..=200usize {
        diff.push_str(&format!("+let line_{i:03} = compute_value({i});\n"));
    }
    assert!(diff.len() < 16 * 1024);
    let diff_tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(diff.clone()),
        outcome: ExitOutcome::Success,
        truncated: false,
    };
    let diff_out = diff_tx.report(
        LineMap::default(),
        Some((&mut store, handle()?, 1)),
        ReportMode::Agent,
    );
    assert_eq!(diff_out, diff, "broad diff read must remain verbatim");

    // 2. Broad read: warnings list (<= 16 KiB) keeps every warning intact.
    let mut warnings = String::new();
    for i in 1..=80usize {
        warnings.push_str(&format!(
            "warning: unused variable `v_{i:02}` at crates/app/src/lib.rs:{i}:9\n"
        ));
    }
    let warn_tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(warnings.clone()),
        outcome: ExitOutcome::Success,
        truncated: false,
    };
    let warn_out = warn_tx.report(
        LineMap::default(),
        Some((&mut store, handle()?, 2)),
        ReportMode::Agent,
    );
    assert_eq!(warn_out, warnings, "warnings must never be folded away");

    // 3. Vault handles inside INFO lines break routine telemetry runs; clean anchors survive verbatim
    // while secret keys are scrubbed without absorbing the line into surrounding runs.
    let sha_ref = RefHandle::build(RefKind::Sha256, "1122334455667788", b"sha")?;
    let mut ref_log = String::new();
    for i in 1..=20usize {
        ref_log.push_str(&format!("INFO {i:04} worker=0 status=200 ok\n"));
    }
    ref_log.push_str(&format!("INFO 0021 digest={} status=200 ok\n", sha_ref.as_str()));
    for i in 22..=40usize {
        ref_log.push_str(&format!("INFO {i:04} worker=0 status=200 ok\n"));
    }
    let ref_tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(ref_log),
        outcome: ExitOutcome::Success,
        truncated: false,
    };
    let ref_out = ref_tx.report(
        LineMap::default(),
        Some((&mut store, handle()?, 3)),
        ReportMode::Agent,
    );
    assert!(ref_out.contains(sha_ref.as_str()), "vault ref absorbed: {ref_out}");
    assert!(ref_out.contains("L1..20 [x20 ~]"));
    assert!(ref_out.contains("L22..40 [x19 ~]"));

    // 4. Negative controls: benign rows must produce 0 errors in Digest & Triage.
    for benign in [
        "FAILED: 0",
        "0 failed, 0 errors",
        "E   ordinary info note",
        "=== RUN   TestAlpha\n--- PASS: TestAlpha (0.01s)\n",
        "tests/test_a.py::test_ok PASSED [100%]\n",
        "PASS tests/auth.test.ts\n",
        "[12/40] Building CXX object foo.o\n",
        "INFO 0001 0 requests timed out status=200\n",
    ] {
        let d = build_digest(benign, "", &DigestConfig::default());
        assert_eq!(d.unique_errors, 0, "false positive in digest: {benign:?}");
        let doc: Value = serde_json::from_str(&triage_transcript(
            benign,
            ExitOutcome::Success,
            None,
        ))?;
        assert_eq!(doc["error_lines"], 0, "false positive in triage: {benign:?}");
    }

    // 5. Triage extracts Python Traceback deepest file/line without duplicate UNCLASSIFIED frame,
    // and extracts rustc indented `found enum` + Go `ledger_test.go:42` + pytest `E assert`.
    let tb = concat!(
        "Traceback (most recent call last):\n",
        "  File \"src/app/runner.py\", line 84, in execute\n",
        "    return parse_rate(raw)\n",
        "  File \"src/app/parser.py\", line 27, in parse_rate\n",
        "    return int(raw)\n",
        "ValueError: invalid rate for tenant helvetia_bank\n",
    );
    let tb_json = triage_transcript(tb, ExitOutcome::ExitCode(1), None);
    assert!(!tb_json.contains("helvetia_bank"), "leaked in traceback triage: {tb_json}");
    let tb_doc: Value = serde_json::from_str(&tb_json)?;
    assert_eq!(tb_doc["unclassified_errors"], 0, "{tb_json}");
    assert_eq!(tb_doc["unique_frames"], 1, "{tb_json}");
    assert_eq!(tb_doc["frames"][0]["code"], "VALUE_ERROR", "{tb_json}");
    assert_eq!(tb_doc["frames"][0]["file"], "src/app/parser.py", "{tb_json}");
    assert_eq!(tb_doc["frames"][0]["line"], 27, "{tb_json}");
    assert_eq!(tb_doc["drill_needed"], false, "{tb_json}");

    let rustc_triage: Value = serde_json::from_str(&triage_transcript(
        rustc_full_block(),
        ExitOutcome::ExitCode(101),
        None,
    ))?;
    assert_eq!(rustc_triage["frames"][0]["code"], "E0308");
    assert!(
        rustc_triage["frames"][0]["excerpt"]
            .as_str()
            .is_some_and(|e| e.contains("found enum") || e.contains("expected `Result")),
        "{rustc_triage}"
    );

    let go_triage: Value = serde_json::from_str(&triage_transcript(
        "=== RUN   TestLedgerBalance\n    ledger_test.go:42: expected 42, got -58\n--- FAIL: TestLedgerBalance (0.01s)\n",
        ExitOutcome::ExitCode(1),
        None,
    ))?;
    assert_eq!(go_triage["frames"][0]["code"], "TEST_FAILED", "{go_triage}");
    assert_eq!(go_triage["frames"][0]["file"], "ledger_test.go", "{go_triage}");
    assert_eq!(go_triage["frames"][0]["line"], 42, "{go_triage}");
    Ok(())
}

#[test]
fn adversarial_regressions_privacy_multiframe_pytest_split_key_and_zero_ratio() -> Result {
    let mut store = LogStore::new();
    let handle = || RefHandle::build(RefKind::Log, "1234567890abcdef", b"log");

    // 1. Bare hostname with digits (`prod-01.acme.net`) inside INFO telemetry run MUST NOT leak
    // after template `#` normalization (scrub must run BEFORE template normalization!).
    let mut host_log = String::new();
    for i in 1..=25usize {
        host_log.push_str(&format!(
            "INFO {i:04} connected prod-0{}.acme.net ops@acme.example status=200 ok\n",
            i % 9
        ));
    }
    host_log.push_str("ERROR connect ECONNREFUSED\n");
    let host_tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(host_log),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let host_out = host_tx.report(
        LineMap::default(),
        Some((&mut store, handle()?, 1)),
        ReportMode::Agent,
    );
    for private in ["acme.net", "acme.example", "prod-0"] {
        assert!(!host_out.contains(private), "leaked {private} in:\n{host_out}");
    }
    assert!(host_out.contains("<host>") && host_out.contains("<email>"), "{host_out}");
    assert!(host_out.contains("ECONNREFUSED") && host_out.contains("complete\n"));

    // 2. Multi-frame pytest failure with intermediate `tests/test_parser.py:12:` + `_ _ _ _ _`
    // keeps BOTH the test banner and the inner failing line in Digest.
    let multi_pytest = format!(
        "{}{}",
        unfoldable_filler(320),
        concat!(
            "______________________________ test_parse_payload ______________________________\n\n",
            "    def test_parse_payload():\n",
            ">       parse_payload(\"{bad\")\n\n",
            "tests/test_parser.py:12:\n",
            "_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _\n\n",
            "    def parse_payload(raw):\n",
            ">       return json.loads(raw)\n",
            "               ^^^^^^^^^^^^^^^\n",
            "E       json.decoder.JSONDecodeError: Expecting value: line 1 column 1 (char 0)\n\n",
            "src/app/parser.py:27: JSONDecodeError\n",
        )
    );
    let mp_tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(multi_pytest),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let mp_out = mp_tx.report(
        LineMap::default(),
        Some((&mut store, handle()?, 2)),
        ReportMode::Agent,
    );
    for fact in [
        "test_parse_payload",
        "tests/test_parser.py:12:",
        "return json.loads(raw)",
        "JSONDecodeError",
        "src/app/parser.py:27: JSONDecodeError",
    ] {
        assert!(mp_out.contains(fact), "multi-frame pytest lost {fact}:\n{mp_out}");
    }

    // 3. `detail=` split right across byte 237 (`det|ail=...`) is still extracted in Digest.
    let prefix_len = 234usize;
    let pad = "a".repeat(prefix_len - "ERROR ".len());
    let split_line = format!(
        "ERROR {pad}detail=\"pool exhausted at src/db/pool.rs:99:4\" status=503\n"
    );
    let split_log = format!("{}{split_line}", unfoldable_filler(320));
    let split_digest = build_digest(&split_log, "", &DigestConfig::default());
    assert!(
        split_digest.digest.contains("pool exhausted at src/db/pool.rs:99:4"),
        "split detail key missed:\n{}",
        split_digest.digest
    );

    // 4. Positive control: `FAILED 0/5 checks` is a real failure, never suppressed as zero count.
    let ratio_fail = build_digest("FAILED 0/5 checks\n", "", &DigestConfig::default());
    assert_eq!(ratio_fail.unique_errors, 1, "{}", ratio_fail.digest);
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(64)))]

    #[test]
    fn agent_first_answer_preserves_dispersed_facts_privacy_and_loss_disclosure(
        before in 4usize..80,
        between in 4usize..80,
        after in 4usize..80,
        tenant in "[a-z]{4,10}_corp",
        host_idx in 1u8..9,
        gap in prop::option::of(5usize..80),
        code in prop::sample::select(vec![1i32, 2, 101]),
    ) {
        let mut raw = String::new();
        for i in 1..=before {
            raw.push_str(&format!(
                "INFO {i:04} worker=0 host=node-0{host_idx}.acme.net tenant={tenant} status=200 ok\n"
            ));
        }
        raw.push_str(&format!("WARN upstream HTTP 503 for tenant {tenant}\n"));
        for i in 1..=between {
            raw.push_str(&format!(
                "INFO {i:04} worker=1 host=node-0{host_idx}.acme.net tenant={tenant} status=200 ok\n"
            ));
        }
        raw.push_str("ERROR connect ECONNREFUSED at crates/net/src/dial.rs:19:5\n");
        for i in 1..=after {
            raw.push_str(&format!(
                "INFO {i:04} worker=2 host=node-0{host_idx}.acme.net tenant={tenant} status=200 ok\n"
            ));
        }

        let line_count = raw.lines().count();
        let jumps = match gap {
            Some(skip) => vec![(before + 1, skip)],
            None => Vec::new(),
        };
        let map = LineMap::new(jumps, line_count).expect("valid map");
        let mut store = LogStore::new();
        let handle = RefHandle::build(RefKind::Log, "0123456789abcdef", b"log").expect("handle");
        let tx = RedactedTranscript {
            capture: TranscriptCapture::Combined(raw),
            outcome: ExitOutcome::ExitCode(code),
            truncated: false,
        };
        let out = tx.report(map, Some((&mut store, handle, 1)), ReportMode::Agent);

        prop_assert!(out.contains(&format!("FAILED (exit code {code})")), "{}", out);
        prop_assert!(out.contains("HTTP 503"), "{}", out);
        prop_assert!(out.contains("ECONNREFUSED"), "{}", out);
        prop_assert!(out.contains("crates/net/src/dial.rs:19:5"), "{}", out);
        prop_assert!(out.len() <= 16 * 1024, "len={}", out.len());
        if gap.is_some() {
            prop_assert!(!out.contains(" complete\n"), "gapped claimed complete: {}", out);
            prop_assert!(out.contains("capture truncated"), "missing truncation notice: {}", out);
        } else {
            prop_assert!(out.contains(" complete\n"), "missing complete marker: {}", out);
            prop_assert!(!out.contains(&tenant), "leaked {} in {}", tenant, out);
            prop_assert!(!out.contains("acme.net"), "leaked acme.net in {}", out);
        }
    }
}
