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

#[derive(Debug, Clone, PartialEq, Eq)]
enum Resolution {
    FirstRun,
    ResolvedByDrill {
        followup_calls: usize,
        followup_bytes: usize,
    },
    IncompleteAfterDrill {
        followup_calls: usize,
        followup_bytes: usize,
        missing_facts: Vec<&'static str>,
    },
}

struct Measured {
    name: &'static str,
    raw_bytes: usize,
    first_bytes: usize,
    resolution: Resolution,
    leaked_forbidden: bool,
}

impl Measured {
    const fn sufficient_first_run(&self) -> bool {
        matches!(self.resolution, Resolution::FirstRun)
    }

    const fn sufficient_after_drill(&self) -> bool {
        matches!(
            self.resolution,
            Resolution::FirstRun | Resolution::ResolvedByDrill { .. }
        )
    }

    const fn followup_calls(&self) -> usize {
        match &self.resolution {
            Resolution::FirstRun => 0,
            Resolution::ResolvedByDrill { followup_calls, .. }
            | Resolution::IncompleteAfterDrill { followup_calls, .. } => *followup_calls,
        }
    }

    const fn followup_bytes(&self) -> usize {
        match &self.resolution {
            Resolution::FirstRun => 0,
            Resolution::ResolvedByDrill { followup_bytes, .. }
            | Resolution::IncompleteAfterDrill { followup_bytes, .. } => *followup_bytes,
        }
    }

    /// Anti-false-win guard: an incomplete drill MUST NOT be counted as a resolved total cost.
    const fn counted_total_bytes(&self) -> Option<usize> {
        match self.resolution {
            Resolution::FirstRun => Some(self.first_bytes),
            Resolution::ResolvedByDrill { followup_bytes, .. } => {
                Some(self.first_bytes + followup_bytes)
            }
            Resolution::IncompleteAfterDrill { .. } => None,
        }
    }
}

struct MatrixSummary {
    scenarios: usize,
    first_run_ok: usize,
    followup_calls: usize,
    first_bytes: usize,
    drill_bytes: usize,
    total_raw: usize,
    total_out: usize,
    leaks: usize,
}

fn aggregate_matrix(
    results: &[Measured],
) -> std::result::Result<MatrixSummary, Vec<(&'static str, Vec<&'static str>)>> {
    let mut incomplete = Vec::new();
    let mut summary = MatrixSummary {
        scenarios: results.len(),
        first_run_ok: 0,
        followup_calls: 0,
        first_bytes: 0,
        drill_bytes: 0,
        total_raw: 0,
        total_out: 0,
        leaks: 0,
    };
    for m in results {
        let Some(counted_out) = m.counted_total_bytes() else {
            let missing = match &m.resolution {
                Resolution::IncompleteAfterDrill { missing_facts, .. } => missing_facts.clone(),
                Resolution::FirstRun | Resolution::ResolvedByDrill { .. } => Vec::new(),
            };
            incomplete.push((m.name, missing));
            continue;
        };
        summary.total_raw += m.raw_bytes;
        summary.first_bytes += m.first_bytes;
        summary.drill_bytes += m.followup_bytes();
        summary.total_out += counted_out;
        summary.followup_calls += m.followup_calls();
        summary.first_run_ok += usize::from(m.sufficient_first_run());
        summary.leaks += usize::from(m.leaked_forbidden);
    }
    if !incomplete.is_empty() {
        return Err(incomplete);
    }
    Ok(summary)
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
    measure_with_first(s, first, &mut store, &key)
}

fn measure_with_first(
    s: &Scenario,
    first: String,
    store: &mut LogStore,
    key: &str,
) -> Result<Measured> {
    let first_bytes = first.len();
    let leaked_forbidden = s.forbidden.iter().any(|secret| first.contains(secret));
    let missing: Vec<&'static str> = s
        .required_facts
        .iter()
        .copied()
        .filter(|fact| !first.contains(fact))
        .collect();
    if missing.is_empty() {
        return Ok(Measured {
            name: s.name,
            raw_bytes: s.raw.len(),
            first_bytes,
            resolution: Resolution::FirstRun,
            leaked_forbidden,
        });
    }

    let mut followup_calls = 0usize;
    let mut followup_bytes = 0usize;
    let mut drill_text = String::new();
    let view = LogView::Grep {
        pattern: s.drill_pattern.to_owned(),
        max_matches: 10,
        from: NonZeroUsize::MIN,
        context: Context::try_from(4)?,
        output: ViewFormat::Numbered(ByteBudget::try_from(16 * 1024)?),
    };
    let page = store.view_at(key, view, 2)?;
    followup_calls += 1;
    followup_bytes += page.text.len()
        + page
            .truncation_notice
            .as_deref()
            .map_or(0, |n| n.len() + "broxy: \n".len());
    drill_text.push_str(&page.text);

    if missing.iter().any(|f| !drill_text.contains(f))
        && let Some((a, b)) = s.drill_slice
    {
        let slice = store.view_at(
            key,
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
        drill_text.push_str(&slice.text);
    }

    let still_missing: Vec<&'static str> = missing
        .into_iter()
        .filter(|fact| !drill_text.contains(fact))
        .collect();
    let resolution = if still_missing.is_empty() {
        Resolution::ResolvedByDrill {
            followup_calls,
            followup_bytes,
        }
    } else {
        Resolution::IncompleteAfterDrill {
            followup_calls,
            followup_bytes,
            missing_facts: still_missing,
        }
    };
    Ok(Measured {
        name: s.name,
        raw_bytes: s.raw.len(),
        first_bytes,
        resolution,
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
    let mut results = Vec::with_capacity(scenarios.len());

    for s in &scenarios {
        let m = measure_agent_scenario(s)?;
        let total = m.counted_total_bytes().expect("scenario must resolve all required facts");
        let (whole, frac) = ratio_tenths(m.raw_bytes, total);
        println!(
            "scenario={:<34} raw={:>7} first={:>5} drill_calls={} drill_bytes={:>5} total={:>5} first_ok={} after_ok={} leak={} ratio={:>4}.{frac}x",
            s.name,
            m.raw_bytes,
            m.first_bytes,
            m.followup_calls(),
            m.followup_bytes(),
            total,
            m.sufficient_first_run(),
            m.sufficient_after_drill(),
            m.leaked_forbidden,
            whole
        );
        results.push(m);
    }

    let summary = aggregate_matrix(&results)
        .map_err(|bad| format!("incomplete drill scenarios cannot count: {bad:?}"))?;
    let (whole, frac) = ratio_tenths(summary.total_raw, summary.total_out);
    println!(
        "SUMMARY scenarios={} first_run_ok={}/{} after_drill_ok={}/{} followup_calls={} first_bytes={} drill_bytes={} total_raw={} total_out={} leaks={} ratio={whole}.{frac}x",
        summary.scenarios,
        summary.first_run_ok,
        summary.scenarios,
        summary.scenarios,
        summary.scenarios,
        summary.followup_calls,
        summary.first_bytes,
        summary.drill_bytes,
        summary.total_raw,
        summary.total_out,
        summary.leaks,
    );
    assert_eq!(summary.leaks, 0, "private entity leaked in first output");
    assert_eq!(summary.first_run_ok, scenarios.len());
    assert_eq!(summary.followup_calls, 0);
    assert!(
        summary.total_raw >= summary.total_out.saturating_mul(10),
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
    assert!(m.sufficient_first_run());
    assert_eq!(m.followup_calls(), 0);
    let total = m.counted_total_bytes().expect("resolved");
    let (whole, frac) = ratio_tenths(m.raw_bytes, total);
    println!(
        "LIMIT_FLOOR scenario={} raw={} total={} ratio={whole}.{frac}x (10x impossible without dropping proof)",
        s.name,
        m.raw_bytes,
        total,
    );
    assert!(
        m.raw_bytes < total.saturating_mul(2),
        "dense small proof cannot compress 10x: {whole}.{frac}x"
    );
    Ok(())
}

#[test]
fn boundary_around_16kib_is_predictable_and_never_drops_evidence() -> Result {
    let mut store = LogStore::new();
    let handle = || RefHandle::build(RefKind::Log, "0123456789abcdef", b"log");

    // 1. Noisy diagnostic logs crossing 16 KiB stay smoothly in compact mode with explicit fold metadata.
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
        assert!(
            out.contains(&format!("folded={count} summarized (full log stored)\n")),
            "count={count} out={out}"
        );
        assert!(!out.contains(" complete\n"), "misleading complete: {out}");
        assert!(out.contains("status=200") && out.contains("latency=4ms") && out.contains("errors=0"));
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
    assert!(!agent_out.contains("(full log stored)"), "gapped run claimed full store: {agent_out}");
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
    assert!(!partial_agent.contains("(full log stored)"), "{partial_agent}");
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
    assert!(!tiny_agent.contains("(full log stored)"), "{tiny_agent}");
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
    assert!(
        host_out.contains("ECONNREFUSED")
            && host_out.contains("folded=25 summarized (full log stored)\n")
            && !host_out.contains(" complete\n"),
        "{host_out}"
    );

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
            prop_assert!(!out.contains("(full log stored)"), "gapped claimed full store: {}", out);
            prop_assert!(out.contains("capture truncated"), "missing truncation notice: {}", out);
        } else {
            prop_assert!(out.contains("(full log stored)\n"), "missing honest store marker: {}", out);
            prop_assert!(!out.contains(" complete\n"), "misleading complete marker: {}", out);
            prop_assert!(!out.contains(&tenant), "leaked {} in {}", tenant, out);
            prop_assert!(!out.contains("acme.net"), "leaked acme.net in {}", out);
        }
    }
}

fn run_agent_online(raw: String, outcome: ExitOutcome, seed: &str) -> Result<String> {
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, seed, b"log")?;
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(raw),
        outcome,
        truncated: false,
    };
    Ok(tx.report(LineMap::default(), Some((&mut store, handle, 1)), ReportMode::Agent))
}

#[test]
fn regression_checkmark_and_numbered_step_lines_are_never_folded_away() -> Result {
    let checks = concat!(
        "✓ settled invoice 101 balance=1000\n",
        "✓ settled invoice 102 balance=-58\n",
        "✓ settled invoice 103 balance=4200\n",
        "✔ migrated table ledger rows=97\n",
        "✔ verified checksum=deadbeef\n",
    );
    let out_checks = run_agent_online(checks.to_owned(), ExitOutcome::Success, "1111222233334444")?;
    for fact in [
        "balance=1000",
        "balance=-58",
        "balance=4200",
        "rows=97",
        "checksum=deadbeef",
    ] {
        assert!(out_checks.contains(fact), "✓ line erased {fact}:\n{out_checks}");
    }
    assert!(!out_checks.contains(" complete\n"), "misleading complete:\n{out_checks}");

    let steps = concat!(
        "[1/4] exported 17 rows to release.csv\n",
        "[2/4] reconciled balance=-58 delta=-158\n",
        "[3/4] applied migration 0042_idx\n",
        "[4/4] verified sha=cafebabe\n",
    );
    let out_steps = run_agent_online(steps.to_owned(), ExitOutcome::Success, "2222333344445555")?;
    for fact in ["17 rows", "balance=-58", "0042_idx", "sha=cafebabe"] {
        assert!(out_steps.contains(fact), "[n/m] erased {fact}:\n{out_steps}");
    }
    Ok(())
}

#[test]
fn regression_pass_and_pytest_extra_payload_lines_are_never_folded_away() -> Result {
    let pass_extra = concat!(
        "PASS src/ledger.ts balance=1000\n",
        "PASS src/ledger.ts balance=-58\n",
        "PASS src/ledger.ts expected=42 actual=99\n",
        "PASS tests/auth.test.ts warnings=2 duration=14.2s\n",
        "PASS tests/pay.test.ts extra=keep_me\n",
        "PASS tests/net.test.ts extra=also_keep\n",
        "PASS src/alpha.ts\n",
        "PASS src/beta.ts\n",
        "PASS src/gamma.ts\n",
    );
    let out_pass = run_agent_online(pass_extra.to_owned(), ExitOutcome::Success, "3333444455556666")?;
    for fact in [
        "balance=1000",
        "balance=-58",
        "actual=99",
        "warnings=2",
        "keep_me",
        "also_keep",
        "src/alpha.ts",
        "src/beta.ts",
        "src/gamma.ts",
    ] {
        assert!(out_pass.contains(fact), "PASS ... erased {fact}:\n{out_pass}");
    }

    let pytest_extra = concat!(
        "tests/a.py::test_one PASSED [result=42] extra\n",
        "tests/a.py::test_two PASSED [balance=-58] ok\n",
        "tests/a.py::test_three PASSED [100%] warnings=3\n",
        "tests/a.py::test_four SKIPPED (missing_flag=7) [ 99%]\n",
    );
    let out_pytest = run_agent_online(pytest_extra.to_owned(), ExitOutcome::Success, "4444555566667777")?;
    for fact in ["result=42", "balance=-58", "warnings=3", "missing_flag=7"] {
        assert!(out_pytest.contains(fact), "pytest PASSED erased {fact}:\n{out_pytest}");
    }
    Ok(())
}

#[test]
fn regression_telemetry_balances_and_source_lines_are_never_hidden() -> Result {
    let mut bal_log = String::new();
    for i in 1..=15usize {
        bal_log.push_str(&format!("INFO {i:04} worker=0 balance=1000 status=200 ok\n"));
    }
    bal_log.push_str("INFO 0016 worker=0 balance=-58 status=200 ok\n");
    bal_log.push_str("INFO 0017 worker=0 balance=42 status=200 ok\n");
    for i in 18..=32usize {
        bal_log.push_str(&format!("INFO {i:04} worker=0 balance=1000 status=200 ok\n"));
    }
    let out_bal = run_agent_online(bal_log, ExitOutcome::Success, "5555666677778888")?;
    for fact in ["balance=-58", "balance=42", "balance=1000"] {
        assert!(out_bal.contains(fact), "balance fact lost ({fact}):\n{out_bal}");
    }
    assert!(!out_bal.contains("balance=#"), "balance erased to #:\n{out_bal}");
    assert!(!out_bal.contains(" complete\n"), "misleading complete:\n{out_bal}");

    let src_lines = concat!(
        "DEBUG checked crates/app/src/lib.rs:12 ok\n",
        "DEBUG checked crates/app/src/lib.rs:42 ok\n",
        "DEBUG checked crates/app/src/lib.rs:99 ok\n",
        "TRACE scanned crates/app/src/main.rs:7 ok\n",
        "TRACE scanned crates/app/src/main.rs:88 ok\n",
        "TRACE scanned crates/app/src/main.rs:105 ok\n",
    );
    let out_src = run_agent_online(src_lines.to_owned(), ExitOutcome::Success, "6666777788889999")?;
    for fact in [
        "lib.rs:12",
        "lib.rs:42",
        "lib.rs:99",
        "main.rs:7",
        "main.rs:88",
        "main.rs:105",
    ] {
        assert!(out_src.contains(fact), "source line lost ({fact}):\n{out_src}");
    }
    Ok(())
}

#[test]
fn regression_telemetry_statuses_latency_spikes_waits_and_counts_are_never_hidden() -> Result {
    let mut status_lat_log = String::new();
    let mut seq = 1usize;
    for i in 1..=80usize {
        let lat = (i % 9) + 4;
        status_lat_log.push_str(&format!(
            "INFO {seq:04} worker={} status=200 latency={lat}ms errors=0 ok\n",
            i % 4
        ));
        seq += 1;
        if i == 25 {
            status_lat_log.push_str(&format!(
                "INFO {seq:04} worker=1 status=301 latency=6ms errors=0 ok\n"
            ));
            seq += 1;
        } else if i == 50 {
            status_lat_log.push_str(&format!(
                "INFO {seq:04} worker=2 status=200 latency=4820ms errors=0 ok\n"
            ));
            seq += 1;
        } else if i == 70 {
            status_lat_log.push_str(&format!(
                "INFO {seq:04} worker=3 status=204 latency=5ms errors=0 ok\n"
            ));
            seq += 1;
        }
    }
    let out_sl = run_agent_online(status_lat_log, ExitOutcome::Success, "777788889999aaaa")?;
    for fact in [
        "status=301",
        "latency=4820ms",
        "status=204",
        "status=200",
        "latency=4..12ms",
        "errors=0",
    ] {
        assert!(out_sl.contains(fact), "status/latency anomaly lost ({fact}):\n{out_sl}");
    }
    assert!(!out_sl.contains("status=#"), "status erased to #:\n{out_sl}");
    assert!(!out_sl.contains("latency=#"), "latency erased to #:\n{out_sl}");
    assert!(!out_sl.contains("errors=#"), "errors erased to #:\n{out_sl}");
    assert!(!out_sl.contains(" complete\n"), "misleading complete:\n{out_sl}");
    assert!(out_sl.contains("summarized (full log stored)\n"), "{out_sl}");

    let exp_wait_cnt = concat!(
        "INFO 0001 expected=100 actual=100 wait=50ms rows=50 warnings=0 retries=0\n",
        "INFO 0002 expected=100 actual=100 wait=50ms rows=50 warnings=0 retries=0\n",
        "INFO 0003 expected=100 actual=97 wait=250ms rows=0 warnings=3 retries=4\n",
        "INFO 0004 expected=100 actual=100 wait=50ms rows=50 warnings=0 retries=0\n",
    );
    let out_ewc = run_agent_online(exp_wait_cnt.to_owned(), ExitOutcome::Success, "88889999aaaabbbb")?;
    for fact in ["actual=97", "wait=250ms", "rows=0", "warnings=3", "retries=4"] {
        assert!(out_ewc.contains(fact), "expectation/wait/count/warn lost ({fact}):\n{out_ewc}");
    }

    // Mixed-unit TRACE latency spike (`500us` baseline + one `25ms` outlier) must break out literally.
    let mut trace_mix = String::new();
    for i in 1..=30usize {
        trace_mix.push_str(&format!("[TRACE] {i:04} worker=0 status=200 latency=500us ok\n"));
        if i == 15 {
            trace_mix.push_str("[TRACE] 0016 worker=0 status=200 latency=25ms ok\n");
        }
    }
    let out_trace = run_agent_online(trace_mix, ExitOutcome::Success, "88889999aaaabbbc")?;
    assert!(out_trace.contains("latency=25ms"), "mixed-unit TRACE spike lost:\n{out_trace}");
    assert!(out_trace.contains("latency=500us"), "baseline unit lost:\n{out_trace}");
    Ok(())
}

#[test]
fn regression_refused_folding_never_leaks_private_entities_small_or_large() -> Result {
    let refused_small = concat!(
        "2026-12-26T07:00:01Z INFO tenant=helvetia_bank prod-01.acme.net balance=100 ok\n",
        "2026-12-26 07:00:02 [DEBUG] host=db.acme.internal:5432 actual=97 ok\n",
        "2026-12-26T07:00:03Z INFO tenant=helvetia_bank ops@acme.example balance=-58 ok\n",
        "ERROR connect ECONNREFUSED host=db.acme.internal:5432\n",
    );
    let out_rs = run_agent_online(refused_small.to_owned(), ExitOutcome::ExitCode(1), "9999aaaabbbbcccc")?;
    for secret in ["helvetia_bank", "acme.net", "acme.example", "db.acme.internal"] {
        assert!(!out_rs.contains(secret), "leaked {secret} on refused small fold:\n{out_rs}");
    }
    for fact in ["balance=100", "actual=97", "balance=-58", "ECONNREFUSED", ":5432"] {
        assert!(out_rs.contains(fact), "lost {fact} on refused small fold:\n{out_rs}");
    }

    let mut refused_large = String::new();
    for i in 1..=400usize {
        refused_large.push_str(&format!(
            "INFO {i:04} tenant=helvetia_bank prod-0{}.acme.net balance={} ok\n",
            i % 9,
            1000 + i
        ));
    }
    refused_large.push_str("ERROR connect ECONNREFUSED host=db.acme.internal:5432\n");
    assert!(refused_large.len() > 16 * 1024);
    let out_rl = run_agent_online(refused_large, ExitOutcome::ExitCode(1), "aaaabbbbccccdddd")?;
    for secret in ["helvetia_bank", "acme.net", "db.acme.internal"] {
        assert!(!out_rl.contains(secret), "leaked {secret} on refused large fold:\n{out_rl}");
    }
    assert!(out_rl.contains("ECONNREFUSED") && out_rl.contains(":5432"), "{out_rl}");
    assert!(out_rl.len() <= 16 * 1024, "overflowed 16 KiB: {}", out_rl.len());
    Ok(())
}

#[test]
fn needle_in_haystack_10x_compression_and_irreducible_varying_facts_limit() -> Result {
    // 1. Achievable >10x reduction while preserving EVERY injected needle in routine telemetry.
    let mut haystack = String::new();
    let mut seq = 1usize;
    for i in 1..=300usize {
        let lat = (i % 11) + 2;
        haystack.push_str(&format!(
            "2026-12-26T07:00:{:02}Z INFO {seq:04} worker={} tenant=helvetia_bank status=200 latency={lat}ms errors=0 warnings=0 ok\n",
            i % 60,
            i % 8
        ));
        seq += 1;
        if i == 80 {
            haystack.push_str(&format!(
                "2026-12-26T07:01:20Z INFO {seq:04} worker=3 tenant=helvetia_bank status=200 latency=4820ms errors=0 warnings=0 ok\n"
            ));
            seq += 1;
        } else if i == 160 {
            haystack.push_str(&format!(
                "2026-12-26T07:02:40Z INFO {seq:04} worker=5 tenant=helvetia_bank status=301 latency=5ms errors=0 warnings=0 ok\n"
            ));
            seq += 1;
        } else if i == 240 {
            haystack.push_str(&format!(
                "2026-12-26T07:04:00Z INFO {seq:04} worker=2 tenant=helvetia_bank status=200 latency=7ms errors=0 warnings=2 ok\n"
            ));
            seq += 1;
        }
    }
    let raw_len = haystack.len();
    let out = run_agent_online(haystack, ExitOutcome::Success, "bbbbccccddddeeee")?;
    for needle in [
        "latency=4820ms",
        "status=301",
        "warnings=2",
        "status=200",
        "latency=2..12ms",
        "errors=0",
        "warnings=0",
    ] {
        assert!(out.contains(needle), "needle/range missing ({needle}):\n{out}");
    }
    assert!(!out.contains("helvetia_bank"), "leaked tenant:\n{out}");
    assert!(out.contains("summarized (full log stored)\n") && !out.contains(" complete\n"));
    let (whole, frac) = ratio_tenths(raw_len, out.len());
    println!(
        "NEEDLE_BENCH raw={raw_len} out={} ratio={whole}.{frac}x (3 needles preserved, 0 leaks)",
        out.len()
    );
    assert!(
        raw_len >= out.len().saturating_mul(10),
        "expected >= 10x compression on 300-row telemetry haystack with 3 needles, got {whole}.{frac}x:\n{out}"
    );

    // 2. Irreducible empirical limit: 200 lines where EVERY line carries a distinct balance (<= 16 KiB).
    //    Zero silent erasure means 1.0x compression (all 200 distinct balances preserved verbatim).
    let mut distinct_balances = String::new();
    for i in 1..=200usize {
        distinct_balances.push_str(&format!(
            "INFO {i:04} worker=0 balance={} status=200 ok\n",
            1000 + i * 7
        ));
    }
    assert!(distinct_balances.len() < 16 * 1024);
    let raw_bal_len = distinct_balances.len();
    let out_bal = run_agent_online(distinct_balances.clone(), ExitOutcome::Success, "ccccddddeeeeffff")?;
    assert_eq!(out_bal, distinct_balances, "distinct balances must stay 100% verbatim");
    let (lw, lf) = ratio_tenths(raw_bal_len, out_bal.len());
    println!(
        "LIMIT_VARYING_FACTS raw={raw_bal_len} out={} ratio={lw}.{lf}x (10x impossible without erasing distinct balances)",
        out_bal.len()
    );
    Ok(())
}

#[test]
fn go_duration_outliers_exact_repeats_broad_reads_and_zero_controls() -> Result {
    // 1. Go test duration outlier breaks out while normal fast passing tests fold cleanly.
    let mut go_log = String::new();
    for i in 1..=40usize {
        go_log.push_str(&format!(
            "=== RUN   TestFast{i:03}\n--- PASS: TestFast{i:03} (0.00s)\n"
        ));
        if i == 20 {
            go_log.push_str("=== RUN   TestSlowLock\n--- PASS: TestSlowLock (12.40s)\n");
        }
    }
    let out_go = run_agent_online(go_log, ExitOutcome::Success, "1234abcd5678ef01")?;
    assert!(out_go.contains("TestSlowLock") && out_go.contains("(12.40s)"), "{out_go}");
    assert!(out_go.contains("go test ok [x20]"), "{out_go}");
    assert!(out_go.contains("summarized (full log stored)\n"), "{out_go}");

    // 2. Exact byte-identical diagnostic repeats fold losslessly with `exact` (not `summarized`).
    let exact_log = format!("{}ERROR connect ECONNREFUSED\n", "INFO poll ready\n".repeat(40));
    let out_exact = run_agent_online(exact_log, ExitOutcome::ExitCode(1), "2345bcde6789f012")?;
    assert!(
        out_exact.contains("folded=40 exact (full log stored)\n"),
        "expected lossless exact header:\n{out_exact}"
    );
    assert!(out_exact.contains("L1..40 [x40] INFO poll ready\n"), "{out_exact}");
    assert!(out_exact.contains("ECONNREFUSED"), "{out_exact}");

    // 3. Broad reads containing repeated identical code/JSON lines MUST stay 100% verbatim.
    let repeated_diff = concat!(
        "diff --git a/src/lib.rs b/src/lib.rs\n",
        "@@ -1,6 +1,6 @@\n",
        "+    }\n",
        "+    }\n",
        "+    }\n",
        "+    }\n",
        "+    }\n",
    );
    let out_diff = run_agent_online(repeated_diff.to_owned(), ExitOutcome::Success, "3456cdef78900123")?;
    assert_eq!(out_diff, repeated_diff, "repeated diff braces must not be folded");

    // 4. Offline privacy refusal guard: refused offline fold still scrubs private entities.
    let offline_refused = concat!(
        "2026-12-26T07:00:01Z INFO tenant=helvetia_bank balance=100 ok\n",
        "2026-12-26T07:00:02Z INFO tenant=helvetia_bank balance=-58 ok\n",
        "ERROR connect ECONNREFUSED host=db.acme.internal:5432\n",
    );
    let off_tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(offline_refused.to_owned()),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let out_off = off_tx.report(LineMap::default(), None, ReportMode::Agent);
    assert!(!out_off.contains("helvetia_bank") && !out_off.contains("db.acme.internal"), "{out_off}");
    assert!(out_off.contains("balance=100") && out_off.contains("balance=-58") && out_off.contains(":5432"), "{out_off}");

    // 5. Negative & zero controls: zero counters stay benign (0 errors in digest & triage) and never hide non-zero.
    for zero_line in [
        "INFO 0001 warnings=0 errors=0 retries=0 dropped=0 ok\n",
        "INFO 0 warnings\n",
        "INFO 0 retries\n",
    ] {
        let d = build_digest(zero_line, "", &DigestConfig::default());
        assert_eq!(d.unique_errors, 0, "false positive on zero control: {zero_line:?}");
        let doc: Value = serde_json::from_str(&triage_transcript(
            zero_line,
            ExitOutcome::Success,
            None,
        ))?;
        assert_eq!(doc["error_lines"], 0, "false positive in triage: {zero_line:?}");
    }

    // 6. Strict Go duration parser rejects NaN / inf / negative values so they stay literal.
    let weird_go = concat!(
        "=== RUN   TestA\n--- PASS: TestA (NaNs)\n",
        "=== RUN   TestB\n--- PASS: TestB (infs)\n",
        "=== RUN   TestC\n--- PASS: TestC (-1.00s)\n",
    );
    let out_weird = run_agent_online(weird_go.to_owned(), ExitOutcome::Success, "4567def089011234")?;
    assert_eq!(out_weird, weird_go, "non-finite/negative Go durations must stay literal");
    Ok(())
}

#[test]
fn measurement_rejects_incomplete_baseline_drill_as_false_win() -> Result {
    let raw = format!(
        "{}{}error: could not compile `app` (lib) due to 1 previous error\n",
        unfoldable_filler(320),
        rustc_full_block()
    );
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, "5678ef0190122345", b"log")?;
    let key = handle.as_str().to_owned();
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(raw.clone()),
        outcome: ExitOutcome::ExitCode(101),
        truncated: false,
    };
    let _ = tx.report(LineMap::default(), Some((&mut store, handle, 1)), ReportMode::Plain);

    // Simulated truncated baseline first output missing `help: try converting the value`.
    let incomplete_first =
        "FAILED (exit code 101) | L321 error[E0308]: mismatched types\n  --> crates/app/src/lib.rs:42:13\n"
            .to_owned();

    // A. Broken baseline drill (wrong pattern, no covering slice) fails to recover required facts ->
    //    MUST NOT count as resolved and aggregate_matrix MUST reject the batch.
    let broken_drill = Scenario {
        name: "baseline_broken_drill",
        raw: raw.clone(),
        outcome: ExitOutcome::ExitCode(101),
        required_facts: vec![
            "E0308",
            "crates/app/src/lib.rs:42:13",
            "help: try converting the value",
        ],
        forbidden: vec![],
        drill_pattern: "NONEXISTENT_PATTERN_XYZ",
        drill_slice: Some((1, 5)),
    };
    let bad = measure_with_first(&broken_drill, incomplete_first.clone(), &mut store, &key)?;
    assert!(!bad.sufficient_after_drill(), "broken drill must not be sufficient");
    assert_eq!(
        bad.counted_total_bytes(),
        None,
        "incomplete baseline drill must never count toward total bytes"
    );
    assert!(
        matches!(
            &bad.resolution,
            Resolution::IncompleteAfterDrill { missing_facts, .. }
                if missing_facts.contains(&"help: try converting the value")
        ),
        "expected missing fact recorded: {:?}",
        bad.resolution
    );
    assert!(
        aggregate_matrix(&[bad]).is_err(),
        "aggregate_matrix must reject any batch containing an incomplete drill"
    );

    // B. Working baseline drill genuinely recovers the missing fact and accounts for full drill cost.
    let working_drill = Scenario {
        name: "baseline_working_drill",
        raw,
        outcome: ExitOutcome::ExitCode(101),
        required_facts: vec![
            "E0308",
            "crates/app/src/lib.rs:42:13",
            "help: try converting the value",
        ],
        forbidden: vec![],
        drill_pattern: "E0308",
        drill_slice: Some((321, 345)),
    };
    let good = measure_with_first(&working_drill, incomplete_first, &mut store, &key)?;
    assert!(good.sufficient_after_drill());
    assert!(good.followup_calls() >= 1 && good.followup_bytes() > 0);
    let total = good.counted_total_bytes().expect("resolved drill counts");
    assert_eq!(total, good.first_bytes + good.followup_bytes());
    let summary = aggregate_matrix(&[good]).expect("valid resolved drill aggregates");
    assert_eq!(summary.followup_calls, 2);
    assert_eq!(summary.total_out, total);
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(64)))]

    #[test]
    fn zero_silent_loss_preserves_needles_and_privacy_across_random_logs(
        before in 4usize..40,
        after in 4usize..40,
        needle_kind in 0u8..9,
        tenant in "[a-z]{4,10}_corp",
    ) {
        let mut raw = String::new();
        let mut seq = 1usize;
        for i in 0..before {
            raw.push_str(&format!(
                "INFO {seq:04} worker={} tenant={tenant} status=200 latency={}ms errors=0 warnings=0 ok\n",
                i % 4,
                (i % 7) + 4
            ));
            seq += 1;
        }
        let (needle_line, needle_fact) = match needle_kind {
            0 => (format!("INFO {seq:04} worker=1 tenant={tenant} status=200 latency=4820ms errors=0 warnings=0 ok\n"), "latency=4820ms"),
            1 => (format!("INFO {seq:04} worker=1 tenant={tenant} status=301 latency=6ms errors=0 warnings=0 ok\n"), "status=301"),
            2 => (format!("INFO {seq:04} worker=1 tenant={tenant} status=200 latency=6ms errors=0 warnings=3 ok\n"), "warnings=3"),
            3 => (format!("INFO {seq:04} worker=1 tenant={tenant} balance=-58 status=200 ok\n"), "balance=-58"),
            4 => (format!("DEBUG checked crates/app/src/lib.rs:42 tenant={tenant} ok\n"), "lib.rs:42"),
            5 => ("✓ settled invoice balance=-58\n".to_owned(), "balance=-58"),
            6 => ("[1/3] migrated ledger rows=97\n".to_owned(), "rows=97"),
            7 => ("PASS src/ledger.ts actual=97\n".to_owned(), "actual=97"),
            _ => ("tests/a.py::test_x PASSED [result=42] extra\n".to_owned(), "result=42"),
        };
        raw.push_str(&needle_line);
        seq += 1;
        for i in 0..after {
            raw.push_str(&format!(
                "INFO {seq:04} worker={} tenant={tenant} status=200 latency={}ms errors=0 warnings=0 ok\n",
                i % 4,
                (i % 7) + 4
            ));
            seq += 1;
        }

        let mut store = LogStore::new();
        let handle = RefHandle::build(RefKind::Log, "0123456789abcdef", b"log").expect("handle");
        let tx = RedactedTranscript {
            capture: TranscriptCapture::Combined(raw),
            outcome: ExitOutcome::Success,
            truncated: false,
        };
        let out = tx.report(LineMap::default(), Some((&mut store, handle, 1)), ReportMode::Agent);

        prop_assert!(out.contains(needle_fact), "lost needle {needle_fact} in:\n{out}");
        prop_assert!(!out.contains(&tenant), "leaked {tenant} in:\n{out}");
        prop_assert!(!out.contains(" complete\n"), "misleading complete in:\n{out}");
        prop_assert!(out.len() <= 16 * 1024, "len={}", out.len());
    }
}
