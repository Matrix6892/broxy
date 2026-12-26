//! Composition regression, property, and empirical verification tests across scrubbing, folding,
//! stream boundaries, compact JSON passthrough, numeric metrics, unified diffs, and the 16 KiB
//! Agent budget.

use broxy_logzoom::{
    COMPACT_JSON_PASSTHROUGH_MAX_BYTES, ExitOutcome, LogStore, RedactedTranscript, ReportMode,
    TranscriptCapture, domain::window::LineMap, triage_transcript,
};
use broxy_vault::{RefHandle, RefKind};
use proptest::prelude::*;
use serde_json::Value;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

const AGENT_BUDGET: usize = 16 * 1024;
const HANDLE_ID: &str = "0123456789abcdef";

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES").map_or(default, |value| {
        default.max(value.parse().expect("BROXY_GATE_CASES must be a u32"))
    })
}

fn run_agent(
    capture: TranscriptCapture,
    outcome: ExitOutcome,
    truncated: bool,
    live: bool,
) -> Result<String> {
    let mut store = LogStore::new();
    let handle = RefHandle::build(RefKind::Log, HANDLE_ID, b"log")?;
    let tx = RedactedTranscript {
        capture,
        outcome,
        truncated,
    };
    Ok(tx.report(
        LineMap::default(),
        live.then(|| (&mut store, handle, 1)),
        ReportMode::Agent,
    ))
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

#[test]
fn defect1_scrubbed_agent_digest_obeys_budget_and_never_reverts_scrubbing() -> Result {
    // Exact Astra repro: 64 lines `ERROR #{i:02} request_path=/demo {x*k}` at k=240, k=300,
    // plus full sweep across size transitions, both live (16-char ref) and offline.
    for k in [0usize, 10, 120, 200, 220, 235, 240, 245, 250, 270, 300, 500] {
        let pad = "x".repeat(k);
        let mut log = String::new();
        for i in 1..=64usize {
            log.push_str(&format!("ERROR #{i:02} request_path=/demo {pad}\n"));
        }
        for live in [true, false] {
            let out = run_agent(
                TranscriptCapture::Combined(log.clone()),
                ExitOutcome::ExitCode(1),
                false,
                live,
            )?;
            assert!(
                out.len() <= AGENT_BUDGET,
                "budget exceeded at k={k} live={live}: {} > {AGENT_BUDGET}",
                out.len()
            );
            assert!(
                !out.contains("request_path") && !out.contains("/demo"),
                "privacy rollback leaked request_path at k={k} live={live}:\n{out}"
            );
            assert!(
                out.contains("ERROR #01"),
                "lost primary error at k={k} live={live}:\n{out}"
            );
        }
    }

    // Scrub-expansion case: raw < 16 KiB expands > 16 KiB after `ip=a` -> `<redacted>`.
    let mut expanding = String::new();
    for i in 1..=160usize {
        expanding.push_str(&format!(
            "ERROR row={i:03} {}\n",
            "ip=a ".repeat(14).trim_end()
        ));
    }
    assert!(expanding.len() < AGENT_BUDGET);
    for live in [true, false] {
        let out = run_agent(
            TranscriptCapture::Combined(expanding.clone()),
            ExitOutcome::ExitCode(1),
            false,
            live,
        )?;
        assert!(out.len() <= AGENT_BUDGET, "live={live} len={}", out.len());
        assert!(!out.contains("ip=a"), "expanding scrub leaked ip=a (live={live}):\n{out}");
    }

    // Short dropped heartbeat whose header exceeds raw len must never fall back to unscrubbed plain.
    let short_hb = "INFO heartbeat user=bob\n".repeat(3);
    let out_hb = run_agent(
        TranscriptCapture::Combined(short_hb),
        ExitOutcome::ExitCode(1),
        false,
        true,
    )?;
    assert!(out_hb.len() <= AGENT_BUDGET);
    assert!(!out_hb.contains("user=bob") && !out_hb.contains("bob"), "{out_hb}");
    Ok(())
}

#[test]
fn defect6b_scrubbed_digest_and_folding_preserve_stdout_stderr_boundary() -> Result {
    // 1. Exact Astra 6b shape: INFO request_path=/demo + filler > 16 KiB + Go TestA setup in stdout,
    //    `--- FAIL: TestB (0.01s)` in stderr. Stdout context must never bleed into stderr TestB
    //    inside `[ERRORS]` (checked with both 1-line stderr and multi-line Go stderr footer).
    let stdout = format!(
        "INFO request_path=/demo\n{}=== RUN   TestA\n    a_test.go:7: setup note\n",
        unfoldable_filler(280),
    );
    assert!(stdout.len() > AGENT_BUDGET);
    let stderr_one = "--- FAIL: TestB (0.01s)\n".to_owned();
    let stderr_footer = concat!(
        "--- FAIL: TestB (0.01s)\n",
        "FAIL\n",
        "exit status 1\n",
        "FAIL\tpkg/demo\t0.02s\n",
    )
    .to_owned();
    for live in [true, false] {
        let out = run_agent(
            TranscriptCapture::Separated {
                stdout: stdout.clone(),
                stderr: stderr_one.clone(),
            },
            ExitOutcome::ExitCode(1),
            false,
            live,
        )?;
        assert!(out.len() <= AGENT_BUDGET, "live={live} len={}", out.len());
        assert!(
            !out.contains("request_path") && !out.contains("/demo"),
            "leaked request_path live={live}:\n{out}"
        );
        let errors_part = out.split_once("[ERRORS]\n").map_or(out.as_str(), |(_, rest)| {
            rest.split_once("\n[TAIL]\n").map_or(rest, |(e, _)| e)
        });
        assert!(
            errors_part.contains("--- FAIL: TestB (0.01s)"),
            "lost stderr failure live={live}:\n{out}"
        );
        assert!(
            !errors_part.contains("a_test.go:7")
                && !errors_part.contains("=== RUN   TestA")
                && !errors_part.contains("  ^ L"),
            "stdout TestA bled across erased stream seam into stderr TestB [ERRORS] (live={live}):\n{out}"
        );

        let out_footer = run_agent(
            TranscriptCapture::Separated {
                stdout: stdout.clone(),
                stderr: stderr_footer.clone(),
            },
            ExitOutcome::ExitCode(1),
            false,
            live,
        )?;
        assert!(out_footer.len() <= AGENT_BUDGET, "live={live} len={}", out_footer.len());
        assert!(!out_footer.contains("request_path") && !out_footer.contains("/demo"), "{out_footer}");
        assert!(out_footer.contains("--- FAIL: TestB (0.01s)"), "{out_footer}");
        assert!(
            !out_footer.contains("a_test.go:7") && !out_footer.contains("=== RUN   TestA"),
            "stdout TestA leaked into digest with multi-line stderr footer (live={live}):\n{out_footer}"
        );
    }

    // 2. Variant with INFO request_path=/demo immediately before TestA + filler > 16 KiB in stdout,
    //    and uncovered stderr marker + TestB failure in stderr (`[STDERR]` attribution preserved).
    let stdout_v2 = format!(
        "INFO request_path=/demo\n=== RUN   TestA\n    a_test.go:7: setup note\n{}",
        unfoldable_filler(280),
    );
    let stderr_v2 = "stderr_stream_only_marker_42\n--- FAIL: TestB (0.01s)\n".to_owned();
    let out_v2 = run_agent(
        TranscriptCapture::Separated {
            stdout: stdout_v2,
            stderr: stderr_v2,
        },
        ExitOutcome::ExitCode(1),
        false,
        true,
    )?;
    assert!(out_v2.len() <= AGENT_BUDGET);
    assert!(!out_v2.contains("/demo"), "{out_v2}");
    assert!(out_v2.contains("[STDERR]\n"), "lost [STDERR] section:\n{out_v2}");
    assert!(out_v2.contains("stderr_stream_only_marker_42"), "{out_v2}");
    assert!(out_v2.contains("--- FAIL: TestB (0.01s)"), "{out_v2}");
    assert!(!out_v2.contains("a_test.go:7"), "{out_v2}");

    // 3. Stream seam during <= 16 KiB folding: Go RUN in stdout and PASS in stderr must not pair.
    let seam_stdout = concat!(
        "=== RUN   TestOne\n--- PASS: TestOne (0.01s)\n",
        "=== RUN   TestTwo\n--- PASS: TestTwo (0.01s)\n",
        "=== RUN   TestSplit\n",
    );
    let seam_stderr = concat!(
        "--- PASS: TestSplit (0.01s)\n",
        "=== RUN   TestThree\n--- PASS: TestThree (0.01s)\n",
        "=== RUN   TestFour\n--- PASS: TestFour (0.01s)\n",
    );
    let out_seam = run_agent(
        TranscriptCapture::Separated {
            stdout: seam_stdout.to_owned(),
            stderr: seam_stderr.to_owned(),
        },
        ExitOutcome::Success,
        false,
        true,
    )?;
    assert!(
        !out_seam.contains("go test ok [x5]"),
        "folded across stdout/stderr seam:\n{out_seam}"
    );
    assert!(out_seam.contains("=== RUN   TestSplit"), "{out_seam}");
    assert!(out_seam.contains("--- PASS: TestSplit (0.01s)"), "{out_seam}");
    Ok(())
}

#[test]
fn defect2_successful_compact_json_passthrough_survives_scanner_and_agent_mode() -> Result {
    let cases = [
        "{\"path\":\"out\",\"error\":true}\n",
        "{\"path\":\"out\",\"error\":true}",
        "{\"path\":\"out\",\"error\":true,\"user\":\"demo\",\"host\":\"api.local\"}\n",
        "[{\"path\":\"out\",\"error\":true}]\n",
    ];
    for payload in cases {
        for outcome in [ExitOutcome::Success, ExitOutcome::ExitCode(0)] {
            for live in [true, false] {
                let out = run_agent(
                    TranscriptCapture::Combined(payload.to_owned()),
                    outcome,
                    false,
                    live,
                )?;
                assert_eq!(
                    out, payload,
                    "successful compact JSON mangled (outcome={outcome:?}, live={live})"
                );
            }
        }
    }

    // Exact 16 KiB boundary JSON carrying both `"path"` and `"error":true`.
    let prefix = r#"{"path":"out","error":true,"pad":""#;
    let suffix = r#""}"#;
    let max_json = format!(
        "{prefix}{}{suffix}\n",
        "j".repeat(COMPACT_JSON_PASSTHROUGH_MAX_BYTES - prefix.len() - suffix.len())
    );
    assert_eq!(max_json.len(), COMPACT_JSON_PASSTHROUGH_MAX_BYTES + 1);
    let out_max = run_agent(
        TranscriptCapture::Combined(max_json.clone()),
        ExitOutcome::Success,
        false,
        true,
    )?;
    assert_eq!(out_max, max_json);

    // Negative control: failed run (ExitCode(1)) MUST NOT bypass privacy scrubbing for JSON.
    let failed_json = "{\"path\":\"/opt/tenants/helvetia/secret.key\",\"error\":true}\n";
    let out_fail = run_agent(
        TranscriptCapture::Combined(failed_json.to_owned()),
        ExitOutcome::ExitCode(1),
        false,
        true,
    )?;
    assert!(
        !out_fail.contains("helvetia") && !out_fail.contains("secret.key"),
        "failed JSON leaked private path:\n{out_fail}"
    );

    // Negative control: over-16 KiB JSON is compressed within Agent budget.
    let over_json = format!(
        "{prefix}{}{suffix}\n",
        "j".repeat(COMPACT_JSON_PASSTHROUGH_MAX_BYTES + 64)
    );
    let out_over = run_agent(
        TranscriptCapture::Combined(over_json),
        ExitOutcome::Success,
        false,
        true,
    )?;
    assert!(out_over.len() <= AGENT_BUDGET, "over-cap JSON exceeded budget: {}", out_over.len());
    Ok(())
}

#[test]
fn defect3_entity_nouns_preserve_numeric_metrics_without_leaking_private_values() -> Result {
    // 1. Direct distinction: `INFO client retries=0` vs `retries=4`, `INFO account balance=-58`.
    for line in [
        "INFO client retries=0\n",
        "INFO client retries=4\n",
        "INFO account balance=-58\n",
        "INFO account balance=1000\n",
        "INFO server latency=4820ms\n",
        "INFO peer rtt=12.5ms\n",
        "INFO node cpu=98.5%\n",
        "INFO client retries = 4\n",
        "INFO account balance: -58\n",
        "INFO client passed=0/5\n",
    ] {
        for live in [true, false] {
            let out = run_agent(
                TranscriptCapture::Combined(line.to_owned()),
                ExitOutcome::Success,
                false,
                live,
            )?;
            assert_eq!(out, line, "metric line scrubbed away (live={live})");
        }
    }

    // 2. Telemetry composition: `retries=4` and `balance=-58` break out instead of collapsing to `<redacted>`.
    let mut retries_log = String::new();
    for i in 1..=20usize {
        retries_log.push_str(&format!(
            "INFO {i:04} client retries=0 tenant=helvetia_bank\n"
        ));
    }
    retries_log.push_str("INFO 0021 client retries=4 tenant=helvetia_bank\n");
    for i in 22..=40usize {
        retries_log.push_str(&format!(
            "INFO {i:04} client retries=0 tenant=helvetia_bank\n"
        ));
    }
    let out_retries = run_agent(
        TranscriptCapture::Combined(retries_log),
        ExitOutcome::Success,
        false,
        true,
    )?;
    assert!(out_retries.contains("client retries=4"), "lost retries=4:\n{out_retries}");
    assert!(out_retries.contains("client retries=0"), "lost retries=0:\n{out_retries}");
    assert!(!out_retries.contains("helvetia_bank"), "leaked tenant:\n{out_retries}");

    let mut balance_log = String::new();
    for i in 1..=15usize {
        balance_log.push_str(&format!("INFO {i:04} account balance=1000\n"));
    }
    balance_log.push_str("INFO 0016 account balance=-58\n");
    for i in 17..=30usize {
        balance_log.push_str(&format!("INFO {i:04} account balance=1000\n"));
    }
    let out_bal = run_agent(
        TranscriptCapture::Combined(balance_log),
        ExitOutcome::Success,
        false,
        true,
    )?;
    assert!(out_bal.contains("account balance=-58"), "lost balance=-58:\n{out_bal}");
    assert!(out_bal.contains("account balance=1000"), "lost balance=1000:\n{out_bal}");

    // 3. Triage mode preserves numeric metric substance after entity nouns too.
    let triage_out = triage_transcript(
        "ERROR account balance=-58 for tenant helvetia_bank\n",
        ExitOutcome::ExitCode(1),
        None,
    );
    let doc: Value = serde_json::from_str(&triage_out)?;
    assert!(!triage_out.contains("helvetia_bank"), "{triage_out}");
    assert!(triage_out.contains("account balance=-58"), "{triage_out}");
    assert_eq!(doc["drill_needed"], false, "{triage_out}");

    // 4. Adversarial privacy controls: non-metric keys, bare IDs, quoted values, PAN-length numbers,
    //    and comma-smuggled private fields MUST still redact!
    let private_cases = [
        ("INFO client AcmeCorp\n", "AcmeCorp"),
        ("INFO client 'River delta'\n", "River"),
        ("INFO client \"retries=4\"\n", "retries=4"),
        ("INFO client retries=\"4\"\n", "retries="),
        ("INFO client retries=helvetia_bank\n", "helvetia_bank"),
        ("INFO account id=987654\n", "987654"),
        ("INFO account account_id=42\n", "account_id"),
        ("INFO user uid=1001\n", "1001"),
        ("INFO user 12345\n", "12345"),
        ("INFO account=12345\n", "12345"),
        ("INFO client retries=1234567890123456\n", "1234567890123456"),
        ("INFO client retries=4,user=alice\n", "alice"),
    ];
    let mut dynamic_private: Vec<(String, &str)> = private_cases
        .into_iter()
        .map(|(line, marker)| (line.to_owned(), marker))
        .collect();
    for (noun, key, val) in [
        ("user", "pin", "1234"),
        ("user", "otp", "999999"),
        ("user", "ssn", "123456789"),
        ("account", "number", "4111222233334444"),
        ("client", "secret", "42"),
        ("client", "token", "99999"),
    ] {
        dynamic_private.push((format!("INFO {noun} {key}={val}\n"), val));
    }
    for (line, marker) in dynamic_private {
        for live in [true, false] {
            let out = run_agent(
                TranscriptCapture::Combined(line.clone()),
                ExitOutcome::Success,
                false,
                live,
            )?;
            assert!(
                !out.contains(marker),
                "private value `{marker}` leaked for `{line:?}` (live={live}):\n{out}"
            );
        }
    }

    // Separate private field after valid metric: metric stays, private field redacts.
    let mixed = run_agent(
        TranscriptCapture::Combined("INFO client retries=4 user=alice\n".to_owned()),
        ExitOutcome::Success,
        false,
        true,
    )?;
    assert!(mixed.contains("client retries=4"), "{mixed}");
    assert!(!mixed.contains("alice"), "{mixed}");
    Ok(())
}

#[test]
fn defect7_unified_and_combined_diffs_stay_100_percent_intact_and_measured() -> Result {
    // 1. Exact Astra Defect 7 repro: diff with 3 telemetry-shaped context lines.
    let astra_diff = concat!(
        "diff --git a/x b/x\n",
        "--- a/x\n",
        "+++ b/x\n",
        "@@ -1,4 +1,4 @@\n",
        "-old\n",
        "+new\n",
        " INFO 0001 worker=1 status=200 latency=2ms errors=0 ok\n",
        " INFO 0002 worker=2 status=200 latency=2ms errors=0 ok\n",
        " INFO 0003 worker=3 status=200 latency=2ms errors=0 ok\n",
    );

    let corpus: Vec<(&str, &str)> = vec![
        ("astra_telemetry_context", astra_diff),
        (
            "exact_repeat_context",
            concat!(
                "diff --git a/log.txt b/log.txt\n",
                "--- a/log.txt\n",
                "+++ b/log.txt\n",
                "@@ -1,5 +1,5 @@\n",
                "-before\n",
                "+after\n",
                " INFO poll ready\n",
                " INFO poll ready\n",
                " INFO poll ready\n",
                " INFO poll ready\n",
            ),
        ),
        (
            "progress_context_lines",
            concat!(
                "diff --git a/fixture.log b/fixture.log\n",
                "--- a/fixture.log\n",
                "+++ b/fixture.log\n",
                "@@ -1,5 +1,5 @@\n",
                "-old\n",
                "+new\n",
                " test alpha::one ... ok\n",
                " test alpha::two ... ok\n",
                " test alpha::three ... ok\n",
                " test alpha::four ... ok\n",
            ),
        ),
        (
            "go_pass_context_lines",
            concat!(
                "diff --git a/go.log b/go.log\n",
                "--- a/go.log\n",
                "+++ b/go.log\n",
                "@@ -1,7 +1,7 @@\n",
                "-old\n",
                "+new\n",
                " === RUN   TestA\n",
                " --- PASS: TestA (0.01s)\n",
                " === RUN   TestB\n",
                " --- PASS: TestB (0.01s)\n",
                " === RUN   TestC\n",
                " --- PASS: TestC (0.01s)\n",
            ),
        ),
        (
            "plain_diff_u_with_fn_context",
            concat!(
                "--- a/src/app.rs\n",
                "+++ b/src/app.rs\n",
                "@@ -10,4 +10,4 @@ fn emit_telemetry() {\n",
                "-    old_call();\n",
                "+    new_call();\n",
                " INFO 0001 worker=1 status=200 latency=2ms errors=0 ok\n",
                " INFO 0002 worker=2 status=200 latency=2ms errors=0 ok\n",
                " INFO 0003 worker=3 status=200 latency=2ms errors=0 ok\n",
            ),
        ),
        (
            "no_newline_marker_and_single_line_hunk",
            concat!(
                "diff --git a/z b/z\n",
                "--- a/z\n",
                "+++ b/z\n",
                "@@ -1 +1 @@\n",
                "-old\n",
                "\\ No newline at end of file\n",
                "+new\n",
                "\\ No newline at end of file\n",
            ),
        ),
        (
            "multi_hunk_multi_file",
            concat!(
                "diff --git a/a b/a\n",
                "--- a/a\n",
                "+++ b/a\n",
                "@@ -1,4 +1,4 @@\n",
                "-a1\n",
                "+a2\n",
                " INFO 0001 worker=1 status=200 latency=2ms errors=0 ok\n",
                " INFO 0002 worker=2 status=200 latency=2ms errors=0 ok\n",
                " INFO 0003 worker=3 status=200 latency=2ms errors=0 ok\n",
                "@@ -20,4 +20,4 @@\n",
                "-b1\n",
                "+b2\n",
                "   Compiling dep_a v1.0.0\n",
                "   Compiling dep_b v1.0.0\n",
                "   Compiling dep_c v1.0.0\n",
            ),
        ),
        (
            "combined_merge_diff",
            concat!(
                "diff --cc a/x\n",
                "@@@ -1,4 -1,4 +1,4 @@@\n",
                "--old\n",
                "++new\n",
                "  INFO 0001 worker=1 status=200 latency=2ms errors=0 ok\n",
                "  INFO 0002 worker=2 status=200 latency=2ms errors=0 ok\n",
                "  INFO 0003 worker=3 status=200 latency=2ms errors=0 ok\n",
            ),
        ),
    ];

    let mut intact_live = 0usize;
    let mut intact_offline = 0usize;
    for &(name, patch) in &corpus {
        let out_live = run_agent(
            TranscriptCapture::Combined(patch.to_owned()),
            ExitOutcome::Success,
            false,
            true,
        )?;
        assert_eq!(out_live, patch, "live ref damaged patch `{name}`:\n{out_live}");
        intact_live += 1;

        let out_off = run_agent(
            TranscriptCapture::Combined(patch.to_owned()),
            ExitOutcome::Success,
            false,
            false,
        )?;
        assert_eq!(out_off, patch, "offline damaged patch `{name}`:\n{out_off}");
        intact_offline += 1;
    }
    println!(
        "DIFF_INTEGRITY live={intact_live}/{} offline={intact_offline}/{} (100% intact)",
        corpus.len(),
        corpus.len()
    );

    // 2. Mixed transcript: surrounding progress & telemetry still fold (>=5x) while embedded diff stays verbatim.
    let mut mixed = String::new();
    for i in 1..=60usize {
        mixed.push_str(&format!("   Compiling dep_{i:03} v1.0.0\n"));
    }
    mixed.push_str(astra_diff);
    for i in 1..=120usize {
        mixed.push_str(&format!(
            "INFO {i:04} worker={} status=200 latency={}ms errors=0 ok\n",
            i % 4,
            (i % 5) + 2
        ));
    }
    let mixed_raw = mixed.len();
    let mixed_out = run_agent(
        TranscriptCapture::Combined(mixed),
        ExitOutcome::Success,
        false,
        true,
    )?;
    assert!(
        mixed_out.contains(astra_diff),
        "embedded diff damaged inside mixed transcript:\n{mixed_out}"
    );
    assert!(mixed_out.contains("Compiling [x60]"), "{mixed_out}");
    assert!(mixed_out.contains("[x120 ~] INFO 0001..0120"), "{mixed_out}");
    assert!(
        mixed_raw >= mixed_out.len().saturating_mul(10),
        "expected >=10x on mixed log with intact diff: raw={mixed_raw} out={}",
        mixed_out.len()
    );
    println!(
        "MIXED_DIFF_BENCH raw={mixed_raw} out={} ratio={}x (diff 100% verbatim)",
        mixed_out.len(),
        mixed_raw / mixed_out.len().max(1)
    );

    // 3. Measured physical limit: a single >16 KiB diff with no foldable noise cannot stay verbatim
    //    within a 16 KiB Agent budget; it stays bounded <= 16 KiB and provides the live ref handle.
    let mut huge_diff = String::from("diff --git a/big b/big\n--- a/big\n+++ b/big\n@@ -1,400 +1,400 @@\n");
    for i in 1..=400usize {
        huge_diff.push_str(&format!(
            " line_{i:04} unique_payload_0123456789abcdef_unchanged_context\n"
        ));
    }
    assert!(huge_diff.len() > AGENT_BUDGET);
    let huge_out = run_agent(
        TranscriptCapture::Combined(huge_diff.clone()),
        ExitOutcome::Success,
        false,
        true,
    )?;
    assert!(huge_out.len() <= AGENT_BUDGET, "huge diff overflowed budget: {}", huge_out.len());
    assert!(huge_out.contains(HANDLE_ID), "missing ref handle for drill-down:\n{huge_out}");
    println!(
        "LIMIT_HUGE_DIFF raw={} out={} (16 KiB budget wall; full diff retained behind live ref)",
        huge_diff.len(),
        huge_out.len()
    );
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(64)))]

    #[test]
    fn prop_scrubbed_agent_never_exceeds_budget_or_reverts_privacy(
        rows in 10usize..90,
        pad_len in 0usize..360,
        live in any::<bool>(),
        exit_code in prop::sample::select(vec![0i32, 1, 2, 101]),
        secret_tag in "[a-z]{5,10}_priv",
    ) {
        let pad = "x".repeat(pad_len);
        let mut stdout = String::new();
        for i in 1..=rows {
            stdout.push_str(&format!("ERROR #{i:02} request_path=/{secret_tag} {pad}\n"));
        }
        let outcome = if exit_code == 0 {
            ExitOutcome::Success
        } else {
            ExitOutcome::ExitCode(exit_code)
        };
        let out = run_agent(
            TranscriptCapture::Combined(stdout),
            outcome,
            false,
            live,
        ).expect("agent run");
        prop_assert!(out.len() <= AGENT_BUDGET, "len={} > {AGENT_BUDGET}", out.len());
        prop_assert!(!out.contains(&secret_tag), "leaked {} in:\n{}", secret_tag, out);
        prop_assert!(!out.contains("request_path"), "leaked request_path in:\n{}", out);
    }
}
