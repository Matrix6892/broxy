//! Boundary, adversarial, property, and empirical compression tests for LogZoom digests:
//! - Blocker (1): Python traceback terminal cause + sibling structured blocks under error floods
//!   and `LineMap` gaps with honest coordinates.
//! - Blocker (2): Handle-safe (`{{ref:...}}`) and UTF-8-safe truncation & long-line windowing
//!   across every left/right boundary offset.
//! - Blocker (3): Bounded 16 KiB `ReportMode::Agent` digests on 6x20-line E0308 inputs and dense
//!   stderr without altering Plain, compact JSON, or short outputs.
//! - Ambitious empirical proof: >=10x reduction with needle retention among dozens of errors, plus
//!   measured irreducible limit on 100%-dense unique error floods.

use broxy_logzoom::{
    COMPACT_JSON_PASSTHROUGH_MAX_BYTES, CommandLogInput, DigestConfig, ExitOutcome, LogStore,
    Presentation, RedactedTranscript, ReportMode, TranscriptCapture, build_command_digest,
    build_digest, domain::window::LineMap, select_presentation,
};
use broxy_vault::{RefHandle, RefKind, iter_handles};
use proptest::prelude::*;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

const AGENT_BUDGET: usize = 16 * 1024;

fn ratio_tenths(num: usize, den: usize) -> (usize, usize) {
    let scaled = num.saturating_mul(10) / den.max(1);
    (scaled / 10, scaled % 10)
}

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES").map_or(default, |value| {
        default.max(value.parse().expect("BROXY_GATE_CASES must be a u32"))
    })
}

fn six_frame_traceback(marker: &str) -> String {
    format!(
        concat!(
            "Traceback (most recent call last):\n",
            "  File \"src/entry.py\", line 11, in main\n",
            "    return dispatch(req)\n",
            "  File \"src/router.py\", line 22, in dispatch\n",
            "    return handle_order(req)\n",
            "  File \"src/orders.py\", line 33, in handle_order\n",
            "    return price_batch(req.items)\n",
            "  File \"src/pricing.py\", line 44, in price_batch\n",
            "    return apply_tax(total)\n",
            "  File \"src/tax.py\", line 55, in apply_tax\n",
            "    return scale_decimal(amount)\n",
            "  File \"src/decimal_scale.py\", line 66, in scale_decimal\n",
            "    return Decimal(raw) * factor\n",
            "ValueError: {}\n",
        ),
        marker,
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

fn long_e0308_block(idx: usize) -> String {
    let pad = "payload_segment_0123456789abcdef_".repeat(5);
    let mut out = format!(
        "error[E0308]: mismatched types in module_{idx} ({pad})\n  --> crates/mod_{idx}/src/lib.rs:42:13\n   |\n"
    );
    for line_no in 28..=39usize {
        out.push_str(&format!(
            "{line_no} |     let ctx_{line_no} = compute_stage_{idx}_{line_no}(\"{pad}\");\n"
        ));
    }
    out.push_str(&format!(
        "42 |     Ok(stage_{idx}_value)\n   |     ^^^^^^^^^^^^^^^^^ expected `Result<TypeA_{idx}, Err>`, found `Result<TypeB_{idx}, _>`\n   |\n   = note: expected enum `Result<TypeA_{idx}, Err>` ({pad})\n              found enum `Result<TypeB_{idx}, _>`\nhelp: convert value in mod_{idx} with `.into()`\n"
    ));
    out
}

fn assert_handle_integrity(output: &str, expected_handles: &[&str], forbidden_fragments: &[&str]) {
    let found: Vec<_> = iter_handles(output).collect();
    for span in &found {
        assert!(
            expected_handles.contains(&span.handle.as_str()),
            "unexpected/mutated handle {} in:\n{output}",
            span.handle.as_str()
        );
    }
    assert_eq!(
        output.matches("{{ref:").count(),
        found.len(),
        "dangling `{{{{ref:` prefix without valid handle in:\n{output}"
    );
    let mut stripped = String::with_capacity(output.len());
    let mut cursor = 0usize;
    for span in &found {
        stripped.push_str(output.get(cursor..span.start).unwrap_or(""));
        cursor = span.end;
    }
    stripped.push_str(output.get(cursor..).unwrap_or(""));
    for frag in forbidden_fragments {
        assert!(
            !stripped.contains(frag),
            "sheared handle fragment `{frag}` leaked outside valid handle:\noutput={output}\nstripped={stripped}"
        );
    }
}

#[test]
fn blocker1_python_traceback_preserves_terminal_cause_across_error_counts_and_gaps() -> Result {
    let tb = six_frame_traceback("DECIMAL_OVERFLOW_MARKER");
    let handle = RefHandle::build(RefKind::Log, "0123456789abcdef", b"log")?;

    // Boundary sweep across old 15 vs 16 compact threshold and much larger error floods.
    for extra_errors in [0usize, 15, 16, 17, 32, 80] {
        let mut raw = unfoldable_filler(260);
        raw.push_str(&tb);
        for i in 1..=extra_errors {
            raw.push_str(&format!(
                "ERROR worker={i} upstream HTTP 503 retry_slot={i} failed_batch_{i}\n"
            ));
        }
        let plain = build_digest(&raw, handle.as_str(), &DigestConfig::default());
        assert!(
            plain.digest.contains("ValueError: DECIMAL_OVERFLOW_MARKER"),
            "Plain lost terminal cause at extra_errors={extra_errors}:\n{}",
            plain.digest
        );
        assert!(
            plain.digest.contains("src/decimal_scale.py"),
            "Plain lost deepest frame at extra_errors={extra_errors}:\n{}",
            plain.digest
        );
        assert!(
            plain.digest.contains("return Decimal(raw) * factor"),
            "Plain lost deepest code line at extra_errors={extra_errors}:\n{}",
            plain.digest
        );
        if extra_errors >= 16 {
            assert!(
                plain.digest.contains("omitted lines, L"),
                "Plain omitted frames without coordinates at extra_errors={extra_errors}:\n{}",
                plain.digest
            );
        }

        let mut store = LogStore::new();
        let tx = RedactedTranscript {
            capture: TranscriptCapture::Combined(raw),
            outcome: ExitOutcome::ExitCode(1),
            truncated: false,
        };
        let agent = tx.report(
            LineMap::default(),
            Some((&mut store, handle.clone(), 1)),
            ReportMode::Agent,
        );
        assert!(
            agent.len() <= AGENT_BUDGET,
            "Agent exceeded 16 KiB at extra_errors={extra_errors}: {}",
            agent.len()
        );
        for fact in [
            "ValueError: DECIMAL_OVERFLOW_MARKER",
            "src/decimal_scale.py",
            "return Decimal(raw) * factor",
        ] {
            assert!(
                agent.contains(fact),
                "Agent lost `{fact}` at extra_errors={extra_errors}:\n{agent}"
            );
        }
    }

    // Gap safety: a LineMap gap before the traceback shifts reported coordinates and discloses loss.
    let mut gapped = String::from("INFO unrelated_before_gap\n");
    gapped.push_str(&tb);
    for i in 1..=20usize {
        gapped.push_str(&format!("ERROR extra_err_{i} status=503\n"));
    }
    gapped.push_str(&unfoldable_filler(300));
    let line_count = gapped.lines().count();
    let map = LineMap::new(vec![(2, 500)], line_count)?;
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(gapped),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let mut store = LogStore::new();
    let out = tx.report(map, Some((&mut store, handle.clone(), 1)), ReportMode::Agent);
    assert!(out.contains("capture truncated"), "{out}");
    assert!(out.contains("ValueError: DECIMAL_OVERFLOW_MARKER"), "{out}");
    assert!(out.contains("L502 "), "expected gap-shifted L502 coordinate:\n{out}");
    assert!(!out.contains("unrelated_before_gap"), "leaked across gap:\n{out}");

    // Deep 40-frame traceback (81 lines) is captured as 1 error and retains deepest cause + coordinates.
    let mut deep = unfoldable_filler(280);
    deep.push_str("Traceback (most recent call last):\n");
    for f in 1..=40usize {
        deep.push_str(&format!(
            "  File \"src/layer_{f:02}.py\", line {}, in step_{f:02}\n    return next_step_{f:02}(ctx)\n",
            f * 10
        ));
    }
    deep.push_str("ValueError: DEEP_40_FRAME_CAUSE\n");
    let deep_plain = build_digest(&deep, handle.as_str(), &DigestConfig::default());
    assert_eq!(deep_plain.unique_errors, 1, "{}", deep_plain.digest);
    for fact in [
        "src/layer_01.py",
        "src/layer_40.py",
        "return next_step_40(ctx)",
        "ValueError: DEEP_40_FRAME_CAUSE",
        "omitted lines, L",
    ] {
        assert!(
            deep_plain.digest.contains(fact),
            "40-frame traceback lost `{fact}`:\n{}",
            deep_plain.digest
        );
    }

    // Sibling structured families under >16 unique errors keep their decisive terminal lines.
    let mut siblings = unfoldable_filler(260);
    for i in 1..=18usize {
        siblings.push_str(&format!("ERROR noise_sibling_{i} HTTP 503\n"));
    }
    siblings.push_str(concat!(
        "FAIL tests/auth.test.ts\n",
        "  ● auth › rejects expired\n",
        "    11 | const a = 1;\n",
        "    12 | const b = 2;\n",
        "    13 | const c = 3;\n",
        "    14 | const d = 4;\n",
        "    15 | const e = 5;\n",
        "    16 | const f = 6;\n",
        "    17 | const g = 7;\n",
        "    18 | const h = 8;\n",
        "    Expected: 401\n",
        "    Received: 200\n",
        "      at Object.verify (tests/auth.test.ts:19:7)\n",
        "---- ledger::tests::drift stdout ----\n",
        "trace_1\ntrace_2\ntrace_3\ntrace_4\n",
        "final_debug_checkpoint=999\n",
        "thread 'ledger::tests::drift' panicked at crates/ledger/src/lib.rs:88:9:\n",
        "assertion `left == right` failed\n",
        "  left: -58\n",
        " right: 42\n",
        "minimal failing input: x = -58\n",
    ));
    let sib_digest = build_digest(&siblings, handle.as_str(), &DigestConfig::default());
    for fact in [
        "Expected: 401",
        "Received: 200",
        "tests/auth.test.ts:19:7",
        "---- ledger::tests::drift stdout ----",
        "final_debug_checkpoint=999",
        "left: -58",
        "right: 42",
        "minimal failing input: x = -58",
    ] {
        assert!(
            sib_digest.digest.contains(fact),
            "sibling family lost `{fact}` under 18+ errors:\n{}",
            sib_digest.digest
        );
    }
    Ok(())
}

#[test]
fn blocker2_long_line_truncation_and_windowing_never_shear_vault_handles_or_utf8() -> Result {
    let sha_payload = b"abcd00000000000000000000000000000000000000000000000000000000wxyz";
    let sha_handle = RefHandle::build(RefKind::Sha256, "0123456789abcdef", sha_payload)?;
    assert_eq!(sha_handle.as_str().len(), 46, "expected 46-byte SHA handle");
    let sec_handle = RefHandle::build(RefKind::Secret, "fedcba9876543210", b"ignored")?;
    let env_handle = RefHandle::build(RefKind::Env, "1122334455667788", b"ignored")?;
    let expected = [sha_handle.as_str(), sec_handle.as_str(), env_handle.as_str()];
    let forbidden = [
        "ref:sha_",
        "|len=64|",
        "0123456789abcdef",
        "abcd..wxyz}}",
        "ref:sec_",
        "fedcba9876543210",
        "ref:env_",
        "1122334455667788",
    ];
    let cfg = DigestConfig::default();

    // 1. Right-boundary sweep inside long `detail=` (covers every single offset 0..=260, including all 46 straddling shifts).
    for pad_len in 0..=260usize {
        for filler_unit in ["x", "я", "€", "🦀"] {
            let mut inner = String::new();
            while inner.len() < pad_len {
                inner.push_str(filler_unit);
            }
            let line = format!(
                "ERROR {} detail=\"{inner}{} trailing_marker_ok\" status=503\n",
                "p".repeat(220),
                sha_handle.as_str(),
            );
            let res = build_digest(&line, "", &cfg);
            assert_handle_integrity(&res.digest, &expected, &forbidden);
        }
    }

    // 2. Left-boundary sweep BEFORE `detail=` (including 0-byte adjacency, `{`, comma, and UTF-8).
    for gap_len in 0..=60usize {
        for sep in ["a", ",", " ", "я", "🦀"] {
            let mut gap = String::new();
            while gap.len() < gap_len {
                gap.push_str(sep);
            }
            let line = format!(
                "ERROR {} {}{gap}detail=\"root_cause_visible\" status=503\n",
                "m".repeat(175),
                sha_handle.as_str(),
            );
            let res = build_digest(&line, "", &cfg);
            assert_handle_integrity(&res.digest, &expected, &forbidden);
            assert!(
                res.digest.contains("root_cause_visible"),
                "lost detail payload at gap_len={gap_len} sep={sep:?}:\n{}",
                res.digest
            );
        }
    }

    // 3. Headline cut sweep (`truncate_error_head` with and without trailing diagnostic code tag).
    for prefix_len in 160..=260usize {
        let line = format!(
            "ERROR {} {} {} status=503\n",
            "h".repeat(prefix_len),
            sha_handle.as_str(),
            sec_handle.as_str(),
        );
        let res = build_digest(&line, "", &cfg);
        assert_handle_integrity(&res.digest, &expected, &forbidden);
        assert!(res.digest.contains("HTTP_503"), "{}", res.digest);
    }

    // 4. Short handle completely inside the 24-byte left lookback window (`{` must not split handle).
    let short_log = RefHandle::build(RefKind::Log, "abcd", b"log")?;
    let expected_with_short = [
        sha_handle.as_str(),
        sec_handle.as_str(),
        env_handle.as_str(),
        short_log.as_str(),
    ];
    for lead in ["x", "x ", "x,", "я"] {
        let line = format!(
            "ERROR {} {lead}{} detail=\"short_handle_left_ok\" status=503\n",
            "q".repeat(215),
            short_log.as_str(),
        );
        let res = build_digest(&line, "", &cfg);
        assert_handle_integrity(&res.digest, &expected_with_short, &["ref:log_", "log_abcd}}"]);
        assert!(res.digest.contains("short_handle_left_ok"), "{}", res.digest);
    }

    // 5. Path-embedded env handle + tiny max_line_chars boundaries.
    let path_line = format!(
        "ERROR {} failed at /home/{}/src/lib.rs:42:9\n",
        "k".repeat(220),
        env_handle.as_str(),
    );
    for max_line_chars in [4usize, 32, 64, 90, 240] {
        let small_cfg = DigestConfig {
            max_line_chars,
            ..Default::default()
        };
        let res = build_digest(&path_line, "", &small_cfg);
        assert_handle_integrity(&res.digest, &expected, &forbidden);
    }
    Ok(())
}

#[test]
fn blocker3_six_long_e0308_blocks_and_dense_stderr_stay_within_16kib_in_agent() -> Result {
    let handle = RefHandle::build(RefKind::Log, "abcdef0123456789", b"log")?;

    // 1. Exact Astra Blocker (3) shape: 6 blocks of E0308 x 20 long lines + filler (~46 KiB).
    let mut e0308_log = unfoldable_filler(440);
    for idx in 1..=6usize {
        e0308_log.push_str(&long_e0308_block(idx));
    }
    e0308_log.push_str("error: could not compile `app` (lib) due to 6 previous errors\n");
    let raw_bytes = e0308_log.len();
    assert!(raw_bytes >= 44_000, "expected ~46 KiB fixture, got {raw_bytes}");

    let mut store = LogStore::new();
    let tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(e0308_log.clone()),
        outcome: ExitOutcome::ExitCode(101),
        truncated: false,
    };
    let agent_out = tx.report(
        LineMap::default(),
        Some((&mut store, handle.clone(), 1)),
        ReportMode::Agent,
    );
    let plain_out = build_digest(&e0308_log, handle.as_str(), &DigestConfig::default());
    let (w, f) = ratio_tenths(raw_bytes, agent_out.len());
    println!(
        "BLOCKER3_E0308 raw={} agent={} plain={} agent_ratio={w}.{f}x",
        raw_bytes,
        agent_out.len(),
        plain_out.digest.len(),
    );
    assert!(
        agent_out.len() <= AGENT_BUDGET,
        "Agent exceeded 16 KiB on 6x20 E0308: {} > {AGENT_BUDGET}",
        agent_out.len()
    );
    assert!(
        agent_out.len() < 12_408,
        "Agent should beat pre-patch 12408 B with salience folding, got {}",
        agent_out.len()
    );
    for idx in 1..=6usize {
        for fact in [
            format!("crates/mod_{idx}/src/lib.rs:42:13"),
            format!("TypeA_{idx}"),
            format!("TypeB_{idx}"),
            format!("help: convert value in mod_{idx}"),
        ] {
            assert!(
                agent_out.contains(&fact),
                "Agent lost `{fact}` on block {idx}:\n{agent_out}"
            );
        }
    }
    assert!(
        agent_out.contains("omitted lines, L"),
        "Agent must disclose folded context lines:\n{agent_out}"
    );
    // Plain must NOT be artificially cut down to 16 KiB.
    assert!(
        plain_out.digest.len() > AGENT_BUDGET,
        "Plain was unexpectedly shrunk below 16 KiB: {}",
        plain_out.digest.len()
    );

    // 2. Dense separated stderr with 6 E0308 blocks (no raw duplicate dump in Agent; full stderr in Plain).
    let mut dense_err_stderr = String::new();
    for idx in 1..=6usize {
        dense_err_stderr.push_str(&long_e0308_block(idx));
    }
    let sep_tx = RedactedTranscript {
        capture: TranscriptCapture::Separated {
            stdout: unfoldable_filler(320),
            stderr: dense_err_stderr.clone(),
        },
        outcome: ExitOutcome::ExitCode(101),
        truncated: false,
    };
    let sep_agent = sep_tx.report(
        LineMap::default(),
        Some((&mut store, handle.clone(), 2)),
        ReportMode::Agent,
    );
    assert!(
        sep_agent.len() <= AGENT_BUDGET,
        "Agent exceeded 16 KiB with dense E0308 stderr: {}",
        sep_agent.len()
    );
    assert!(
        !sep_agent.contains("[STDERR]\n"),
        "Agent duplicated already-covered E0308 stderr:\n{sep_agent}"
    );
    let plain_cmd = build_command_digest(
        &CommandLogInput {
            stdout: unfoldable_filler(50),
            stderr: dense_err_stderr,
            outcome: ExitOutcome::ExitCode(101),
        },
        handle.as_str(),
        &DigestConfig::default(),
    );
    assert!(plain_cmd.digest.contains("[STDERR]\n"), "Plain lost [STDERR]");

    // 3. Dense opaque stderr (40 KiB non-error lines with embedded SHA handles) obeys 16 KiB + honest omission.
    let sha_ref = RefHandle::build(
        RefKind::Sha256,
        "0123456789abcdef",
        b"abcd00000000000000000000000000000000000000000000000000000000wxyz",
    )?;
    let mut opaque_stderr = String::with_capacity(42_000);
    for i in 1..=450usize {
        opaque_stderr.push_str(&format!(
            "stderr_stage_{i:03} digest={} detail_step_payload_0123456789abcdef\n",
            sha_ref.as_str()
        ));
    }
    opaque_stderr.push_str("stderr_final_cause: invariant_break_991\n");
    let opaque_tx = RedactedTranscript {
        capture: TranscriptCapture::Separated {
            stdout: unfoldable_filler(140),
            stderr: opaque_stderr,
        },
        outcome: ExitOutcome::ExitCode(2),
        truncated: false,
    };
    let opaque_agent = opaque_tx.report(
        LineMap::default(),
        Some((&mut store, handle.clone(), 3)),
        ReportMode::Agent,
    );
    assert!(
        opaque_agent.len() <= AGENT_BUDGET,
        "Agent exceeded 16 KiB on 40 KiB opaque stderr: {}",
        opaque_agent.len()
    );
    assert!(opaque_agent.contains("stderr_final_cause: invariant_break_991"));
    assert!(opaque_agent.contains("omitted stderr lines, L"));
    assert_handle_integrity(
        &opaque_agent,
        &[handle.as_str(), sha_ref.as_str()],
        &["ref:sha_", "|len=64|", "abcd..wxyz}}"],
    );

    // 4. Compact machine JSON (<= 16 KiB, Success, complete) and short outputs stay verbatim.
    let json_prefix = r#"{"ok":true,"data":""#;
    let json_suffix = r#""}"#;
    let json_exact = format!(
        "{json_prefix}{}{json_suffix}\n",
        "j".repeat(COMPACT_JSON_PASSTHROUGH_MAX_BYTES - json_prefix.len() - json_suffix.len())
    );
    let json_tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(json_exact.clone()),
        outcome: ExitOutcome::ExitCode(0),
        truncated: false,
    };
    assert_eq!(
        json_tx.report(LineMap::default(), Some((&mut store, handle.clone(), 4)), ReportMode::Agent),
        json_exact
    );
    assert_eq!(
        select_presentation(&json_tx, Some(handle.as_str()), &DigestConfig::default()),
        Presentation::Plain(json_exact)
    );

    // 5. Tight 16 KiB boundary (`16_350..=16_420` bytes on ExitCode(1)) never leaks plain > 16 KiB.
    for target_len in [16_350usize, 16_370, 16_380, 16_384, 16_400] {
        let mut edge = String::with_capacity(target_len + 64);
        let mut idx = 1usize;
        while edge.len() + 64 < target_len {
            edge.push_str(&format!("step_{idx:04} unique_edge_row_0123456789abcdef_payload_x\n"));
            idx += 1;
        }
        let rem = target_len.saturating_sub(edge.len() + 1);
        edge.push_str(&format!("{}\n", "z".repeat(rem)));
        assert_eq!(edge.len(), target_len);
        let edge_tx = RedactedTranscript {
            capture: TranscriptCapture::Combined(edge),
            outcome: ExitOutcome::ExitCode(1),
            truncated: false,
        };
        let edge_out = edge_tx.report(
            LineMap::default(),
            Some((&mut store, handle.clone(), 5)),
            ReportMode::Agent,
        );
        assert!(
            edge_out.len() <= AGENT_BUDGET,
            "16 KiB cliff leaked at raw={target_len}: out={}",
            edge_out.len()
        );
    }
    Ok(())
}

#[test]
fn ambitious_10x_needle_among_dozens_of_errors_and_empirical_irreducible_limit() -> Result {
    let handle = RefHandle::build(RefKind::Log, "0123456789abcdef", b"log")?;
    let mut store = LogStore::new();

    // 1. Empirical >= 10x reduction on a 130+ KiB noisy log with 50+ unique errors + 6 E0308 + buried Traceback.
    let mut noisy = unfoldable_filler(1_800);
    for i in 1..=45usize {
        noisy.push_str(&format!(
            "WARN worker={i} downstream HTTP 404 path=/api/v2/items/{i} retry_attempt={i}\n"
        ));
    }
    for idx in 1..=6usize {
        noisy.push_str(&long_e0308_block(idx));
    }
    noisy.push_str(&six_frame_traceback("DECIMAL_OVERFLOW_MARKER"));
    let noisy_raw = noisy.len();
    let noisy_tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(noisy),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let noisy_agent = noisy_tx.report(
        LineMap::default(),
        Some((&mut store, handle.clone(), 1)),
        ReportMode::Agent,
    );
    let (nw, nf) = ratio_tenths(noisy_raw, noisy_agent.len());
    println!(
        "AMBITIOUS_10X raw={} agent={} ratio={nw}.{nf}x",
        noisy_raw,
        noisy_agent.len(),
    );
    assert!(noisy_agent.len() <= AGENT_BUDGET);
    assert!(
        noisy_raw >= noisy_agent.len().saturating_mul(10),
        "expected >= 10x reduction, got raw={} agent={}",
        noisy_raw,
        noisy_agent.len()
    );
    assert!(noisy_agent.contains("ValueError: DECIMAL_OVERFLOW_MARKER"));
    assert!(noisy_agent.contains("src/decimal_scale.py"));
    for idx in 1..=6usize {
        assert!(noisy_agent.contains(&format!("crates/mod_{idx}/src/lib.rs:42:13")));
    }

    // 2. Irreducible limit counterexample: 180 unique 1-line errors (~25 KiB, zero filler).
    // 10x is mathematically impossible without dropping most unique errors; Agent stays <= 16 KiB,
    // prioritizes root causes (Traceback + ECONNREFUSED) over HTTP 404 flood, and discloses exact omissions.
    let mut dense = String::with_capacity(28_000);
    for i in 1..=178usize {
        dense.push_str(&format!(
            "WARN worker={i:03} downstream HTTP 404 path=/api/v2/catalog/item_{i:03} detail_pad_0123456789abcdef0123456789abcdef\n"
        ));
    }
    dense.push_str("ERROR connect ECONNREFUSED host_port=5432 at crates/db/src/pool.rs:88:5\n");
    dense.push_str(&six_frame_traceback("BURIED_NEEDLE_180"));
    let dense_raw = dense.len();
    let dense_tx = RedactedTranscript {
        capture: TranscriptCapture::Combined(dense),
        outcome: ExitOutcome::ExitCode(1),
        truncated: false,
    };
    let dense_agent = dense_tx.report(
        LineMap::default(),
        Some((&mut store, handle, 2)),
        ReportMode::Agent,
    );
    let (dw, df) = ratio_tenths(dense_raw, dense_agent.len());
    println!(
        "IRREDUCIBLE_DENSE_LIMIT raw={} agent={} ratio={dw}.{df}x (10x impossible without dropping unique errors)",
        dense_raw,
        dense_agent.len(),
    );
    assert!(dense_agent.len() <= AGENT_BUDGET);
    assert!(
        dense_agent.contains("ValueError: BURIED_NEEDLE_180"),
        "Priority 0 traceback evicted by HTTP 404 flood:\n{dense_agent}"
    );
    assert!(
        dense_agent.contains("ECONNREFUSED"),
        "Priority 2 ECONNREFUSED evicted by HTTP 404 flood:\n{dense_agent}"
    );
    assert!(
        dense_agent.contains("omitted error block"),
        "Expected honest omitted error blocks notice:\n{dense_agent}"
    );
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(64)))]

    #[test]
    fn prop_handle_boundaries_never_shear_across_offsets_and_utf8(
        prefix_len in 160usize..260,
        detail_pad in 0usize..240,
        utf8_choice in 0u8..4,
        kind_choice in 0u8..4,
        max_line_chars in prop::sample::select(vec![64usize, 96, 160, 240]),
    ) {
        let unit = match utf8_choice {
            0 => "a",
            1 => "я",
            2 => "€",
            _ => "🦀",
        };
        let handle = match kind_choice {
            0 => RefHandle::build(
                RefKind::Sha256,
                "0123456789abcdef",
                b"abcd00000000000000000000000000000000000000000000000000000000wxyz",
            ).expect("sha"),
            1 => RefHandle::build(RefKind::Secret, "fedcba9876543210", b"sec").expect("sec"),
            2 => RefHandle::build(RefKind::Pii, "abcdef0123456789", b"pii").expect("pii"),
            _ => RefHandle::build(RefKind::Env, "1122334455667788", b"env").expect("env"),
        };
        let mut pad = String::new();
        while pad.len() < detail_pad {
            pad.push_str(unit);
        }
        let line = format!(
            "ERROR {} detail=\"{pad}{} end_ok\" status=503\n",
            "p".repeat(prefix_len),
            handle.as_str(),
        );
        let cfg = DigestConfig { max_line_chars, ..Default::default() };
        let res = build_digest(&line, "", &cfg);
        assert_handle_integrity(
            &res.digest,
            &[handle.as_str()],
            &["ref:sha_", "|len=64|", "abcd..wxyz}}", "ref:sec_", "ref:pii_", "ref:env_"],
        );
    }

    #[test]
    fn prop_agent_digest_always_respects_16kib_and_preserves_priority_needle(
        filler_lines in 240usize..340,
        http_flood in 10usize..120,
        stderr_lines in 0usize..220,
        gap in prop::option::of(5usize..80),
    ) {
        let mut stdout = unfoldable_filler(filler_lines);
        for i in 1..=http_flood {
            stdout.push_str(&format!(
                "WARN worker={i} downstream HTTP 404 item={i} extra_context_0123456789abcdef\n"
            ));
        }
        stdout.push_str(&six_frame_traceback("PROP_NEEDLE_CAUSE"));
        let mut stderr = String::new();
        for j in 1..=stderr_lines {
            stderr.push_str(&format!("stderr_diag_row_{j:03} opaque_payload_0123456789abcdef\n"));
        }
        let combined_lines = stdout.lines().count() + stderr.lines().count();
        let jumps = match gap {
            Some(skip) => vec![(filler_lines + 1, skip)],
            None => Vec::new(),
        };
        let map = LineMap::new(jumps, combined_lines).expect("map");
        let handle = RefHandle::build(RefKind::Log, "0123456789abcdef", b"log").expect("h");
        let mut store = LogStore::new();
        let tx = RedactedTranscript {
            capture: TranscriptCapture::Separated { stdout, stderr },
            outcome: ExitOutcome::ExitCode(1),
            truncated: false,
        };
        let out = tx.report(map, Some((&mut store, handle, 1)), ReportMode::Agent);
        prop_assert!(out.len() <= AGENT_BUDGET, "len={} > {AGENT_BUDGET}", out.len());
        prop_assert!(
            out.contains("ValueError: PROP_NEEDLE_CAUSE"),
            "lost priority needle:\n{out}"
        );
        if gap.is_some() {
            prop_assert!(out.contains("capture truncated"), "missing gap disclosure:\n{out}");
        }
    }
}
