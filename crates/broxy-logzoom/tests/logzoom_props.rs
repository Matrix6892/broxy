use std::time::Instant;

use broxy_logzoom::{DigestConfig, LogStore, strip_ansi};
use broxy_vault::{RefHandle, RefKind};
use proptest::prelude::*;

#[test]
fn ten_thousand_line_log_achieves_85_percent_reduction_and_sub_5ms_drilldown() {
    let mut raw = String::with_capacity(900_000);
    for i in 1..=9_985usize {
        raw.push_str(&format!(
            "\x1b[32mINFO\x1b[0m 2026-11-29T13:00:{:02}Z worker={} req_id={} status=200 latency={}ms handled cleanly\n",
            i % 60,
            i % 8,
            i,
            (i % 25) + 1
        ));
        if i == 1_234 {
            raw.push_str("\x1b[31mERROR\x1b[0m database connection refused on port 5432\n");
            raw.push_str("  at db::pool::connect (src/db/pool.rs:88)\n");
            raw.push_str("  Caused by: Connection reset by peer (os error 104)\n");
        }
        if i == 5_555 {
            raw.push_str("ERROR database connection refused on port 5432\n");
            raw.push_str("  at db::pool::connect (src/db/pool.rs:88)\n");
            raw.push_str("  Caused by: Connection reset by peer (os error 104)\n");
        }
        if i == 8_888 {
            raw.push_str("PANIC index out of bounds: the len is 4 but the index is 9\n");
            raw.push_str("  --> src/parser/frame.rs:142:17\n");
        }
    }
    for j in 1..=10usize {
        raw.push_str(&format!("WARN retrying upstream attempt={j}\n"));
    }

    let handle = RefHandle::build(RefKind::Log, "a4f1", b"log").expect("handle");
    let mut store = LogStore::new();
    let res = store.ingest(handle.clone(), &raw, &DigestConfig::default());

    assert!(res.total_lines >= 10_000, "lines={}", res.total_lines);
    assert_eq!(res.unique_errors, 2);
    assert!(
        res.reduction_percent >= 85,
        "expected >= 85% reduction, got {}% (raw={} digest={})",
        res.reduction_percent,
        res.raw_chars,
        res.digest_chars
    );
    assert!(!res.digest.contains("\x1b["), "ANSI leaked into digest");
    assert!(res.digest.contains("database connection refused"));
    assert!(res.digest.contains("src/db/pool.rs:88"));
    assert!(res.digest.contains("[occurrences=2]"));
    assert!(res.digest.contains("PANIC index out of bounds"));
    assert!(res.digest.contains("src/parser/frame.rs:142:17"));

    // Verify sub-5ms O(1) line slice
    let t0 = Instant::now();
    let sliced = store.slice(handle.as_str(), 1234, 1238).expect("slice");
    let slice_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(sliced.contains("database connection refused"));
    assert!(sliced.contains("1235:"));
    assert!(slice_ms < 5.0, "slice took {slice_ms:.3} ms (>= 5ms)");

    // Verify sub-5ms DFA grep
    let t1 = Instant::now();
    let hits = store.grep(handle.as_str(), "index out of bounds", 10).expect("grep");
    let grep_ms = t1.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(hits.len(), 1);
    assert!(hits[0].text.contains("PANIC index out of bounds"));
    eprintln!("10k fixture: raw={} digest={} saved={}% slice={slice_ms:.3}ms grep={grep_ms:.3}ms", res.raw_chars, res.digest_chars, res.reduction_percent);
    assert!(grep_ms < 5.0, "grep took {grep_ms:.3} ms (>= 5ms)");
}

#[test]
fn ansi_stripper_handles_csi_osc_and_plain_text() {
    let styled = "\x1b[1;31mERROR\x1b[0m: \x1b]8;;https://example.com\x07link\x1b]8;;\x07 done";
    assert_eq!(strip_ansi(styled), "ERROR: link done");
}

#[test]
fn distinct_http_error_codes_are_never_merged_and_expired_logs_evict() {
    let raw = "2026-11-29T13:00:01Z error: HTTP 401 unauthorized\n\
               2026-11-29T13:00:02Z error: HTTP 403 forbidden\n\
               2026-11-29T13:00:03Z error: HTTP 401 unauthorized\n";
    let handle = RefHandle::build(RefKind::Log, "c0de", b"log").expect("h");
    let mut store = LogStore::with_config(broxy_logzoom::LogStoreConfig {
        ttl_ms: 500,
        max_total_bytes: 1024 * 1024,
        max_entries: 4,
    });
    let res = store.ingest_at(handle.clone(), raw, &DigestConfig::default(), 100);
    assert_eq!(res.unique_errors, 2, "HTTP 401 and 403 must NOT be merged!");
    assert!(res.digest.contains("HTTP 401"));
    assert!(res.digest.contains("HTTP 403"));
    assert!(res.digest.contains("[occurrences=2]"));

    // Live before TTL
    assert!(store.slice_at(handle.as_str(), 1, 2, 400).is_ok());
    // Expired after TTL -> NotFound and evicted from store
    assert!(store.slice_at(handle.as_str(), 1, 2, 700).is_err());
    assert!(store.is_empty());
}

#[test]
fn single_oversized_log_never_exceeds_store_byte_budget() {
    let mut store = LogStore::with_config(broxy_logzoom::LogStoreConfig {
        ttl_ms: 60_000,
        max_total_bytes: 256,
        max_entries: 4,
    });
    let big = "ERROR line with details\n".repeat(40); // 960 bytes > 256
    let handle = RefHandle::build(RefKind::Log, "0123456789abcdef", b"log").expect("h");
    let digest = store.ingest_at(handle.clone(), &big, &DigestConfig::default(), 1);
    assert_eq!(digest.unique_errors, 1);
    assert!(
        store.total_bytes() <= 256,
        "store exceeded byte budget: {} > 256",
        store.total_bytes()
    );
    assert!(
        store.total_capacity_bytes() <= 256,
        "store retained oversized heap capacity: {} > 256",
        store.total_capacity_bytes()
    );
    assert!(store.contains_handle(&handle));
}

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES").map_or(default, |value| {
        default.max(value.parse().expect("BROXY_GATE_CASES must be a u32"))
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(ProptestConfig::default().cases)))]
    #[test]
    fn prop_slice_returns_exact_lines_without_ansi(
        lines in proptest::collection::vec("[a-zA-Z0-9 _=-]{1,40}", 1..80),
        start_raw in 1usize..80,
        len in 0usize..15,
    ) {
        let joined = lines.join("\n");
        let handle = RefHandle::build(RefKind::Log, "beef", b"log").expect("h");
        let mut store = LogStore::new();
        let _digest = store.ingest(handle.clone(), &joined, &DigestConfig::default());

        let start = start_raw.min(lines.len()).max(1);
        let end = (start + len).min(lines.len());
        let sliced = store.slice(handle.as_str(), start, end).expect("slice");
        let got_lines: Vec<&str> = sliced.lines().collect();
        prop_assert_eq!(got_lines.len(), end - start + 1);
        for (idx, line) in got_lines.iter().enumerate() {
            let expected = format!("{}: {}", start + idx, lines[start - 1 + idx]);
            prop_assert_eq!(line, &expected);
        }
    }
}

fn errors_in(line: &str) -> usize {
    broxy_logzoom::build_digest(line, "", &DigestConfig::default()).unique_errors
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(ProptestConfig::default().cases)))]
    #[test]
    fn passing_test_names_are_data(
        name in "[a-zA-Z0-9_]{1,24}",
        keyword in prop::sample::select(vec!["failed", "error", "panic", "fatal"]),
    ) {
        let name = format!("{name}_{keyword}");
        for line in [
            format!("test tests::{name} ... ok"),
            format!("ok  example.org/{name} 0.012s"),
            format!("   Compiling {name}-error v1.2.3"),
        ] {
            prop_assert_eq!(errors_in(&line), 0, "{}", line);
        }
    }

    #[test]
    fn successful_summaries_have_no_errors(passed in 1u32..10000) {
        for line in [
            format!("test result: ok. {passed} passed; 0 failed; 0 ignored"),
            format!("==== {passed} passed, 0 failed, 0 errors, 0 warnings in 1s ===="),
            format!("Tests: 0 failed, {passed} passed, {passed} total"),
            format!("passed={passed} errors=0 failed=0"),
            format!("Passed: {passed}, Errors: 0, Failed: 0"),
        ] {
            prop_assert_eq!(errors_in(&line), 0, "{}", line);
        }
    }

    #[test]
    fn zero_counts_do_not_hide_other_failures(n in 1u32..10000, name in "[a-z]{1,16}") {
        for line in [
            format!("{n} failed, 0 errors"), format!("{n} errors, 0 failed"),
            format!("tests: errors={n}, failed=0"), format!("0 failed, errors=0{n}"),
            format!("FAILED {name}"), format!("error[E{n:04}]: {name}"),
            format!("0 errors; error: {name}"), format!("FATAL {name}"),
            format!("thread '{name}' panicked at main.rs:{n}"), format!("Traceback: {name}"),
            format!("--- FAIL: Test{name} (0.01s)"), format!("FAIL {name}"),
        ] {
            prop_assert!(errors_in(&line) > 0, "{}", line);
            let nested = format!("FATAL: previous error\n  {line}");
            prop_assert_eq!(errors_in(&nested), 2, "{}", nested);
        }
    }
}
