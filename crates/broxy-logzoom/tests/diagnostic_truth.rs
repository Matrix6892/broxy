use std::collections::HashMap;

use broxy_logzoom::{
    CommandLogInput, DigestConfig, ExitOutcome, LogEntry, LogStore, build_command_digest,
    build_digest, should_use_digest,
};
use broxy_vault::{RefHandle, RefKind};
use proptest::prelude::*;

fn grep_error(pattern: &str) -> String {
    let handle = RefHandle::build(RefKind::Log, "abcd", b"log").expect("handle");
    let entry = LogEntry::from_cleaned(handle, String::new(), 0);
    entry
        .grep(pattern, 1)
        .expect_err("invalid syntax")
        .to_string()
}

#[test]
fn field_reports() {
    for (diagnostic, code) in [
        ("bash: -c: option requires an argument", 2),
        ("sh: line 1: two: command not found", 127),
        ("sh: --: invalid option", 2),
    ] {
        let config = DigestConfig::default();
        assert_eq!(build_digest(diagnostic, "", &config).unique_errors, 1);
        let input = CommandLogInput {
            stdout: String::new(),
            stderr: diagnostic.into(),
            outcome: ExitOutcome::ExitCode(code),
        };
        let result = build_command_digest(&input, "", &config);
        assert!(
            result
                .digest
                .starts_with(&format!("FAILED (exit code {code})"))
        );
        assert!(result.digest.contains(diagnostic));
    }
    let raw = build_digest("line1\nline2", "", &DigestConfig::default());
    assert!(!raw.digest.contains("[TOP REPEATED]"));
    assert!(raw.digest.contains("L2 line2"));
    assert!(grep_error("[invalid-regex").contains("unclosed character class at line 1, column 1"));
    assert!(!should_use_digest(30, 30));
    let tiny = "a\n".repeat(21);
    let digest = build_digest(&tiny, "", &DigestConfig::default()).digest;
    assert!(!should_use_digest(tiny.len(), digest.len()));
}

#[test]
fn stored_command_uses_digest_line_numbers_across_streams() {
    let input = CommandLogInput {
        stdout: "error: stdout without newline".into(),
        stderr: "\x1b[31m  at diagnostic:42\x1b[0m\nopaque failure".into(),
        outcome: ExitOutcome::Signal(9),
    };
    let handle = RefHandle::build(RefKind::Log, "abcd", b"log").expect("handle");
    let mut store = LogStore::new();
    let digest = store.ingest_command_at(handle.clone(), &input, &Default::default(), 10);
    assert_eq!(digest.total_lines, 3);
    assert!(
        digest
            .digest
            .contains("[STDERR]\n  at diagnostic:42\nopaque failure")
    );
    let lines = store.slice_at(handle.as_str(), 2, 3, 11).expect("live log");
    assert_eq!(lines, "2:   at diagnostic:42\n3: opaque failure\n");
    assert_eq!(
        digest,
        build_command_digest(&input, handle.as_str(), &Default::default())
    );
}

#[test]
fn grep_diagnostics_discard_multiline_and_oversized_source() {
    let error = grep_error("CANARY_SECRET_99999\nλ[");
    assert!(error.contains("unclosed character class at line 2, column 2"));
    assert!(!error.contains("CANARY"));
    let error = grep_error(&format!("{}[", "CANARY_SECRET_99999".repeat(2048)));
    assert!(error.len() <= 180);
    assert!(!error.contains("CANARY"));
}

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES").map_or(default, |value| {
        default.max(value.parse().expect("BROXY_GATE_CASES must be a u32"))
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(ProptestConfig::default().cases)))]
    #[test]
    fn exact_rows_match_frequency_oracle(
        rows in prop::collection::vec((prop_oneof![
            "line[1-3]", "item 1[01]", "λ[0-3]🦀", "row[a-z ]{0,12}",
        ], any::<bool>()), 2..90)
    ) {
        let mut expected: HashMap<&str, usize> = HashMap::new();
        let mut raw = String::new();
        for (row, styled) in &rows {
            *expected.entry(row).or_default() += 1;
            if *styled { raw.push_str("\x1b[32m"); }
            raw.push_str(row);
            if *styled { raw.push_str("\x1b[0m"); }
            raw.push('\n');
        }
        expected.retain(|_, count| *count >= 2);
        let cfg = DigestConfig { max_top_repeated: rows.len(), ..Default::default() };
        let result = build_digest(&raw, "", &cfg);
        let mut actual = HashMap::new();
        for line in result.digest.lines() {
            if let Some((location, literal)) = line.split_once(" [x") {
                let (count, sample) = literal.split_once("] ").expect("repeat syntax");
                let index = location.strip_prefix('L').expect("location").parse::<usize>()?;
                prop_assert_eq!(&rows[index-1].0, sample);
                prop_assert!(actual.insert(sample, count.parse::<usize>()?).is_none());
            }
        }
        prop_assert_eq!(actual, expected);
    }

    #[test]
    fn outcome_and_stream_evidence(
        code in 1..256i32, signal in 1..32i32,
        diagnostic in prop::sample::select(vec!["", "bash: -c: option requires an argument",
            "sh: --: invalid option", "opaque λ detail", "first diagnostic\nsecond diagnostic"]),
        stdout in prop::sample::select(vec!["", "0 failed, 0 errors", "test foo_error ... ok"]),
    ) {
        for (outcome, prefix) in [
            (ExitOutcome::ExitCode(code), format!("FAILED (exit code {code})")),
            (ExitOutcome::Signal(signal), format!("FAILED (signal {signal})")),
            (ExitOutcome::SpawnFailed, "FAILED (spawn failed)".into()),
        ] {
            let input = CommandLogInput { stdout: stdout.into(), stderr: diagnostic.into(), outcome };
            let cfg = DigestConfig { max_line_chars: 4, tail_lines: 0, ..Default::default() };
            let result = build_command_digest(&input, "", &cfg);
            prop_assert!(result.digest.starts_with(&prefix));
            prop_assert!(!result.digest.contains("unique_errors=0"));
            if !diagnostic.is_empty() {
                let (_, stderr) = result.digest.split_once("[STDERR]\n").expect("stderr section");
                prop_assert!(stderr.contains(diagnostic));
            }
        }
        for outcome in [ExitOutcome::Success, ExitOutcome::ExitCode(0)] {
            let input = CommandLogInput { stdout: stdout.into(), stderr: stdout.into(), outcome };
            let result = build_command_digest(&input, "", &Default::default());
            prop_assert_eq!(result.unique_errors, 0);
            prop_assert!(!result.digest.contains("FAILED"));
        }
    }

    #[test]
    fn savings_follow_actual_rendering(n in 18usize..31, size in 4000usize..4201, handle_len in 0usize..1800) {
        let mut raw = "x\n".repeat(n-1);
        raw.push_str(&"λ".repeat((size-raw.len())/2));
        let result = build_digest(&raw, &"h".repeat(handle_len), &Default::default());
        prop_assert_eq!(should_use_digest(raw.len(), result.digest.len()), result.digest.len() < raw.len());
        let percent = raw.len().saturating_sub(result.digest.len()) * 100 / raw.len();
        prop_assert_eq!(usize::from(result.reduction_percent), percent);
        prop_assert!(result.digest.contains(&format!("saved={:02}%", percent)), "{}", result.digest);
    }

    #[test]
    fn invalid_regex_retains_parser_reason_and_location(
        padding in "[a-zλ]{0,40}",
        category in prop::sample::select(vec![
            ("[", "unclosed character class", 1), ("(", "unclosed group", 1),
            ("*foo", "repetition operator missing expression", 1),
            (r"\xZZ", "invalid hexadecimal digit", 3),
            ("[z-a]", "invalid character class range", 2),
        ])
    ) {
        let (invalid, reason, column) = category;
        let prefix = format!("CANARY_SECRET_99999{padding}|");
        let result = grep_error(&format!("{prefix}{invalid}"));
        prop_assert!(result.contains(reason), "{}", result);
        let location = format!("line 1, column {}", prefix.chars().count() + column);
        prop_assert!(result.contains(&location), "{}", result);
        prop_assert!(!result.contains("CANARY_SECRET_99999"));
        prop_assert!(result.len() <= 180);
    }
}
