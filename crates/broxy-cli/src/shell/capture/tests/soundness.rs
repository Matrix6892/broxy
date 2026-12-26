//! Unit adversarial corpus proving closed-world triage parsing, pre-truncation prefix witness
//! closure, and refusal of live-daemon fallback to offline.

use std::io::Cursor;

use broxy_proxy::IpcTermination;
use broxy_vault::{RefHandle, RefKind};

use super::super::{
    drain::{DrainOutcome, drain, resolve_utf8_salvage},
    recovery::{PresentationBinding, salvage_presentation_malformed, validate_triage_json},
    triage_schema::{matches_observation, validate_delivery_triage},
    witness::PrefixWitness,
};

const FACT: &str = "src/lib.rs:42:13: error[E0308]: mismatched types\n";

#[test]
fn closed_triage_rejects_unknown_fields_missing_fields_and_forged_outcomes() {
    let valid = r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"truncated":true,"total_lines":2,"error_lines":1,"unique_frames":1,"unclassified_errors":0,"drill_needed":true,"frames":[{"category":"rustc","code":"E0308","file":"src/lib.rs","line":42,"col":13,"excerpt":"mismatched types","count":1}]}"#;
    let parsed = validate_triage_json(valid, IpcTermination::Success, 2, true)
        .expect("valid canonical triage");
    assert_eq!(parsed.prefix_lines, Some(2));
    assert!(parsed.triage_json.contains("\"E0308\""));

    let secret = concat!("sk_live_", "0123456789abcdefghijklmnop");
    let fake_log = concat!("{{", "ref:log_0123456789abcdef}}");
    let tok_key = "token";
    let forged_cases = [
        // Exact Astra blocker 1 repro: unknown extra=CANARY, missing frames/outcome/exit_code.
        r#"{"schema":"broxy.triage.v2","truncated":true,"drill_needed":true,"total_lines":1,"extra":"CANARY"}"#.to_owned(),
        // Unknown top-level field even with all required fields present.
        r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"truncated":true,"total_lines":1,"error_lines":0,"unique_frames":0,"unclassified_errors":0,"drill_needed":true,"frames":[],"extra":"CANARY"}"#.to_owned(),
        // Missing frames.
        r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"truncated":true,"total_lines":1,"error_lines":0,"unique_frames":0,"unclassified_errors":0,"drill_needed":true}"#.to_owned(),
        // Missing outcome.
        r#"{"schema":"broxy.triage.v2","exit_code":0,"truncated":true,"total_lines":1,"error_lines":0,"unique_frames":0,"unclassified_errors":0,"drill_needed":true,"frames":[]}"#.to_owned(),
        // Wrong exit_code for ok outcome.
        r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":7,"truncated":true,"total_lines":1,"error_lines":0,"unique_frames":0,"unclassified_errors":0,"drill_needed":true,"frames":[]}"#.to_owned(),
        // Unknown field inside frame.
        r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"truncated":true,"total_lines":2,"error_lines":1,"unique_frames":1,"unclassified_errors":0,"drill_needed":true,"frames":[{"category":"rustc","code":"E0308","count":1,"extra":"CANARY"}]}"#.to_owned(),
        // Unknown category.
        r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"truncated":true,"total_lines":2,"error_lines":1,"unique_frames":1,"unclassified_errors":0,"drill_needed":true,"frames":[{"category":"canary","code":"E0308","count":1}]}"#.to_owned(),
        // Arbitrary code.
        r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"truncated":true,"total_lines":2,"error_lines":1,"unique_frames":1,"unclassified_errors":0,"drill_needed":true,"frames":[{"category":"rustc","code":"CANARY","count":1}]}"#.to_owned(),
        // Unsafe file path.
        r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"truncated":true,"total_lines":2,"error_lines":1,"unique_frames":1,"unclassified_errors":0,"drill_needed":true,"frames":[{"category":"rustc","code":"E0308","file":"/etc/passwd","line":1,"count":1}]}"#.to_owned(),
        // Forged incomplete_reason.
        r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"truncated":true,"partial":true,"omitted_lines":1,"incomplete_reason":"CANARY","total_lines":2,"error_lines":0,"unique_frames":0,"unclassified_errors":0,"drill_needed":true,"frames":[]}"#.to_owned(),
        // Raw secret in excerpt.
        format!(r#"{{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"truncated":true,"total_lines":2,"error_lines":1,"unique_frames":1,"unclassified_errors":1,"drill_needed":true,"frames":[{{"category":"unclassified","code":"UNCLASSIFIED","excerpt":"{tok_key}={secret}","count":1}}]}}"#),
        // Log handle in excerpt.
        format!(r#"{{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"truncated":true,"total_lines":2,"error_lines":1,"unique_frames":1,"unclassified_errors":1,"drill_needed":true,"frames":[{{"category":"unclassified","code":"UNCLASSIFIED","excerpt":"see {fake_log}","count":1}}]}}"#),
        // Inflated total_lines above max_lines=2.
        r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"truncated":true,"total_lines":99,"error_lines":0,"unique_frames":0,"unclassified_errors":0,"drill_needed":true,"frames":[]}"#.to_owned(),
        // Nonzero count=0.
        r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"truncated":true,"total_lines":2,"error_lines":1,"unique_frames":1,"unclassified_errors":0,"drill_needed":true,"frames":[{"category":"rustc","code":"E0308","count":0}]}"#.to_owned(),
        // Line 0 or col without line.
        r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"truncated":true,"total_lines":2,"error_lines":1,"unique_frames":1,"unclassified_errors":0,"drill_needed":true,"frames":[{"category":"rustc","code":"E0308","col":4,"count":1}]}"#.to_owned(),
        // Duplicate frame.
        r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"truncated":true,"total_lines":2,"error_lines":2,"unique_frames":2,"unclassified_errors":0,"drill_needed":true,"frames":[{"category":"rustc","code":"E0308","count":1},{"category":"rustc","code":"E0308","count":1}]}"#.to_owned(),
    ];
    for case in &forged_cases {
        assert!(
            validate_triage_json(case, IpcTermination::Success, 2, true).is_none(),
            "must reject forged triage: {case}"
        );
    }
    // Mismatched observed child termination MUST be rejected even when JSON is otherwise valid.
    assert!(validate_triage_json(valid, IpcTermination::ExitCode(7), 2, true).is_none());
    assert!(validate_triage_json(valid, IpcTermination::Signal(15), 2, true).is_none());
    assert!(validate_triage_json(valid, IpcTermination::SpawnFailed, 2, true).is_none());
}

#[test]
fn delivery_triage_enforces_frame_cap_unclassified_and_log_ref_invariants() -> Result<(), String> {
    let frames_32: Vec<serde_json::Value> = (1..=32u16)
        .map(|i| {
            serde_json::json!({
                "category": "rustc",
                "code": format!("E{i:04}"),
                "file": "src/lib.rs",
                "line": i,
                "count": 1,
            })
        })
        .collect();
    let report = |total: usize, errors: usize, unique: usize, drill: bool| {
        serde_json::json!({
            "schema": "broxy.triage.v2",
            "outcome": "ok",
            "exit_code": 0,
            "total_lines": total,
            "error_lines": errors,
            "unique_frames": unique,
            "unclassified_errors": 0,
            "drill_needed": drill,
            "frames": frames_32,
        })
        .to_string()
    };

    // Exact producer invariant (triage.rs:94): unique_frames > MAX_FRAMES (33 > 32) forces drill_needed=true.
    let capped_false = report(33, 33, 33, false);
    assert!(
        validate_delivery_triage(&capped_false, IpcTermination::Success, false, 33, 0, true)
            .is_none(),
        "unique_frames=33 with drill_needed=false must be rejected"
    );
    let capped_true = report(33, 33, 33, true);
    assert!(
        validate_delivery_triage(&capped_true, IpcTermination::Success, false, 33, 0, true)
            .is_some(),
        "unique_frames=33 with drill_needed=true must be accepted"
    );
    // Nearest valid boundary: unique_frames == 32 with drill_needed=false is valid.
    let exact_32 = report(32, 32, 32, false);
    assert!(
        validate_delivery_triage(&exact_32, IpcTermination::Success, false, 32, 0, true).is_some(),
        "unique_frames=32 with drill_needed=false must remain valid"
    );

    // Unclassified frame counts and zero-frame error invariants.
    let uncl_exceeds = r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"total_lines":2,"error_lines":1,"unique_frames":1,"unclassified_errors":0,"drill_needed":false,"frames":[{"category":"unclassified","code":"UNCLASSIFIED","excerpt":"boom","count":1}]}"#;
    assert!(validate_delivery_triage(uncl_exceeds, IpcTermination::Success, false, 2, 0, true).is_none());
    let uncl_dropped_no_drill = r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"total_lines":2,"error_lines":2,"unique_frames":1,"unclassified_errors":2,"drill_needed":false,"frames":[{"category":"unclassified","code":"UNCLASSIFIED","excerpt":"boom","count":1}]}"#;
    assert!(validate_delivery_triage(uncl_dropped_no_drill, IpcTermination::Success, false, 2, 0, true).is_none());
    let uncl_dropped_drill = r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"total_lines":2,"error_lines":2,"unique_frames":1,"unclassified_errors":2,"drill_needed":true,"frames":[{"category":"unclassified","code":"UNCLASSIFIED","excerpt":"boom","count":1}]}"#;
    assert!(validate_delivery_triage(uncl_dropped_drill, IpcTermination::Success, false, 2, 0, true).is_some());
    let zero_frames_coded = r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"total_lines":2,"error_lines":2,"unique_frames":0,"unclassified_errors":0,"drill_needed":true,"frames":[]}"#;
    assert!(validate_delivery_triage(zero_frames_coded, IpcTermination::Success, false, 2, 0, true).is_none());

    let undercount = r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"total_lines":2,"error_lines":2,"unique_frames":1,"unclassified_errors":0,"drill_needed":false,"frames":[{"category":"rustc","code":"E0308","count":1}]}"#;
    for (report, valid) in [
        (undercount.to_owned(), false),
        (undercount.replace("\"count\":1", "\"count\":2"), true),
    ] {
        assert_eq!(matches_observation(&report, IpcTermination::Success, 0, false, None, false, Some(2)), valid);
        assert_eq!(validate_delivery_triage(&report, IpcTermination::Success, false, 2, 0, true).is_some(), valid);
    }

    // matches_observation rejects inner log_ref when store_log=false and outer/inner mismatch when store_log=true.
    let handle_a = RefHandle::build(RefKind::Log, "0123456789abcdef", b"log")
        .map_err(|e| e.to_string())?;
    let handle_b = RefHandle::build(RefKind::Log, "fedcba9876543210", b"log")
        .map_err(|e| e.to_string())?;
    let with_a = format!(
        r#"{{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"log_ref":"{}","total_lines":1,"error_lines":0,"unique_frames":0,"unclassified_errors":0,"drill_needed":false,"frames":[]}}"#,
        handle_a.as_str()
    );
    let without_ref = r#"{"schema":"broxy.triage.v2","outcome":"ok","exit_code":0,"total_lines":1,"error_lines":0,"unique_frames":0,"unclassified_errors":0,"drill_needed":false,"frames":[]}"#;
    assert!(!matches_observation(&with_a, IpcTermination::Success, 0, false, None, false, Some(1)));
    assert!(!matches_observation(&with_a, IpcTermination::Success, 0, true, Some(&handle_b), false, Some(1)));
    assert!(matches_observation(&with_a, IpcTermination::Success, 0, true, Some(&handle_a), false, Some(1)));
    assert!(matches_observation(without_ref, IpcTermination::Success, 0, false, None, false, Some(1)));
    Ok(())
}

#[test]
fn overflow_witness_blocks_dropped_middle_openers_and_pure_jsonl_while_keeping_valid_cases()
-> Result<(), String> {
    let head = "ordinary row\n".repeat(18_500); // ~240,500 bytes (past 192 KiB Window head)
    let tail = "ordinary row\n".repeat(27_000); // ~351,000 bytes (pushes opener out of middle)

    // 1) Pure JSONL > 512 KiB + 0xff -> witness has_non_json == false -> refused.
    let mut pure_jsonl = "1\n".repeat(262_145).into_bytes();
    pure_jsonl.push(0xff);
    assert_overflow_utf8_refused(pure_jsonl)?;

    // 2) Exact Astra 2B repro + sibling dropped-middle openers -> ALL refused.
    let dashes = "-".repeat(5);
    let openers = [
        "`\n".to_owned(),
        "const tpl = `\n".to_owned(),
        "let raw = r#\"\n".to_owned(),
        "doc = \"\"\"\n".to_owned(),
        "doc = '''\n".to_owned(),
        "msg = \"unclosed\n".to_owned(),
        format!("{dashes}BEGIN PRIVATE KEY{dashes}\n"),
        format!("{dashes}END PRIVATE KEY{dashes}\n"),
        "{\n  \"k\": \"v\",\n".to_owned(),
        "\x1b[31mconst tpl = `\x1b[0m\n".to_owned(),
        format!("{} `{}\n", "a".repeat(20_000), "b".repeat(5_000)),
        format!("{}\n", "z".repeat(70_000)),
    ];
    for opener in openers {
        let mut payload = format!("{head}{opener}{tail}{FACT}").into_bytes();
        payload.push(0xff);
        assert_overflow_utf8_refused(payload)?;
    }

    // 3) Valid closed constructs in the dropped middle STILL salvage E0308 cleanly!
    let valid_middles = [
        "const ok = `closed`;\n".to_owned(),
        "INFO {\n  \"ok\": true\n}\n".to_owned(),
        format!("{dashes}BEGIN CERTIFICATE{dashes}\nMIIE\n{dashes}END CERTIFICATE{dashes}\n"),
        "WARN: don't retry, expected `u32`, found `String`\n".to_owned(),
    ];
    for middle in valid_middles {
        let mut payload = format!("{FACT}{head}{middle}{tail}").into_bytes();
        payload.push(0xff);
        let DrainOutcome::InvalidUtf8 { salvage, .. } = drain(Cursor::new(payload), None) else {
            return Err("expected invalid UTF-8".into());
        };
        let saved = resolve_utf8_salvage(salvage, None, IpcTermination::Success)
            .ok_or("valid closed middle must still salvage")?;
        assert!(saved.triage_json.contains("E0308"));
    }
    Ok(())
}

#[test]
fn witness_rejects_omission_followed_by_invalid_utf8_and_presentation_refuses_live_daemon() {
    let mut witness = PrefixWitness::new();
    witness.feed_line(FACT);
    witness.feed_line("{\"token\": NaN}\n");
    assert!(
        witness.prove_salvageable().is_none(),
        "just_omitted right before fault cannot prove next line was not a closer"
    );
    witness.feed_line("ordinary follow-up\n");
    assert!(witness.prove_salvageable().is_some());

    let tok_key = "token";
    let multi = format!("{FACT}INFO {{\n  \"{tok_key}\": \"SYNTH\",\n  \"bad\": NaN\n}}\n");
    assert!(
        salvage_presentation_malformed(
            &multi,
            IpcTermination::Success,
            PresentationBinding::RefuseLiveDaemon,
        )
        .is_none(),
        "live daemon without capture_window.v1 must NEVER fall back to offline"
    );
}

fn assert_overflow_utf8_refused(payload: Vec<u8>) -> Result<(), String> {
    let DrainOutcome::InvalidUtf8 { salvage, .. } = drain(Cursor::new(payload), None) else {
        return Err("expected InvalidUtf8".into());
    };
    assert!(
        resolve_utf8_salvage(salvage, None, IpcTermination::Success).is_none(),
        "unsafe/unproven overflow prefix must refuse salvage"
    );
    Ok(())
}
