//! Regression and adversarial boundary tests for mixed-output local recovery,
//! daemon-owned capture windows, and structured IPC failure categories.

use std::error::Error;

use broxy_logzoom::ReportMode;
use broxy_proxy::{
    CaptureFinish, CaptureId, IpcErrorCode, IpcRequest, IpcResponse, IpcTermination, JsonRecovery,
    OMITTED_MALFORMED_JSON_LINE, OversizedJsonPolicy, ProxyError, SessionDaemon, StreamRedactor,
    plan_mixed_isolation, shell::redaction::Surface,
};
use broxy_scanner::{ScanPolicy, ScannerEngine};
use broxy_vault::{SessionSalt, Vault, VaultConfig};

const FACT: &str = "src/lib.rs:42:13: error[E0308]: mismatched types\n";
const MARKER: &str = "SYNTHETIC_BROXY_FIXTURE";

#[test]
fn safe_mixed_local_transcripts_isolate_malformed_json_and_protect_siblings()
-> Result<(), Box<dyn Error>> {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([11; 32]));

    let broken = serde_json::json!({"token": serde_json::Value::Null, "secret": MARKER})
        .to_string()
        .replace("null", "NaN");
    let valid = serde_json::json!({"token": MARKER, "line": 1}).to_string();
    let dup_key = r#"{"user":"HiddenA","us\u0065r":"HiddenB"}"#;

    for (label, input) in [
        ("private_malformed", format!("{FACT}example {broken}\n")),
        (
            "source_literal_raw",
            format!("{FACT}let stub = r#\"{broken}\"#;\n"),
        ),
        (
            "source_literal_single",
            format!("{FACT}let stub = '{broken}';\n"),
        ),
        (
            "prefixed_tag",
            format!("{FACT}[INFO] dump {broken}\n"),
        ),
        (
            "valid_and_broken",
            format!("{FACT}valid {valid}\nexample {broken}\n"),
        ),
        ("duplicate_key_mixed", format!("{FACT}DEBUG {dup_key}\n")),
    ] {
        let recovered = Surface::Local.redact_mixed_transcript(
            &engine,
            &policy,
            &mut vault,
            &input,
            1,
        )?;
        assert_eq!(recovered.omitted_lines, 1, "case={label}");
        assert!(recovered.text.contains("E0308"), "lost E0308 in {label}");
        assert!(
            recovered.text.contains(OMITTED_MALFORMED_JSON_LINE),
            "missing omission marker in {label}"
        );
        assert!(
            !recovered.text.contains(MARKER),
            "leaked marker in {label}: {}",
            recovered.text
        );
        assert!(!recovered.text.contains("HiddenA") && !recovered.text.contains("HiddenB"));
        if label == "valid_and_broken" {
            assert!(recovered.text.contains("{{ref:sec_"));
        }

        // Strict Surface::Local.content and cloud Surface::Provider MUST still fail closed!
        assert!(
            Surface::Local
                .content(&engine, &policy, &mut vault, &input, 1)
                .is_err(),
            "strict local must reject {label}"
        );
        assert!(
            Surface::Provider
                .redact_mixed_transcript(&engine, &policy, &mut vault, &input, 1)
                .is_err(),
            "cloud provider must always reject {label}"
        );
        assert!(
            Surface::Provider
                .content(&engine, &policy, &mut vault, &input, 1)
                .is_err(),
            "cloud provider content must always reject {label}"
        );
    }
    Ok(())
}

#[test]
fn pure_documents_and_unclear_boundaries_always_fail_closed() -> Result<(), Box<dyn Error>> {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([17; 32]));

    let tok_key = "token";
    let pwd_key = "password";
    let dashes = "-".repeat(5);
    let pem_begin = format!("{dashes}BEGIN PRIVATE KEY{dashes}");
    let pem_end = format!("{dashes}END PRIVATE KEY{dashes}");
    let refused_cases = [
        ("pure_single_object", r#"{"token": NaN}"#.to_owned()),
        ("pure_single_newline", "{\"token\": NaN}\n".to_owned()),
        ("pure_array", "[{\"token\": NaN}]\n".to_owned()),
        (
            "pure_multiline_doc",
            "{\n  \"line\": 1,\n  \"token\": NaN\n}\n".to_owned(),
        ),
        (
            "pure_jsonl",
            "{\"line\": 1}\n{\"token\": NaN}\n".to_owned(),
        ),
        ("pure_jsonl_bool_true", "true\n{\"token\": NaN}\n".to_owned()),
        ("pure_jsonl_bool_false", "false\n{\"token\": NaN}\n".to_owned()),
        ("pure_jsonl_null", "null\n{\"token\": NaN}\n".to_owned()),
        ("pure_jsonl_number", "-42.5e2\n{\"token\": NaN}\n".to_owned()),
        ("pure_jsonl_string", "\"hello\"\n{\"token\": NaN}\n".to_owned()),
        (
            "pure_jsonl_mixed_primitives",
            "\"meta\"\n42\ntrue\nnull\n{\"token\": NaN}\n".to_owned(),
        ),
        (
            "pure_multiline_valid_then_broken",
            "{\n  \"line\": 1\n}\n{\"token\": NaN}\n".to_owned(),
        ),
        (
            "multiline_js_backtick_template",
            format!("{FACT}const tpl = `\n  {{\"token\": NaN}}\n  {MARKER}\n`;\n"),
        ),
        (
            "unclosed_js_backtick_on_line",
            format!("{FACT}let tpl = `{{\"token\": NaN}}\n{MARKER}`;\n"),
        ),
        (
            "multiline_embedded_object",
            format!("{FACT}INFO {{\n  \"{tok_key}\": \"{MARKER}\",\n  \"bad\": NaN\n}}\n"),
        ),
        (
            "nested_in_multiline_object",
            format!(
                "{FACT}INFO {{\n  \"outer\": {{\"token\": NaN}},\n  \"sibling\": \"{MARKER}\"\n}}\n"
            ),
        ),
        (
            "unclosed_container",
            format!("{FACT}INFO {{\"{tok_key}\": \"{MARKER}\"\n"),
        ),
        (
            "unclosed_string_across_lines",
            format!("{FACT}INFO {{\"{tok_key}\": \"{MARKER}\ncontinued\", \"bad\": NaN}}\n"),
        ),
        (
            "open_prior_json_string",
            format!("{FACT}INFO {{\"a\": 1, \"b\": \"unclosed\nexample {{\"token\": NaN}}\nstill_in_str\"}}\n"),
        ),
        (
            "multiline_raw_string",
            format!("{FACT}let s = r#\"\n  {{\"token\": NaN}}\n  {MARKER}\n\"#;\n"),
        ),
        (
            "unclosed_raw_string_on_line",
            format!("{FACT}let s = r#\"{{\"token\": NaN}}\n{MARKER}\"#;\n"),
        ),
        (
            "pem_spanning_omitted_line",
            format!(
                "{FACT}{pem_begin}\nexample {{\"token\": NaN}}\n{MARKER}\n{pem_end}\n"
            ),
        ),
        (
            "second_unclosed_container",
            format!("{FACT}example {{\"token\": NaN}} {{\"{pwd_key}\": \"{MARKER}\"\n"),
        ),
        (
            "stray_closing_brace",
            format!("{FACT}example {{\"token\": NaN}}}}\n"),
        ),
        (
            "array_element_comma",
            format!("{FACT}[\n  {{\"token\": NaN}},\n  {{\"other\": \"{MARKER}\"}}\n]\n"),
        ),
        (
            "mismatched_brackets",
            format!("{FACT}example {{\"token\": [NaN}}\n"),
        ),
    ];

    for (label, input) in refused_cases {
        assert!(
            plan_mixed_isolation(&input).is_none(),
            "pure planner must refuse {label}"
        );
        let result = Surface::Local.redact_mixed_transcript(&engine, &policy, &mut vault, &input, 1);
        assert!(result.is_err(), "expected strict refusal for {label}");
    }
    Ok(())
}

#[test]
fn daemon_capture_window_redacts_clipped_valid_json_once_without_losing_e0308()
-> Result<(), Box<dyn Error>> {
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let client = daemon.client();

    let large_valid = serde_json::json!({
        "token": MARKER,
        "pad": "ordinary text ".repeat(1440),
    })
    .to_string();
    let payload = format!("{FACT}{large_valid}\n{}", "ordinary row\n".repeat(41_000));
    let (first, second) = payload.split_at(512 * 1024);

    let IpcResponse::CaptureOpened { capture_id } = client.handle_ipc(IpcRequest::CaptureChunk {
        capture_id: None,
        chunk: first.to_owned(),
    })?
    else {
        return Err("expected CaptureOpened".into());
    };
    assert_eq!(
        client.handle_ipc(IpcRequest::CaptureChunk {
            capture_id: Some(capture_id.clone()),
            chunk: second.to_owned(),
        })?,
        IpcResponse::Ok
    );

    let IpcResponse::Presented {
        text,
        omitted_lines,
        ..
    } = client.handle_ipc(IpcRequest::CaptureFinish(CaptureFinish {
        capture_id,
        termination: IpcTermination::Success,
        spin: None,
        mode: ReportMode::Agent,
        store_log: true,
    }))?
    else {
        return Err("expected Presented".into());
    };

    assert_eq!(omitted_lines, 0);
    assert!(text.contains("E0308"), "missing E0308: {text}");
    assert!(!text.contains(MARKER), "leaked marker: {text}");
    assert!(text.contains("{{ref:log_"), "missing log handle: {text}");
    daemon.shutdown();
    Ok(())
}

#[test]
fn capture_id_and_ipc_error_code_wire_compatibility() -> Result<(), Box<dyn Error>> {
    let id = CaptureId::from_entropy([0xab; 16]);
    assert_eq!(id.as_str(), format!("cap:{}", "ab".repeat(16)));
    assert_eq!(format!("{id:?}"), "CaptureId([REDACTED])");
    assert_eq!(CaptureId::parse(id.as_str())?, id);
    for bad in [
        "",
        "cap:",
        "cap:ABCD",
        &format!("cap:{}", "g".repeat(32)),
        &format!("bxc:{}", "a".repeat(32)),
    ] {
        assert!(CaptureId::parse(bad).is_err(), "expected reject for {bad}");
    }

    // Old daemon error without `code` decodes as `code: None`.
    let old_err: IpcResponse =
        serde_json::from_str(r#"{"status":"error","message":"legacy error"}"#)?;
    assert_eq!(
        old_err,
        IpcResponse::Error {
            message: "legacy error".into(),
            code: None
        }
    );

    // Future unknown error code decodes safely to `Some(IpcErrorCode::Unknown)`.
    let future_err: IpcResponse = serde_json::from_str(
        r#"{"status":"error","message":"future","code":"some_future_category"}"#,
    )?;
    assert_eq!(
        future_err,
        IpcResponse::Error {
            message: "future".into(),
            code: Some(IpcErrorCode::Unknown)
        }
    );

    // Old daemon GrepHits without `notice` decodes cleanly.
    let old_grep: IpcResponse = serde_json::from_str(r#"{"status":"grep_hits","hits":[]}"#)?;
    assert_eq!(
        old_grep,
        IpcResponse::GrepHits {
            hits: Vec::new(),
            notice: None
        }
    );
    Ok(())
}

fn run_stream_redactor(
    input: &str,
    chunk_size: usize,
    oversized: OversizedJsonPolicy,
) -> Result<(String, usize), ProxyError> {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([23; 32]));
    let mut redactor = StreamRedactor::new(oversized, JsonRecovery::IsolateMixedLines);
    let mut out = String::new();
    let mut pos = 0usize;
    while pos < input.len() {
        let mut end = (pos + chunk_size).min(input.len());
        while end < input.len() && !input.is_char_boundary(end) {
            end += 1;
        }
        let chunk = input.get(pos..end).unwrap_or("");
        out.push_str(&redactor.push(
            Some(chunk),
            &engine,
            &policy,
            &mut vault,
            &mut |v, kind, bytes| v.put(kind, bytes, 1),
            &mut |v, json| Surface::Local.content(&engine, &policy, v, json, 1),
        )?);
        pos = end;
    }
    out.push_str(&redactor.push(
        None,
        &engine,
        &policy,
        &mut vault,
        &mut |v, kind, bytes| v.put(kind, bytes, 1),
        &mut |v, json| Surface::Local.content(&engine, &policy, v, json, 1),
    )?);
    Ok((out, redactor.omitted_lines()))
}

#[test]
fn review_malformed_multiline_object_never_becomes_plain_text() {
    let field = serde_json::json!({"token": MARKER}).to_string();
    let member = field.trim_matches(['{', '}']);
    for input in [
        format!("{FACT}{{\"bad\": NaN,\n{member}\n}}\n"),
        format!("{FACT}[NaN,\n{field}\n]\n"),
        format!("{FACT}[true, invalid,\n{field}]\n"),
    ] {
        assert!(plan_mixed_isolation(&input).is_none());
        for size in [input.len(), 1, 11] {
            assert!(run_stream_redactor(&input, size, OversizedJsonPolicy::FailClosed).is_err());
        }
    }
}

#[test]
fn review_eof_checks_every_pending_document() -> Result<(), Box<dyn Error>> {
    for width in [20, 0, 83] {
        let prefix = format!("{FACT}{{\"a\":{}\n1}} ", " ".repeat(width));
        let key = serde_json::to_string("token")?;
        let input = format!("{prefix}{{{key}:\n");
        for size in [input.len(), 1, 17] {
            assert!(run_stream_redactor(&input, size, OversizedJsonPolicy::FailClosed).is_err());
            let good = format!("{prefix}{{\"b\":\n2}}\n");
            let (text, n) = run_stream_redactor(&good, size, OversizedJsonPolicy::FailClosed)?;
            assert_eq!(text, good);
            assert_eq!(n, 0);
        }
    }
    Ok(())
}

#[test]
fn review_literal_ticks_do_not_cancel_open_templates() -> Result<(), Box<dyn Error>> {
    let engine = ScannerEngine::new()?;
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([23; 32]));
    for literal in ["\"`\"", "'`'", r#""a\"`b""#, "1+'`'", "flag?'`':'x'"] {
        let prefix = format!("{FACT}const tick = {literal};\n");
        let bad = serde_json::json!({"token":null}).to_string().replace("null", "NaN");
        let input = format!("{prefix}const tpl = `\n{bad}\nliteral\n`;\n");
        assert!(Surface::Local.redact_mixed_transcript(
            &engine, &ScanPolicy::default(), &mut vault, &input, 1
        ).is_err());
        for size in [1, 8, input.len()] {
            assert!(run_stream_redactor(&input, size, OversizedJsonPolicy::FailClosed).is_err());
        }
        let closed = format!("{prefix}const tpl = `closed`;\nexample {bad}\n");
        assert_eq!(run_stream_redactor(&closed, 5, OversizedJsonPolicy::FailClosed)?.1, 1);
    }
    Ok(())
}

#[test]
fn many_multiline_records_fit_one_daemon_chunk() -> Result<(), Box<dyn Error>> {
    for count in [1, 512, 32_768] {
        let input = "{\n}\n".repeat(count);
        let (text, omitted) = run_stream_redactor(&input, input.len(), OversizedJsonPolicy::FailClosed)?;
        assert_eq!(omitted, 0);
        assert_eq!(text, input);
    }
    Ok(())
}

#[test]
fn stream_redactor_preserves_line_order_omits_whole_line_and_handles_multiline_boundaries()
-> Result<(), Box<dyn Error>> {
    let valid = serde_json::json!({"token": MARKER, "ok": 1}).to_string();
    let broken = serde_json::json!({"token": serde_json::Value::Null, "secret": MARKER})
        .to_string()
        .replace("null", "NaN");

    // 1) Line order (L1 = E0308, L2 = omission marker) and whole-line omission when valid JSON
    // precedes broken JSON on the same line, across arbitrary chunk sizes.
    let same_line_mixed = format!(
        "{FACT}prefix_before {valid} mid_text {broken}\n{}",
        "ordinary row\n".repeat(40)
    );
    for chunk_size in [1, 7, 37, 64, 256, 4096, same_line_mixed.len()] {
        let (out, omitted) =
            run_stream_redactor(&same_line_mixed, chunk_size, OversizedJsonPolicy::FailClosed)?;
        assert_eq!(omitted, 1, "chunk_size={chunk_size}");
        let mut lines = out.lines();
        assert_eq!(lines.next(), Some(FACT.trim_end()), "L1 swapped for chunk={chunk_size}");
        assert_eq!(
            lines.next(),
            Some(OMITTED_MALFORMED_JSON_LINE),
            "L2 swapped for chunk={chunk_size}"
        );
        assert_eq!(lines.next(), Some("ordinary row"));
        assert!(!out.contains("prefix_before"), "leaked prefix on chunk={chunk_size}");
        assert!(!out.contains("mid_text"), "leaked middle on chunk={chunk_size}");
        assert!(!out.contains(MARKER), "leaked marker on chunk={chunk_size}");
        assert!(!out.contains("{{ref:sec_"), "leaked handle from omitted line");
    }

    // 2) Valid multi-line JSON followed by mixed error + single-line paired backticks still works.
    let multi_valid = serde_json::to_string_pretty(&serde_json::json!({
        "token": MARKER,
        "line": 1
    }))?;
    let mixed_after_multi = format!(
        "{multi_valid}\n{FACT}note: expected `i32`, found `&str`\nlet tpl = `{broken}`;\n"
    );
    for chunk_size in [1, 13, 128, mixed_after_multi.len()] {
        let (out, omitted) = run_stream_redactor(
            &mixed_after_multi,
            chunk_size,
            OversizedJsonPolicy::FailClosed,
        )?;
        assert_eq!(omitted, 1, "chunk={chunk_size}");
        assert!(out.contains("{{ref:sec_"));
        assert!(out.contains("E0308"));
        assert!(out.contains(OMITTED_MALFORMED_JSON_LINE));
        assert!(!out.contains(MARKER));
    }

    // 3) Pure JSONL primitives & multi-line JS backtick templates MUST fail closed in streaming!
    for (label, payload) in [
        ("stream_jsonl_true", format!("true\n{broken}\n")),
        ("stream_jsonl_num", format!("42\n{broken}\n")),
        ("stream_jsonl_null", format!("null\n{broken}\n")),
        ("stream_jsonl_str", format!("\"hello\"\n{broken}\n")),
        (
            "stream_jsonl_multiline_valid_only",
            format!("{multi_valid}\n{broken}\n"),
        ),
        (
            "stream_js_multiline_backtick",
            format!("{FACT}const tpl = `\n  {broken}\n  {MARKER}\n`;\n"),
        ),
    ] {
        for chunk_size in [1, 9, 64, payload.len()] {
            let res = run_stream_redactor(&payload, chunk_size, OversizedJsonPolicy::FailClosed);
            assert!(
                res.is_err(),
                "expected fail-closed for {label} chunk={chunk_size}"
            );
        }
    }

    // 4) Post-omission: many blank lines + closing brace stays O(N) & fails closed;
    // >64 KiB non-LF line after omission fails closed in bounded memory.
    let blank_then_close = format!("{FACT}example {broken}\n{}}}\n", "\n".repeat(20_000));
    assert!(
        run_stream_redactor(&blank_then_close, 1024, OversizedJsonPolicy::FailClosed).is_err()
    );
    let long_post_omission = format!("{FACT}example {broken}\n{}", "a".repeat(80 * 1024));
    assert!(
        run_stream_redactor(&long_post_omission, 4096, OversizedJsonPolicy::FailClosed).is_err()
    );

    // 5) Ordinary >1 MiB non-JSON line without LF succeeds linearly; >1 MiB JSON fails closed!
    let long_plain = format!("{FACT}{}", "ordinary ".repeat(240_000));
    let (plain_out, plain_omitted) =
        run_stream_redactor(&long_plain, 32 * 1024, OversizedJsonPolicy::FailClosed)?;
    assert_eq!(plain_omitted, 0);
    assert!(plain_out.starts_with(FACT));
    assert_eq!(plain_out.len(), long_plain.len());

    let tok_key = "token";
    let huge_broken_json = format!(
        "{{\"{tok_key}\":\"{MARKER}\",\"pad\":\"{}\",\"tail\":NaN}}\n",
        "a".repeat(2 * 1024 * 1024)
    );
    let huge_err =
        run_stream_redactor(&huge_broken_json, 64 * 1024, OversizedJsonPolicy::FailClosed);
    assert!(
        matches!(huge_err, Err(ProxyError::BodyTooLarge { .. })),
        "expected BodyTooLarge, got {huge_err:?}"
    );
    Ok(())
}
