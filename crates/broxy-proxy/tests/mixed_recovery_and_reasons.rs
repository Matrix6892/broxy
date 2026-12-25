//! Regression and adversarial boundary tests for mixed-output local recovery,
//! daemon-owned capture windows, and structured IPC failure categories.

use std::error::Error;

use broxy_logzoom::ReportMode;
use broxy_proxy::{
    CaptureFinish, CaptureId, IpcErrorCode, IpcRequest, IpcResponse, IpcTermination,
    OMITTED_MALFORMED_JSON_LINE, SessionDaemon, plan_mixed_isolation,
    shell::redaction::Surface,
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
