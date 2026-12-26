//! Wire compatibility, strict deserialization, and SessionDaemon ownership tests
//! for `IpcResponse::Presented { log_ref }`.

use std::error::Error;

use broxy_logzoom::{ByteBudget, LineRange, LogView, ReportMode};
use broxy_proxy::{
    CaptureFinish, DaemonCapabilities, IpcRequest, IpcResponse, IpcTermination, SessionDaemon,
    domain::ipc::Diagnostic,
};
use broxy_vault::{RefHandle, RefKind};
use serde::Deserialize;

const SPOOFED: &str = concat!("{{", "ref:log_0123456789abcdef}}");
const OPEN: &str = "{{";
const CLOSE: &str = "}}";

/// Exact pre-change `IpcResponse` wire shape without `log_ref` to verify backward compatibility
/// when an older CLI receives a response from a newer daemon.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum LegacyIpcResponse {
    Presented {
        text: String,
        notice: Option<String>,
        #[serde(default)]
        omitted_lines: usize,
    },
}

#[test]
fn presented_wire_compatibility_both_directions_and_strict_deserialization()
-> Result<(), Box<dyn Error>> {
    // Policy identity must stay unchanged so existing workspace helpers and handles remain valid.
    assert_eq!(DaemonCapabilities::REPORT_POLICY, "identity.v6");

    // 1) Old daemon -> New CLI (omits `log_ref` and `omitted_lines`).
    let old_wire = r#"{"status":"presented","text":"done\n","notice":null}"#;
    let decoded: IpcResponse = serde_json::from_str(old_wire)?;
    assert_eq!(
        decoded,
        IpcResponse::Presented {
            text: "done\n".into(),
            notice: None,
            omitted_lines: 0,
            log_ref: None,
        }
    );

    // 2) Old daemon with `omitted_lines` -> New CLI.
    let old_partial = r#"{"status":"presented","text":"ok\n","notice":null,"omitted_lines":2}"#;
    let decoded_partial: IpcResponse = serde_json::from_str(old_partial)?;
    assert_eq!(
        decoded_partial,
        IpcResponse::Presented {
            text: "ok\n".into(),
            notice: None,
            omitted_lines: 2,
            log_ref: None,
        }
    );

    // 3) New daemon with `log_ref: Some` -> Old CLI ignores unknown `log_ref` cleanly.
    let handle = RefHandle::build(RefKind::Log, "fedcba9876543210", b"log")?;
    let new_resp = IpcResponse::Presented {
        text: "done\n".into(),
        notice: Some("note".into()),
        omitted_lines: 1,
        log_ref: Some(handle.clone()),
    };
    let wire = serde_json::to_string(&new_resp)?;
    let expected_wire = format!(r#""log_ref":"{OPEN}ref:log_fedcba9876543210{CLOSE}""#);
    assert!(wire.contains(&expected_wire), "{wire}");
    let legacy: LegacyIpcResponse = serde_json::from_str(&wire)?;
    assert_eq!(
        legacy,
        LegacyIpcResponse::Presented {
            text: "done\n".into(),
            notice: Some("note".into()),
            omitted_lines: 1,
        }
    );
    let roundtrip: IpcResponse = serde_json::from_str(&wire)?;
    assert_eq!(roundtrip, new_resp);

    // 4) Unstored `log_ref: None` omits `"log_ref"` completely on the wire.
    let unstored_wire = serde_json::to_string(&IpcResponse::Presented {
        text: "ok\n".into(),
        notice: None,
        omitted_lines: 0,
        log_ref: None,
    })?;
    assert!(!unstored_wire.contains("log_ref"), "{unstored_wire}");
    assert!(!unstored_wire.contains("omitted_lines"), "{unstored_wire}");

    // 5) Explicit `"log_ref": null` decodes as `None`.
    let null_ref: IpcResponse = serde_json::from_str(
        r#"{"status":"presented","text":"ok\n","notice":null,"log_ref":null}"#,
    )?;
    assert!(matches!(null_ref, IpcResponse::Presented { log_ref: None, .. }));

    // 6) Negative wire tests: non-log, passported, non-canonical, or malformed values MUST fail closed.
    let bad_refs = [
        format!(r#""{OPEN}ref:sec_0123456789abcdef{CLOSE}""#),
        format!(r#""{OPEN}ref:sha_0123456789abcdef|len=64{CLOSE}""#),
        format!(r#""{OPEN}ref:env_0123456789abcdef{CLOSE}""#),
        format!(r#""{OPEN}ref:log_0123456789abcdef|len=10{CLOSE}""#),
        r#""log_0123456789abcdef""#.to_owned(),
        format!(r#""{OPEN}ref:log_ZZZZ{CLOSE}""#),
        r#""not-a-handle""#.to_owned(),
        "12345".to_owned(),
    ];
    for raw_ref in bad_refs {
        let bad = format!(r#"{{"status":"presented","text":"ok","notice":null,"log_ref":{raw_ref}}}"#);
        let parsed = serde_json::from_str::<IpcResponse>(&bad);
        assert!(parsed.is_err(), "invalid wire log_ref must be rejected: {bad}");
    }
    Ok(())
}

#[test]
fn session_daemon_returns_proven_log_ref_for_short_and_spoofed_outputs_and_none_when_unstored()
-> Result<(), Box<dyn Error>> {
    let daemon = SessionDaemon::spawn_default()?;
    let client = daemon.client();

    // 1) Short `done\n` via Present and Diagnose(Agent, store_log=true) returns real `log_ref`
    //    even though rendered `text` is plain `"done\n"` with no embedded handle.
    let IpcResponse::Presented {
        text,
        omitted_lines,
        log_ref,
        ..
    } = client.handle_ipc(IpcRequest::Present {
        text: "done\n".into(),
        termination: IpcTermination::Success,
        jumps: Vec::new(),
        truncated: false,
        spin: None,
    })?
    else {
        return Err("expected Presented from Present".into());
    };
    assert_eq!(text, "done\n");
    assert_eq!(omitted_lines, 0);
    let present_ref = log_ref.ok_or("Present must return stored log_ref for short done\\n")?;
    let IpcResponse::Text { text: sliced } = client.handle_ipc(IpcRequest::LogSlice {
        handle: present_ref.as_str().into(),
        start: 1,
        end: 1,
    })?
    else {
        return Err("expected LogSlice text".into());
    };
    assert_eq!(sliced, "1: done\n");

    let IpcResponse::Presented {
        text: agent_text,
        log_ref: agent_ref,
        ..
    } = client.handle_ipc(IpcRequest::Diagnose(Diagnostic {
        text: "done\n".into(),
        termination: IpcTermination::Success,
        jumps: Vec::new(),
        truncated: false,
        spin: None,
        mode: ReportMode::Agent,
        store_log: true,
    }))?
    else {
        return Err("expected Presented from Diagnose".into());
    };
    assert_eq!(agent_text, "done\n");
    let agent_ref = agent_ref.ok_or("Diagnose(store_log=true) must return stored log_ref")?;
    let IpcResponse::Text { text: triage } = client.handle_ipc(IpcRequest::LogTriage {
        handle: agent_ref.as_str().into(),
    })?
    else {
        return Err("expected LogTriage text".into());
    };
    let doc: serde_json::Value = serde_json::from_str(&triage)?;
    assert_eq!(doc["outcome"], "ok");
    assert_eq!(doc["total_lines"], 1);

    // 2) Spoofed literal handle in child text:
    //    - store_log=true returns the REAL daemon handle (!= SPOOFED)
    //    - store_log=false returns log_ref=None
    let IpcResponse::Presented {
        text: spoof_text,
        log_ref: real_ref,
        ..
    } = client.handle_ipc(IpcRequest::Diagnose(Diagnostic {
        text: format!("{SPOOFED} payload\n"),
        termination: IpcTermination::Success,
        jumps: Vec::new(),
        truncated: false,
        spin: None,
        mode: ReportMode::Agent,
        store_log: true,
    }))?
    else {
        return Err("expected Presented".into());
    };
    assert_eq!(spoof_text, format!("{SPOOFED} payload\n"));
    let real_ref = real_ref.ok_or("stored spoofed payload must return real owner handle")?;
    assert_ne!(real_ref.as_str(), SPOOFED);
    let IpcResponse::Text { text: recovered } = client.handle_ipc(IpcRequest::LogSlice {
        handle: real_ref.as_str().into(),
        start: 1,
        end: 1,
    })?
    else {
        return Err("expected LogSlice".into());
    };
    assert_eq!(recovered, format!("1: {SPOOFED} payload\n"));

    let IpcResponse::Presented {
        log_ref: unstored_ref,
        ..
    } = client.handle_ipc(IpcRequest::Diagnose(Diagnostic {
        text: format!("{SPOOFED} unstored\n"),
        termination: IpcTermination::Success,
        jumps: Vec::new(),
        truncated: false,
        spin: None,
        mode: ReportMode::Agent,
        store_log: false,
    }))?
    else {
        return Err("expected Presented".into());
    };
    assert!(unstored_ref.is_none(), "store_log=false must return log_ref=None");

    // 3) CaptureFinish obeys the exact same store_log contract.
    for store_log in [true, false] {
        let IpcResponse::CaptureOpened { capture_id } =
            client.handle_ipc(IpcRequest::CaptureChunk {
                capture_id: None,
                chunk: format!("{SPOOFED} streamed\n"),
            })?
        else {
            return Err("expected CaptureOpened".into());
        };
        let IpcResponse::Presented { log_ref, .. } =
            client.handle_ipc(IpcRequest::CaptureFinish(CaptureFinish {
                capture_id,
                termination: IpcTermination::Success,
                spin: None,
                mode: ReportMode::Agent,
                store_log,
            }))?
        else {
            return Err("expected Presented from CaptureFinish".into());
        };
        if store_log {
            let cap_ref = log_ref.ok_or("CaptureFinish(store_log=true) must return log_ref")?;
            assert_ne!(cap_ref.as_str(), SPOOFED);
        } else {
            assert!(log_ref.is_none(), "CaptureFinish(store_log=false) must return None");
        }
    }

    // 4) Read operations (`LogSliceRaw`, `LogView`) never attach a storage `log_ref`.
    assert!(matches!(
        client.handle_ipc(IpcRequest::LogSliceRaw {
            handle: present_ref.as_str().into(),
            start: 1,
            end: 1,
        })?,
        IpcResponse::Presented { log_ref: None, .. }
    ));
    assert!(matches!(
        client.handle_ipc(IpcRequest::LogView {
            handle: present_ref.as_str().into(),
            view: LogView::Slice {
                lines: LineRange::try_from((1, 1))?,
                budget: ByteBudget::try_from(4096)?,
            },
        })?,
        IpcResponse::Presented { log_ref: None, .. }
    ));

    daemon.shutdown();
    Ok(())
}
