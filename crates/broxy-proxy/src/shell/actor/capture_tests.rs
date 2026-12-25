//! Controlled-time daemon tests for capture keepalive/eviction/slot reuse and disclosed log grep.

use super::tests::call;
use super::*;
use crate::CaptureFinish;

#[test]
fn capture_keepalive_extends_ttl_with_controlled_clock_and_evicts_abandoned() {
    let mut sessions = Sessions::new(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .expect("sessions");

    let IpcResponse::CaptureOpened { capture_id } = call(
        &mut sessions,
        1,
        IpcRequest::CaptureChunk {
            capture_id: None,
            chunk: "src/lib.rs:42:13: error[E0308]: mismatched types\n".into(),
        },
        1_000,
    ) else {
        panic!("expected CaptureOpened");
    };

    // Idle > 60 s kept alive by empty CaptureChunk keepalives during build and post-EOF wait.
    assert_eq!(
        call(
            &mut sessions,
            1,
            IpcRequest::CaptureChunk {
                capture_id: Some(capture_id.clone()),
                chunk: String::new(),
            },
            41_000,
        ),
        IpcResponse::Ok
    );
    sessions.sweep(75_000);
    assert_eq!(
        call(
            &mut sessions,
            1,
            IpcRequest::CaptureChunk {
                capture_id: Some(capture_id.clone()),
                chunk: "tail line\n".into(),
            },
            80_000,
        ),
        IpcResponse::Ok
    );
    assert_eq!(
        call(
            &mut sessions,
            1,
            IpcRequest::CaptureChunk {
                capture_id: Some(capture_id.clone()),
                chunk: String::new(),
            },
            120_000,
        ),
        IpcResponse::Ok
    );
    sessions.sweep(155_000);
    let IpcResponse::Presented {
        text,
        omitted_lines,
        ..
    } = call(
        &mut sessions,
        1,
        IpcRequest::CaptureFinish(CaptureFinish {
            capture_id,
            termination: IpcTermination::Success,
            spin: None,
            mode: broxy_logzoom::ReportMode::Plain,
            store_log: false,
        }),
        160_000,
    )
    else {
        panic!("expected Presented after keepalive");
    };
    assert_eq!(omitted_lines, 0);
    assert!(text.contains("E0308") && text.contains("tail line"));

    // Abandoned capture without keepalive is evicted after CAPTURE_TTL_MS (60 s).
    let IpcResponse::CaptureOpened { capture_id: stale } = call(
        &mut sessions,
        1,
        IpcRequest::CaptureChunk {
            capture_id: None,
            chunk: "stale\n".into(),
        },
        200_000,
    ) else {
        panic!("expected CaptureOpened");
    };
    sessions.sweep(260_000);
    assert!(matches!(
        call(
            &mut sessions,
            1,
            IpcRequest::CaptureFinish(CaptureFinish {
                capture_id: stale,
                termination: IpcTermination::Success,
                spin: None,
                mode: broxy_logzoom::ReportMode::Plain,
                store_log: false,
            }),
            260_001,
        ),
        IpcResponse::Error {
            code: Some(IpcErrorCode::NotFound),
            ..
        }
    ));

    // All 8 capture slots can be filled, aborted, and immediately reused.
    let mut ids = Vec::new();
    for _ in 0..capture::MAX_CAPTURES_PER_SESSION {
        let IpcResponse::CaptureOpened { capture_id } = call(
            &mut sessions,
            1,
            IpcRequest::CaptureChunk {
                capture_id: None,
                chunk: "row\n".into(),
            },
            300_000,
        ) else {
            panic!("expected CaptureOpened");
        };
        ids.push(capture_id);
    }
    assert!(matches!(
        call(
            &mut sessions,
            1,
            IpcRequest::CaptureChunk {
                capture_id: None,
                chunk: "overflow\n".into(),
            },
            300_001,
        ),
        IpcResponse::Error {
            code: Some(IpcErrorCode::LogCapacity),
            ..
        }
    ));
    for id in ids {
        assert_eq!(
            call(
                &mut sessions,
                1,
                IpcRequest::CaptureAbort { capture_id: id },
                300_002
            ),
            IpcResponse::Ok
        );
    }
    for _ in 0..capture::MAX_CAPTURES_PER_SESSION {
        assert!(matches!(
            call(
                &mut sessions,
                1,
                IpcRequest::CaptureChunk {
                    capture_id: None,
                    chunk: "reused\n".into(),
                },
                300_003,
            ),
            IpcResponse::CaptureOpened { .. }
        ));
    }
}

#[test]
fn legacy_log_grep_refuses_partial_logs_while_complete_logs_and_disclosed_grep_work() {
    let mut sessions = Sessions::new(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .expect("sessions");

    let IpcResponse::LogDigest { handle: complete_handle, .. } = call(
        &mut sessions,
        1,
        IpcRequest::LogIngest {
            raw: "event 0\n".into(),
        },
        1,
    ) else {
        panic!("expected LogDigest");
    };
    assert!(matches!(
        call(
            &mut sessions,
            1,
            IpcRequest::LogGrep {
                handle: complete_handle,
                pattern: "event".into(),
                max_matches: 5,
            },
            2,
        ),
        IpcResponse::GrepHits { ref hits, notice: None } if hits.len() == 1
    ));

    let IpcResponse::Presented {
        text,
        omitted_lines,
        ..
    } = call(
        &mut sessions,
        1,
        IpcRequest::Diagnose(crate::domain::ipc::Diagnostic {
            text: "src/lib.rs:42:13: error[E0308]: mismatched types\nexample {\"token\": NaN}\n"
                .into(),
            termination: IpcTermination::Success,
            jumps: Vec::new(),
            truncated: false,
            spin: None,
            mode: broxy_logzoom::ReportMode::Triage,
            store_log: true,
        }),
        3,
    )
    else {
        panic!("expected Presented");
    };
    assert_eq!(omitted_lines, 1);
    let doc: serde_json::Value = serde_json::from_str(&text).expect("triage json");
    let handle = doc["log_ref"].as_str().expect("log_ref").to_owned();

    // Old LogGrep op MUST refuse partial logs (both hit and 0-hit queries).
    for pat in ["E0308", "NO_MATCH_AT_ALL"] {
        assert!(matches!(
            call(
                &mut sessions,
                1,
                IpcRequest::LogGrep {
                    handle: handle.clone(),
                    pattern: pat.into(),
                    max_matches: 5,
                },
                4,
            ),
            IpcResponse::Error {
                code: Some(IpcErrorCode::InvalidRequest),
                ..
            }
        ));
    }

    // New LogGrepDisclosed discloses partial notice on both matching and 0-match queries.
    let IpcResponse::GrepHits { hits, notice } = call(
        &mut sessions,
        1,
        IpcRequest::LogGrepDisclosed {
            handle: handle.clone(),
            pattern: "E0308".into(),
            max_matches: 5,
        },
        5,
    ) else {
        panic!("expected GrepHits");
    };
    assert_eq!(hits.len(), 1);
    assert!(notice.as_deref().is_some_and(|n| n.contains("omitted 1")));

    let IpcResponse::GrepHits { hits, notice } = call(
        &mut sessions,
        1,
        IpcRequest::LogGrepDisclosed {
            handle,
            pattern: "NO_MATCH_AT_ALL".into(),
            max_matches: 5,
        },
        6,
    ) else {
        panic!("expected GrepHits");
    };
    assert!(hits.is_empty());
    assert!(notice.as_deref().is_some_and(|n| n.contains("omitted 1")));
}
