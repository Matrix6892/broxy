use super::*;
use broxy_vault::SessionId;
use proptest::prelude::*;

pub(super) fn scope(lane: usize) -> SessionScope {
    match lane {
        0 => SessionScope::DefaultLegacy,
        1 => SessionScope::Scoped(SessionId::parse("sess_a").expect("fixture")),
        _ => SessionScope::Scoped(SessionId::parse("sess_b").expect("fixture")),
    }
}

pub(super) fn call(sessions: &mut Sessions, lane: usize, request: IpcRequest, now: u64) -> IpcResponse {
    sessions.sweep(now);
    let (reply, rx) = mpsc::sync_channel(1);
    assert!(sessions.dispatch(scope(lane), ActorCommand::Ipc { request, reply }, now));
    rx.recv().expect("reply")
}

struct Record {
    lane: usize,
    value: String,
    handle: String,
    expires: u64,
    log: bool,
}

fn issue(sessions: &mut Sessions, lane: usize, sequence: usize, now: u64, log: bool) -> Record {
    let value = if log {
        format!("event {sequence}")
    } else {
        format!("{sequence:064x}")
    };
    let request = if log {
        IpcRequest::LogIngest { raw: value.clone() }
    } else {
        IpcRequest::Redact {
            text: value.clone(),
        }
    };
    let handle = match call(sessions, lane, request, now) {
        IpcResponse::LogDigest { handle, .. } => handle,
        IpcResponse::Text { text } => text,
        response => panic!("issue failed: {response:?}"),
    };
    assert!(RefHandle::parse(&handle).is_ok());
    Record {
        lane,
        value,
        handle,
        expires: now + 10,
        log,
    }
}

fn lookup_key(handle: &str) -> String {
    RefHandle::parse(handle)
        .expect("issued handle")
        .lookup_key()
}

fn active_clean_record<'a>(
    lane: usize,
    record: &'a Record,
    records: &'a [Record],
    now: u64,
) -> Option<&'a Record> {
    if record.lane != lane {
        return None;
    }
    if record.expires > now {
        return Some(record);
    }
    let key = lookup_key(&record.handle);
    // Clean handles carry a 16-bit (4-hex) salted tag; after expiry within the same
    // (namespace, generation), a later live entry in the SAME lane may reuse that lookup key.
    records.iter().rev().find(|other| {
        !other.log
            && other.lane == lane
            && other.expires > now
            && lookup_key(&other.handle) == key
    })
}

fn verify_record(
    sessions: &mut Sessions,
    lane: usize,
    record: &Record,
    records: &[Record],
    now: u64,
) {
    let live = record.lane == lane && record.expires > now;
    if record.log {
        let slice = |handle| IpcRequest::LogSlice {
            handle,
            start: 1,
            end: 1,
        };
        let grep = |handle| IpcRequest::LogGrep {
            handle,
            pattern: "event".into(),
            max_matches: 1,
        };
        let read = call(sessions, lane, slice(record.handle.clone()), now);
        let hits = call(sessions, lane, grep(record.handle.clone()), now);
        if live {
            assert_eq!(
                read,
                IpcResponse::Text {
                    text: format!("1: {}\n", record.value)
                }
            );
            assert_eq!(
                hits,
                IpcResponse::GrepHits {
                    hits: vec![IpcGrepHit {
                        line_number: 1,
                        text: record.value.clone()
                    }],
                    notice: None,
                }
            );
        } else {
            assert!(matches!(read, IpcResponse::Error { .. }));
            assert!(matches!(hits, IpcResponse::Error { .. }));
            assert_eq!(read, call(sessions, lane, slice("missing".into()), now));
            assert_eq!(hits, call(sessions, lane, grep("missing".into()), now));
        }
    } else {
        let resolve = |handle| IpcRequest::ResolveCleanHandle { handle };
        let result = call(sessions, lane, resolve(record.handle.clone()), now);
        let active = active_clean_record(lane, record, records, now);
        if let Some(expected) = active {
            assert_eq!(
                result,
                IpcResponse::Text {
                    text: expected.value.clone()
                }
            );
        } else {
            assert!(matches!(result, IpcResponse::Error { .. }));
            assert_eq!(
                result,
                call(
                    sessions,
                    lane,
                    resolve("{{ref:sha_ffffffffff}}".into()),
                    now
                )
            );
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(40))]
    #[test]
    fn scope_history(actions in prop::collection::vec((0usize..3,0u8..5,1u64..15), 4..25)) {
        let config = VaultConfig {ttl_ms: 10, ..VaultConfig::default()};
        let mut sessions = Sessions::new(config, ScanPolicy::default(), AntiSpinConfig::default())?;
        let mut now = 1;
        let mut records = Vec::new();
        let mut secret_expiry = [0; 3];
        for (lane, expiry) in secret_expiry.iter_mut().enumerate() {
            *expiry = now + 10;
            let secret = format!("sk-proj-SecretFixture1234567890ABCD{lane}");
            let redacted = call(&mut sessions, lane, IpcRequest::Redact {text: secret}, now);
            assert!(matches!(redacted, IpcResponse::Text {text} if text.starts_with("{{ref:sec_")));
            for log in [false, true] {
                records.push(issue(&mut sessions, lane, records.len(), now, log));
            }
        }
        for (lane, op, step) in actions {
            match op {
                0 | 1 => records.push(issue(&mut sessions, lane, records.len(), now, op == 1)),
                2 => {
                    secret_expiry[lane] = now;
                    let result = call(&mut sessions, lane, IpcRequest::Burn, now);
                    assert!(matches!(result, IpcResponse::Burned {..}));
                    for record in &mut records {
                        if record.lane == lane { record.expires = now; }
                    }
                }
                3 => { now += step; sessions.sweep(now); }
                _ => (),
            }
            for (reader, expiry) in secret_expiry.iter().enumerate() {
                let stats = call(&mut sessions, reader, IpcRequest::Stats, now);
                assert!(matches!(stats, IpcResponse::Stats {tainted_entries,..} if tainted_entries == usize::from(*expiry > now)));
                for record in &records { verify_record(&mut sessions, reader, record, &records, now); }
            }
        }
    }
}

#[test]
fn siblings_share_vault_capacity_and_expiry_releases_it() {
    let config = VaultConfig {
        max_entries: 1,
        ttl_ms: 10,
        ..VaultConfig::default()
    };
    let mut sessions =
        Sessions::new(config, ScanPolicy::default(), AntiSpinConfig::default()).expect("sessions");
    let first = issue(&mut sessions, 1, 1, 1, false);
    let req = IpcRequest::Redact {
        text: format!("{:064x}", 2),
    };
    assert!(matches!(
        call(&mut sessions, 2, req.clone(), 2),
        IpcResponse::Error { .. }
    ));
    verify_record(&mut sessions, 1, &first, std::slice::from_ref(&first), 10);
    assert!(matches!(
        call(&mut sessions, 2, req, 11),
        IpcResponse::Text { .. }
    ));
}

#[test]
fn log_entry_budget_is_shared_and_burn_releases_only_its_share() {
    let mut sessions = Sessions::new(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .expect("sessions");
    let max = LogStoreConfig::default().max_entries;
    let first = issue(&mut sessions, 1, 0, 1, true);
    for seq in 1..max {
        issue(&mut sessions, 2, seq, 1, true);
    }
    let ingest = IpcRequest::LogIngest {
        raw: "another".into(),
    };
    assert!(matches!(
        call(&mut sessions, 0, ingest.clone(), 2),
        IpcResponse::Error { .. }
    ));
    call(&mut sessions, 2, IpcRequest::Burn, 2);
    assert!(matches!(
        call(&mut sessions, 0, ingest, 2),
        IpcResponse::LogDigest { .. }
    ));
    verify_record(&mut sessions, 1, &first, std::slice::from_ref(&first), 2);
}

#[test]
fn daemon_errors_carry_fixed_codes_for_log_capacity_malformed_json_and_size_limit() {
    let mut sessions = Sessions::with_limits(
        VaultConfig::default(),
        LogStoreConfig {
            ttl_ms: 60_000,
            max_total_bytes: 64,
            max_entries: 1,
        },
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .expect("sessions");
    let _ = issue(&mut sessions, 1, 0, 1, true);
    let cap_err = call(
        &mut sessions,
        2,
        IpcRequest::Present {
            text: "ok\n".into(),
            termination: IpcTermination::Success,
            jumps: Vec::new(),
            truncated: false,
            spin: None,
        },
        2,
    );
    assert!(matches!(
        cap_err,
        IpcResponse::Error {
            code: Some(IpcErrorCode::LogCapacity),
            ..
        }
    ));
    let json_err = call(
        &mut sessions,
        2,
        IpcRequest::Present {
            text: "{\"token\": NaN}\n".into(),
            termination: IpcTermination::Success,
            jumps: Vec::new(),
            truncated: false,
            spin: None,
        },
        2,
    );
    assert!(matches!(
        json_err,
        IpcResponse::Error {
            code: Some(IpcErrorCode::MalformedJson),
            ..
        }
    ));
    let size_err = call(
        &mut sessions,
        2,
        IpcRequest::CaptureChunk {
            capture_id: None,
            chunk: "x".repeat(capture::MAX_CAPTURE_CHUNK_BYTES + 1),
        },
        2,
    );
    assert!(matches!(
        size_err,
        IpcResponse::Error {
            code: Some(IpcErrorCode::SizeLimit),
            ..
        }
    ));
}

#[test]
fn active_clean_record_never_confuses_cross_lane_matching_lookup_key() {
    let shared = RefHandle::build(broxy_vault::RefKind::Sha256, "1234", b"x")
        .expect("fixture")
        .as_str()
        .to_owned();
    let rec = |lane, value: &str, expires| Record {
        lane,
        value: value.into(),
        handle: shared.clone(),
        expires,
        log: false,
    };
    let records = [rec(1, "lane1-old", 5), rec(2, "lane2-live", 20), rec(1, "lane1-new", 25)];
    // Reading lane 1's record from lane 2 MUST NEVER resolve via lane 2's matching lookup key.
    assert!(active_clean_record(2, &records[0], &records, 10).is_none());
    assert!(active_clean_record(2, &records[2], &records, 10).is_none());
    // Reading lane 1's expired record from lane 1 DOES allow same-lane key reuse.
    assert_eq!(active_clean_record(1, &records[0], &records, 10).map(|r| r.value.as_str()), Some("lane1-new"));
}
