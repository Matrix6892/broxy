//! Reference model: three independent maps of plaintext values and ordered logs.
//! Handles are opaque outputs. Admission, expiry, FIFO, burn, and read results are
//! predicted from the model alone; the implementation never supplies expected state.
use super::tests::scope;
use super::*;
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
mod verification;

const TTL: u64 = 10;
const BYTES: usize = 192;
const VAULT_ENTRIES: usize = 4;
const LOG_ENTRIES: usize = 4;
const MISSING: &str = "{{ref:sha_0123456789}}";
const MARKER: &str = "FixtureCanary";

fn private(value: &dyn std::fmt::Debug) {
    let printed = format!("{value:?} {value:#?}");
    for marker in [MARKER, "sess_a", "sess_b"] {
        assert!(!printed.contains(marker), "payload or token in Debug");
    }
}

#[derive(Default)]
struct Namespace {
    values: BTreeMap<String, (String, u64, RefKind)>, // plaintext -> handle, deadline, kind
    logs: VecDeque<(String, String, u64, bool)>,      // handle, retained text, deadline, partial
    burned: usize,
    sealed: bool,
}

impl Namespace {
    fn vault_bytes(&self) -> usize {
        self.values.keys().map(String::len).sum()
    }
    fn log_bytes(&self) -> usize {
        self.logs.iter().map(|(_, text, _, _)| text.len()).sum()
    }

    fn expire(&mut self, now: u64) {
        let before = self.values.len();
        self.values.retain(|_, (_, deadline, _)| *deadline > now);
        self.burned += before - self.values.len();
        self.logs.retain(|(_, _, deadline, _)| *deadline > now);
    }
}

struct History {
    actor: Sessions,
    lanes: [Namespace; 3],
    handles: BTreeSet<(usize, bool, String)>,
    now: u64,
}

#[derive(Debug, Clone, Copy)]
enum Step {
    Clean(u8),
    Secret(u8),
    Log(u8),
    Command(u8, IpcTermination, bool),
    Burn,
    FailReseed,
    Advance(u64),
}

impl History {
    fn new() -> Result<Self, ProxyError> {
        let vault = VaultConfig {
            ttl_ms: TTL,
            max_entries: VAULT_ENTRIES,
            ..VaultConfig::default()
        };
        let log = LogStoreConfig {
            ttl_ms: TTL,
            max_entries: LOG_ENTRIES,
            max_total_bytes: BYTES,
        };
        Ok(Self {
            actor: Sessions::with_limits(
                vault,
                log,
                ScanPolicy::default(),
                AntiSpinConfig::default(),
            )?,
            lanes: Default::default(),
            handles: BTreeSet::new(),
            now: 1,
        })
    }

    fn call(&mut self, lane: usize, req: IpcRequest) -> IpcResponse {
        private(&req);
        let result = super::tests::call(&mut self.actor, lane, req, self.now);
        private(&result);
        result
    }

    fn run<T: Send + 'static>(
        &mut self,
        lane: usize,
        op: impl FnOnce(&mut ActorState, u64) -> T + Send + 'static,
    ) -> T {
        let (reply, rx) = mpsc::sync_channel(1);
        let cmd = ActorCommand::run(reply, move |state, now| {
            op(state.expect("three admitted scopes"), now)
        });
        self.actor.sweep(self.now);
        assert!(self.actor.dispatch(scope(lane), cmd, self.now));
        rx.recv().expect("actor reply")
    }

    fn issue(&mut self, lane: usize, kind: RefKind, slot: u8) {
        let raw = if kind == RefKind::Secret {
            format!("sk-proj-{MARKER}1234567890AbCd{slot}")
        } else {
            format!("{slot:064x}")
        };
        let prior = self.lanes[lane]
            .values
            .get(&raw)
            .map(|(handle, ..)| handle.clone());
        let entries = self.lanes.iter().map(|l| l.values.len()).sum::<usize>();
        let bytes = self.lanes.iter().map(Namespace::vault_bytes).sum::<usize>();
        let admitted = !self.lanes[lane].sealed
            && (prior.is_some() || (entries < VAULT_ENTRIES && bytes + raw.len() <= BYTES));
        let result = if kind == RefKind::Sha256 && slot.is_multiple_of(2) {
            let value = raw.clone();
            self.run(lane, move |s, now| s.vault.put(kind, value.as_bytes(), now))
                .map(|h| h.as_str().to_owned())
                .ok()
        } else {
            match self.call(lane, IpcRequest::Redact { text: raw.clone() }) {
                IpcResponse::Text { text } => Some(text),
                IpcResponse::Error { .. } => None,
                other => panic!("unexpected redact reply: {other:?}"),
            }
        };
        assert_eq!(result.is_some(), admitted);
        if let Some(handle) = result {
            assert_eq!(
                RefHandle::parse(&handle).expect("issued handle").kind(),
                kind
            );
            if let Some(previous) = prior {
                assert_eq!(handle, previous, "repeat must deduplicate");
            }
            self.handles.insert((lane, false, handle.clone()));
            self.lanes[lane]
                .values
                .insert(raw, (handle, self.now + TTL, kind));
        }
    }

    fn ingest(&mut self, lane: usize, size: u8, command: Option<(IpcTermination, bool)>) {
        let raw = format!("event {MARKER} {}", ".".repeat(usize::from(size) * 28));
        let others: Vec<_> = self
            .lanes
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != lane)
            .map(|(_, l)| l)
            .collect();
        let entries: usize = self.lanes.iter().map(|l| l.logs.len()).sum();
        let bytes: usize = self.lanes.iter().map(Namespace::log_bytes).sum();
        let shared_entries = others.iter().any(|l| !l.logs.is_empty());
        let shared_bytes = others.iter().any(|l| l.log_bytes() != 0);
        let admitted = !self.lanes[lane].sealed
            && (!shared_entries || entries < LOG_ENTRIES)
            && (!shared_bytes || bytes + raw.len() <= BYTES);
        let result = if let Some((termination, truncated)) = command {
            let input = CommandCapture {
                raw_output: raw.clone(),
                termination,
                truncated,
            };
            private(&input);
            let response = self.run(lane, move |s, now| s.ingest_command(&input, now));
            private(&response);
            response
                .map(|r| {
                    match termination {
                        IpcTermination::Success => assert!(!r.digest.contains("FAILED")),
                        IpcTermination::ExitCode(n) => {
                            assert!(r.digest.contains(&format!("FAILED (exit code {n})")))
                        }
                        IpcTermination::Signal(n) => {
                            assert!(r.digest.contains(&format!("FAILED (signal {n})")))
                        }
                        IpcTermination::SpawnFailed => {
                            assert!(r.digest.contains("FAILED (spawn failed)"))
                        }
                    }
                    assert_eq!(r.raw_bytes, raw.len());
                    assert_eq!(r.rendered_bytes, r.digest.len());
                    assert_eq!(r.should_use_digest, r.digest.len() < raw.len());
                    assert_eq!(r.truncated, truncated || raw.len() > BYTES);
                    assert_eq!((r.lines, r.unique_errors), (1, 0));
                    r.handle
                })
                .ok()
        } else {
            match self.call(lane, IpcRequest::LogIngest { raw: raw.clone() }) {
                IpcResponse::LogDigest {
                    handle,
                    total_lines: 1,
                    ..
                } => Some(handle),
                IpcResponse::Error { .. } => None,
                other => panic!("unexpected log reply: {other:?}"),
            }
        };
        assert_eq!(result.is_some(), admitted);
        if let Some(handle) = result {
            let kept = raw[..raw.len().min(BYTES)].to_owned(); // ASCII fixtures
            let owner = &mut self.lanes[lane];
            while owner.logs.len() >= LOG_ENTRIES || owner.log_bytes() + kept.len() > BYTES {
                owner.logs.pop_front().expect("oldest retained log");
            }
            self.handles.insert((lane, true, handle.clone()));
            owner.logs.push_back((handle, kept, self.now + TTL, raw.len() > BYTES));
        }
    }

    fn burn(&mut self, lane: usize, fail: bool) {
        let result = if fail {
            self.run(lane, |s, _| {
                s.burn_with(|vault| {
                    vault.burn_and_reseed_with(|| {
                        Err(VaultError::EntropyUnavailable(
                            "injected entropy failure".into(),
                        ))
                    })
                })
            })
        } else {
            self.call(lane, IpcRequest::Burn)
        };
        let owner = &mut self.lanes[lane];
        if fail {
            assert!(matches!(result, IpcResponse::Error { message, .. } if message.contains("sealed")));
        } else {
            assert_eq!(
                result,
                IpcResponse::Burned {
                    vault_entries: owner.values.len(),
                    log_entries: owner.logs.len()
                }
            );
        }
        owner.sealed = fail;
        owner.burned += owner.values.len();
        owner.values.clear();
        owner.logs.clear();
    }

    fn step(&mut self, lane: usize, action: Step) {
        match action {
            Step::Clean(slot) => self.issue(lane, RefKind::Sha256, slot),
            Step::Secret(slot) => self.issue(lane, RefKind::Secret, slot),
            Step::Log(n) => self.ingest(lane, n, None),
            Step::Command(n, term, cut) => self.ingest(lane, n, Some((term, cut))),
            Step::Burn => self.burn(lane, false),
            Step::FailReseed => self.burn(lane, true),
            Step::Advance(delta) => {
                self.now += delta;
                for (index, owner) in self.lanes.iter_mut().enumerate() {
                    // The real reads after each step touch each namespace at the same clock tick.
                    if index != 0 && delta >= TTL {
                        *owner = Namespace::default();
                    } else {
                        owner.expire(self.now);
                    }
                }
                self.actor.sweep(self.now);
            }
        }
        self.verify();
    }
}

fn steps() -> impl Strategy<Value = Step> {
    let end = prop_oneof![
        Just(IpcTermination::Success),
        (1..128i32).prop_map(IpcTermination::ExitCode),
        (1..32i32).prop_map(IpcTermination::Signal),
        Just(IpcTermination::SpawnFailed)
    ];
    prop_oneof![
        (0u8..5).prop_map(Step::Clean),
        (0u8..3).prop_map(Step::Secret),
        (0u8..9).prop_map(Step::Log),
        (0u8..9, end, any::<bool>()).prop_map(|(n, t, b)| Step::Command(n, t, b)),
        Just(Step::Burn),
        Just(Step::FailReseed),
        (1u64..=TTL + 2).prop_map(Step::Advance)
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]
    #[test]
    fn independent_scoped_histories(actions in prop::collection::vec((0usize..3, steps()), 1..32)) {
        let mut h = History::new()?;
        let prefix = [
            (1, Step::Clean(0)), (2, Step::Clean(0)), (0, Step::Secret(1)), (1, Step::Clean(0)),
            (1, Step::Clean(3)), // byte pressure across all three owners
            (1, Step::Command(0, IpcTermination::ExitCode(7), false)),
            (2, Step::Command(1, IpcTermination::Signal(15), true)), (0, Step::Log(0)),
            (1, Step::FailReseed), (1, Step::Log(0)), (1, Step::Secret(0)), (1, Step::Burn),
        ];
        for (lane, step) in prefix.into_iter().chain(actions) { h.step(lane, step); }
    }
}

#[test]
fn wire_diagnostics_hide_envelope_token_and_all_capture_fields() {
    use crate::domain::ipc::{CommandFrame, CommandReply};
    let frame = CommandFrame::Ingest {
        session_id: Some("sess_a".into()),
        capture: CommandCapture {
            raw_output: MARKER.into(),
            termination: IpcTermination::ExitCode(7),
            truncated: true,
        },
    };
    private(&frame);
    private(&CommandReply::Error {
        message: MARKER.into(),
    });
    let success = CommandReply::CommandIngested(CommandIngestResult {
        handle: "sess_b".into(),
        digest: MARKER.into(),
        raw_bytes: 2,
        rendered_bytes: 3,
        should_use_digest: false,
        lines: 1,
        unique_errors: 0,
        truncated: false,
    });
    private(&success);
}
