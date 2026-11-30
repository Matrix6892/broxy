//! Local Unix-socket JSON-line RPC types connecting `broxy-cli` to the RAM session daemon.
//!
//! Security invariant (P0): Agent-facing IPC NEVER permits tainted secret extraction.
//! Rehydration and handle resolution over IPC are strictly `CleanOnly` inside the daemon.

use std::fmt;

use broxy_logzoom::ExitOutcome;
use serde::{Deserialize, Serialize};

/// Termination observed by the process owner, independent of captured diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpcTermination {
    Success,
    ExitCode(i32),
    Signal(i32),
    SpawnFailed,
}

impl From<IpcTermination> for ExitOutcome {
    fn from(termination: IpcTermination) -> Self {
        match termination {
            IpcTermination::Success => Self::Success,
            IpcTermination::ExitCode(code) => Self::ExitCode(code),
            IpcTermination::Signal(signal) => Self::Signal(signal),
            IpcTermination::SpawnFailed => Self::SpawnFailed,
        }
    }
}

/// Byte counts refer to redacted, ANSI-stripped output and the final UTF-8 digest.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandIngestResult {
    pub handle: String,
    pub digest: String,
    pub raw_bytes: usize,
    pub rendered_bytes: usize,
    pub should_use_digest: bool,
    pub lines: usize,
    pub unique_errors: usize,
    pub truncated: bool,
}

/// Capture in the order emitted by a shared stdout/stderr pipe.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CommandCapture {
    pub raw_output: String,
    pub termination: IpcTermination,
    pub truncated: bool,
}

impl Drop for CommandCapture {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.raw_output);
    }
}

/// Separate discriminator: a legacy daemon cannot mistake this operation for log_ingest.
#[derive(Serialize, Deserialize)]
#[serde(tag = "rpc", deny_unknown_fields)]
pub(crate) enum CommandFrame {
    #[serde(rename = "command_ingest.v1")]
    Ingest {
        // Explicit null selects legacy. Omitting the namespace is a protocol error.
        #[serde(deserialize_with = "Option::<String>::deserialize")]
        session_id: Option<String>,
        capture: CommandCapture,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum CommandReply {
    CommandIngested(CommandIngestResult),
    Error { message: String },
}

// These wire objects can contain arbitrary caller text, even in handles, errors and
// capability names. A new field or variant must also stay out of diagnostics by default.
macro_rules! private_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    )+};
}
private_debug!(
    IpcGrepHit,
    IpcRequest,
    IpcResponse,
    IpcEnvelope,
    DaemonCapabilities,
    CommandCapture,
    CommandFrame,
    CommandReply,
    CommandIngestResult
);

/// One matching log line transferred over local IPC.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcGrepHit {
    pub line_number: usize,
    pub text: String,
}

/// Request sent from `broxy-cli` to the running in-memory session daemon.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Redact {
        text: String,
    },
    /// Rehydrates ONLY clean non-secret handles (`sha`, `hash`, `uuid`, `env`).
    RehydrateClean {
        text: String,
    },
    /// Resolves ONLY clean non-secret handles (`sha`, `hash`, `uuid`, `env`).
    ResolveCleanHandle {
        handle: String,
    },
    Burn,
    Stats,
    LogIngest {
        raw: String,
    },
    LogSlice {
        handle: String,
        start: usize,
        end: usize,
    },
    LogGrep {
        handle: String,
        pattern: String,
        max_matches: usize,
    },
    SpinObserve {
        command: String,
        exit_code: i32,
        stderr_sample: String,
    },
    Shutdown,
}

/// Response returned by the running in-memory session daemon.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Ok,
    Text {
        text: String,
    },
    Burned {
        vault_entries: usize,
        log_entries: usize,
    },
    Stats {
        live_entries: usize,
        tainted_entries: usize,
        mlocked_entries: usize,
        burned_total: usize,
        logs_stored: usize,
    },
    LogDigest {
        handle: String,
        digest: String,
        total_lines: usize,
        unique_errors: usize,
        reduction_percent: u8,
    },
    GrepHits {
        hits: Vec<IpcGrepHit>,
    },
    SpinOutcome {
        action: String,
        count: usize,
        signature: String,
        hint: String,
    },
    Error {
        message: String,
    },
}

/// A validated session bearer token is required before routing an envelope.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcEnvelope {
    pub session_id: Option<String>,
    pub request: IpcRequest,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "query", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum DaemonQuery {
    Capabilities,
}

/// Build capabilities (independent of runtime enablement on individual routes).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "These independent capability bits are public boolean fields on the backward-compatible IPC wire contract"
)]
pub struct DaemonCapabilities {
    pub protocol_version: u32,
    pub server_version: String,
    pub capabilities: Vec<String>,
    pub session_isolation: bool,
    pub mitm_supported: bool,
    pub tool_guard_supported: bool,
    #[serde(default)]
    pub command_ingest_supported: bool,
}

impl DaemonCapabilities {
    pub(crate) fn current() -> Self {
        Self {
            protocol_version: 2,
            server_version: env!("CARGO_PKG_VERSION").into(),
            capabilities: vec![
                "session_isolation".into(),
                "mitm".into(),
                "tool_guard".into(),
                "command_ingest.v1".into(),
            ],
            session_isolation: true,
            mitm_supported: true,
            tool_guard_supported: true,
            command_ingest_supported: true,
        }
    }
}
