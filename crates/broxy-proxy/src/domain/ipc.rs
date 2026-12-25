//! Local Unix-socket JSON-line RPC types connecting `broxy-cli` to the RAM session daemon.
//!
//! Security invariant (P0): Agent-facing IPC NEVER permits tainted secret extraction.
//! Rehydration and handle resolution over IPC are strictly `CleanOnly` inside the daemon.

use std::fmt;

pub mod check_token;
pub mod contour_frame;
pub(crate) use check_token::CheckTokenFrame;
pub use check_token::{CheckToken, is_valid_check_token};
pub use contour_frame::{ContourRpcFrame, ContourRpcOp, ContourRpcReply, ContourToken};

use broxy_logzoom::ExitOutcome;
use serde::{Deserialize, Serialize};

fn deserialize_session_id<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<Option<String>, D::Error> {
    let mut id = Option::<String>::deserialize(de)?;
    if let Some(raw) = &mut id {
        broxy_vault::SessionId::parse(raw).map_err(|error| {
            zeroize::Zeroize::zeroize(raw);
            serde::de::Error::custom(error)
        })?;
    }
    Ok(id)
}

fn deserialize_handle<'de, D: serde::Deserializer<'de>>(de: D) -> Result<String, D::Error> {
    let raw = String::deserialize(de)?;
    broxy_vault::RefHandle::parse(&raw)
        .map_err(|_| serde::de::Error::custom("invalid ref handle format"))?;
    Ok(raw)
}

fn deserialize_log_handle<'de, D: serde::Deserializer<'de>>(de: D) -> Result<String, D::Error> {
    let raw = String::deserialize(de)?;
    let parsed = if raw.starts_with("log_") {
        broxy_vault::RefHandle::parse(&format!("{{{{ref:{raw}}}}}"))
    } else {
        broxy_vault::RefHandle::parse(&raw)
    };
    if parsed.is_ok_and(|handle| handle.kind() == broxy_vault::RefKind::Log) {
        Ok(raw)
    } else {
        Err(serde::de::Error::custom("invalid log handle"))
    }
}

fn deserialize_log_slice<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<(String, usize, usize), D::Error> {
    #[derive(Deserialize)]
    struct Slice {
        #[serde(deserialize_with = "deserialize_log_handle")]
        handle: String,
        start: usize,
        end: usize,
    }
    let slice = Slice::deserialize(de)?;
    if slice.start == 0 || slice.end < slice.start {
        return Err(serde::de::Error::custom("invalid log slice range"));
    }
    Ok((slice.handle, slice.start, slice.end))
}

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
        #[serde(deserialize_with = "deserialize_session_id")]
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
    IpcGrepHit, IpcRequest, IpcResponse, IpcEnvelope, DaemonCapabilities,
    CommandCapture, CommandFrame, CommandReply, CommandIngestResult
);

/// One matching log line transferred over local IPC.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcGrepHit {
    pub line_number: usize,
    pub text: String,
}

/// Explicit view selection uses a distinct operation so older sessions cannot
/// silently substitute a plain transcript for a privacy-preserving report.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic {
    pub text: String,
    pub termination: IpcTermination,
    pub jumps: Vec<(usize, usize)>,
    pub truncated: bool,
    pub spin: Option<(String, i32)>,
    pub mode: broxy_logzoom::ReportMode,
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
        #[serde(deserialize_with = "deserialize_handle")]
        handle: String,
    },
    Burn,
    Stats,
    LogIngest {
        raw: String,
    },
    #[serde(deserialize_with = "deserialize_log_slice")]
    LogSlice {
        handle: String,
        start: usize,
        end: usize,
    },
    #[serde(deserialize_with = "deserialize_log_slice")]
    LogSliceRaw { handle: String, start: usize, end: usize },
    /// A streaming scanner can only deposit opaque values. Clean values
    /// must go through Redact so the daemon independently classifies them.
    Seal { tag: String, value: String },
    Present {
        text: String,
        termination: IpcTermination,
        jumps: Vec<(usize, usize)>,
        truncated: bool,
        spin: Option<(String, i32)>,
    },
    Diagnose(Diagnostic),
    LogTriage {
        #[serde(deserialize_with = "deserialize_log_handle")]
        handle: String,
    },
    LogView {
        #[serde(deserialize_with = "deserialize_log_handle")]
        handle: String, view: broxy_logzoom::LogView,
    },
    LogGrep {
        #[serde(deserialize_with = "deserialize_log_handle")]
        handle: String,
        pattern: String,
        max_matches: usize,
    },
    SpinObserve {
        command: String,
        exit_code: i32,
        stderr_sample: String,
    },
    /// Anti-oracle exact check against live tainted vault entries (returns 1-based line numbers only).
    CheckVaultLeaks { text: String },
    /// Mints a short-lived `check-only` token authorized solely for `CheckVaultLeaks`.
    MintCheckToken,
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
    Presented { text: String, notice: Option<String> },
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
    VaultLeaks { lines: Vec<usize> },
    CheckToken { token: CheckToken },
    Error { message: String },
}

/// A validated session bearer token is required before routing an envelope.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcEnvelope {
    #[serde(default, deserialize_with = "deserialize_session_id")]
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
    const LOG_VIEW: &'static str = "log_view.v1";
    /// Bump when the scanner or log policy changes. Also separates automatic sessions.
    pub const REPORT_POLICY: &'static str = "identity.v6";

    /// Required before launching a command whose presentation needs the new report format.
    #[must_use]
    pub fn supports_reports(&self) -> bool {
        self.protocol_version == 2 && self.command_ingest_supported
            && ["present.v1", "diagnose.v2", Self::REPORT_POLICY].iter().all(|c| self.capabilities.iter().any(|v| v == c))
    }

    /// Optional paging must not change the identity of a live workspace session.
    #[must_use]
    pub fn supports_log_view(&self) -> bool {
        self.protocol_version == 2 && self.capabilities.iter().any(|c| c == Self::LOG_VIEW)
    }

    pub(crate) fn current() -> Self {
        Self {
            protocol_version: 2,
            server_version: env!("CARGO_PKG_VERSION").into(),
            capabilities: [
                "session_isolation", "mitm", "tool_guard", "command_ingest.v1",
                "present.v1", "diagnose.v2", "vault_check.v1", Self::REPORT_POLICY, Self::LOG_VIEW,
            ].into_iter().map(String::from).collect(),
            session_isolation: true,
            mitm_supported: true,
            tool_guard_supported: true,
            command_ingest_supported: true,
        }
    }
}
