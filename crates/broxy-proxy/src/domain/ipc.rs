//! Local Unix-socket JSON-line RPC types connecting `broxy-cli` to the RAM session daemon.
//!
//! Security invariant (P0): Agent-facing IPC NEVER permits tainted secret extraction.
//! Rehydration and handle resolution over IPC are strictly `CleanOnly` inside the daemon.

use std::fmt;

mod capabilities;
pub mod check_token;
mod command;
pub mod contour_frame;
pub mod failure;
pub(crate) use capabilities::DaemonQuery;
pub use capabilities::DaemonCapabilities;
pub(crate) use check_token::CheckTokenFrame;
pub use check_token::{CheckToken, is_valid_check_token};
pub(crate) use command::{CommandCapture, CommandFrame, CommandReply};
pub use command::CommandIngestResult;
pub use contour_frame::{ContourRpcFrame, ContourRpcOp, ContourRpcReply, ContourToken};
pub use failure::{CaptureFinish, CaptureId, IpcErrorCode};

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
    IpcEnvelope
);

/// One matching log line transferred over local IPC.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcGrepHit {
    pub line_number: usize,
    pub text: String,
}

const fn default_true() -> bool {
    true
}

const fn is_true(value: &bool) -> bool {
    *value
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
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub store_log: bool,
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
    /// Feeds raw UTF-8 command overflow into a daemon-owned redactor and bounded excerpt window.
    CaptureChunk {
        capture_id: Option<CaptureId>,
        chunk: String,
    },
    /// Finalizes a daemon-owned overflow capture window without client-supplied trust flags.
    CaptureFinish(CaptureFinish),
    /// Discards an incomplete daemon-owned overflow capture window on client abort.
    CaptureAbort {
        capture_id: CaptureId,
    },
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
    /// Versioned grep that guarantees the caller surfaces incompleteness notices for partial logs.
    LogGrepDisclosed {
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

fn is_zero(value: &usize) -> bool {
    *value == 0
}

fn serialize_optional_log_ref<S: serde::Serializer>(
    value: &Option<broxy_vault::RefHandle>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(handle) => serializer.serialize_str(handle.as_str()),
        None => serializer.serialize_none(),
    }
}

fn deserialize_optional_log_ref<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<Option<broxy_vault::RefHandle>, D::Error> {
    let Some(raw) = Option::<String>::deserialize(de)? else {
        return Ok(None);
    };
    let handle = broxy_vault::RefHandle::parse(&raw)
        .map_err(|_| serde::de::Error::custom("invalid log_ref handle"))?;
    if handle.kind() == broxy_vault::RefKind::Log {
        Ok(Some(handle))
    } else {
        Err(serde::de::Error::custom("expected RefKind::Log handle"))
    }
}

/// Response returned by the running in-memory session daemon.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Ok,
    Text {
        text: String,
    },
    Presented {
        text: String,
        notice: Option<String>,
        #[serde(default, skip_serializing_if = "is_zero")]
        omitted_lines: usize,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            serialize_with = "serialize_optional_log_ref",
            deserialize_with = "deserialize_optional_log_ref"
        )]
        log_ref: Option<broxy_vault::RefHandle>,
    },
    CaptureOpened {
        capture_id: CaptureId,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        notice: Option<String>,
    },
    SpinOutcome {
        action: String,
        count: usize,
        signature: String,
        hint: String,
    },
    VaultLeaks { lines: Vec<usize> },
    CheckToken { token: CheckToken },
    Error {
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<IpcErrorCode>,
    },
}

impl IpcResponse {
    /// Builds a structured daemon error carrying a fixed non-leaking category.
    #[must_use]
    pub fn error(code: IpcErrorCode, message: impl Into<String>) -> Self {
        Self::Error {
            message: message.into(),
            code: Some(code),
        }
    }
}

/// A validated session bearer token is required before routing an envelope.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcEnvelope {
    #[serde(default, deserialize_with = "deserialize_session_id")]
    pub session_id: Option<String>,
    pub request: IpcRequest,
}
