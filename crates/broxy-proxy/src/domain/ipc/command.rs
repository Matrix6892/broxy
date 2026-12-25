//! Versioned `command_ingest.v1` IPC capture and reply frames.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::{IpcTermination, deserialize_session_id};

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

macro_rules! private_debug_cmd {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    )+};
}
private_debug_cmd!(CommandCapture, CommandFrame, CommandReply, CommandIngestResult);
