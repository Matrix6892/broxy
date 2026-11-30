//! Smart LogZoom: >=85% token compression with 100% unique error/stacktrace retention
//! and sub-millisecond `log slice` / `log grep` drill-down.

pub mod domain;

pub use domain::ansi::strip_ansi;
pub use domain::command::{CommandLogInput, ExitOutcome, build_command_digest, should_use_digest};
pub use domain::command::{Presentation, RedactedTranscript, TranscriptCapture, select_presentation};
pub use domain::digest::{
    DigestConfig, DigestResult, build_digest, build_digest_from_cleaned, normalize_error_identity,
    normalize_template,
};
pub use domain::error::LogZoomError;
pub use domain::store::{GrepMatch, LogEntry, LogStore, LogStoreConfig};
