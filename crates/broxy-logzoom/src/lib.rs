//! Smart LogZoom: >=85% token compression with 100% unique error/stacktrace retention
//! and sub-millisecond `log slice` / `log grep` drill-down.

pub mod domain;

pub use domain::ansi::strip_ansi;
pub use domain::command::{
    CommandLogInput, ExitOutcome, Presentation, RedactedTranscript, ReportMode, StoredReport,
    TranscriptCapture, build_command_digest, select_presentation, should_compress_output,
    should_use_digest,
};
pub use domain::digest::{
    DigestConfig, DigestResult, build_digest, build_digest_from_cleaned, normalize_error_identity,
    normalize_template,
};
pub use domain::error::LogZoomError;
pub use domain::json::{COMPACT_JSON_PASSTHROUGH_MAX_BYTES, is_compact_json_line};
pub use domain::store::{
    ByteBudget, Context, FactKey, FactLimit, FactQuery, FieldName, GrepMatch, LineRange, LogEntry,
    LogStore, LogStoreConfig, LogView, RawSlice, SliceFormat, ViewFormat, facts_from_view_page,
    parse_numbered_slice,
};
pub use domain::triage::triage_transcript;
pub use domain::fold_diagnostics;
