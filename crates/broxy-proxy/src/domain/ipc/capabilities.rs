//! Daemon capability negotiation wire contract (`protocol_version = 2`).

use std::fmt;

use serde::{Deserialize, Serialize};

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

impl fmt::Debug for DaemonCapabilities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DaemonCapabilities([REDACTED])")
    }
}

impl DaemonCapabilities {
    const LOG_VIEW: &'static str = "log_view.v1";
    const LOG_GREP_NOTICE: &'static str = "log_grep_notice.v1";
    const FAILURE_REASON: &'static str = "failure_reason.v1";
    const CAPTURE_WINDOW: &'static str = "capture_window.v1";
    /// Bump when the scanner or log policy changes. Also separates automatic sessions.
    pub const REPORT_POLICY: &'static str = "identity.v6";

    /// Required before launching a command whose presentation needs the new report format.
    #[must_use]
    pub fn supports_reports(&self) -> bool {
        self.protocol_version == 2
            && self.command_ingest_supported
            && ["present.v1", "diagnose.v2", Self::REPORT_POLICY]
                .iter()
                .all(|c| self.capabilities.iter().any(|v| v == c))
    }

    /// Optional paging must not change the identity of a live workspace session.
    #[must_use]
    pub fn supports_log_view(&self) -> bool {
        self.protocol_version == 2 && self.capabilities.iter().any(|c| c == Self::LOG_VIEW)
    }

    /// Optional disclosed grep ensures partial logs never drop omission notices on old clients.
    #[must_use]
    pub fn supports_log_grep_notice(&self) -> bool {
        self.protocol_version == 2
            && self
                .capabilities
                .iter()
                .any(|c| c == Self::LOG_GREP_NOTICE)
    }

    /// Optional structured error codes keep compatibility with older daemons.
    #[must_use]
    pub fn supports_failure_reasons(&self) -> bool {
        self.protocol_version == 2 && self.capabilities.iter().any(|c| c == Self::FAILURE_REASON)
    }

    /// Optional daemon-owned overflow windowing prevents post-clip double redaction.
    #[must_use]
    pub fn supports_capture_window(&self) -> bool {
        self.protocol_version == 2 && self.capabilities.iter().any(|c| c == Self::CAPTURE_WINDOW)
    }

    pub(crate) fn current() -> Self {
        Self {
            protocol_version: 2,
            server_version: env!("CARGO_PKG_VERSION").into(),
            capabilities: [
                "session_isolation",
                "mitm",
                "tool_guard",
                "command_ingest.v1",
                "present.v1",
                "diagnose.v2",
                "vault_check.v1",
                Self::REPORT_POLICY,
                Self::LOG_VIEW,
                Self::LOG_GREP_NOTICE,
                Self::FAILURE_REASON,
                Self::CAPTURE_WINDOW,
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            session_isolation: true,
            mitm_supported: true,
            tool_guard_supported: true,
            command_ingest_supported: true,
        }
    }
}
