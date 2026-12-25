//! Local observations have no identity, text, elapsed time, or serializable event.
use super::args::Command;
use broxy_logzoom::{LogView, SliceFormat, ViewFormat};
use broxy_proxy::{IpcRequest, IpcTermination};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

mod failures;
mod metrics;
mod reasons;
mod totals;
pub use failures::FailureReason;
pub use reasons::{ReasonDay, ReasonHistory, ReasonsStatus};
pub use totals::Day;

macro_rules! categories {
    ($name:ident { $($item:ident),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($item),+ }
    };
}

categories!(Operation {
    Run,
    RunTriage,
    Raw,
    RawStdin,
    Scan,
    Grep,
    GrepRaw,
    Slice,
    SliceRaw,
    SliceBudget,
    GrepView,
    GrepViewRaw,
    Handoff,
    Project,
    Reconcile,
    LogTriage
});
categories!(Child {
    NotStarted,
    SpawnFailed,
    ExitZero,
    ExitNonzero,
    Signal,
    Unknown,
    NotApplicable
});
categories!(Stage {
    Ok,
    Policy,
    Configuration,
    LocalInput,
    LocalCompute,
    Reference,
    Spawn,
    Capture,
    InvalidUtf8,
    JsonLimit,
    Redaction,
    Ipc,
    Presentation,
    Wait,
    Unknown
});
categories!(Delivery {
    Complete,
    ReaderClosed,
    WriteFault
});
pub enum Flush {
    Ordinary,
    LateFailure,
}

categories!(Measurement {
    Complete,
    Partial,
    Unavailable
});
categories!(Purpose {
    Initial,
    Verify,
    Drill,
    Retry,
    Unknown
});
categories!(Reason {
    Planned,
    MissingDetail,
    CaptureGap,
    ReferenceUnavailable,
    FilterFailure,
    ChildFailure,
    WrongRequest,
    ChangedInput,
    Other,
    Unknown
});
categories!(Switch {
    Unchanged,
    ToRaw,
    ToSummary,
    ToTriage,
    Other,
    Unknown
});
categories!(Step {
    FirstPass,
    Recovered,
    Unresolved,
    Abandoned,
    Unknown
});
categories!(Drill {
    Forced,
    Other,
    Unknown
});

pub type History = BTreeMap<u64, Day>;

pub struct Labels {
    purpose: Purpose,
    reason: Reason,
    switch: Switch,
}

#[derive(Default, Copy, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Streams {
    pub stdout: u64,
    pub stderr: u64,
}

impl Stage {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Policy => "policy",
            Self::Configuration => "configuration",
            Self::LocalInput => "local_input",
            Self::LocalCompute => "local_compute",
            Self::Reference => "reference",
            Self::Spawn => "spawn",
            Self::Capture => "capture",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::JsonLimit => "json_limit",
            Self::Redaction => "redaction",
            Self::Ipc => "ipc",
            Self::Presentation => "presentation",
            Self::Wait => "wait",
            Self::Unknown => "unknown",
        }
    }
}

pub struct Call {
    op: Operation,
    labels: Labels,
    pub child: Child,
    pub stage: Stage,
    pub failure_reason: FailureReason,
    pub partial_omissions: u64,
    pub input: Streams,
    pub abort_requested: bool,
}

pub enum Event {
    Finished(Call, Delivery, Streams, Flush),
    Step(Step),
}

pub fn code<T: serde::de::DeserializeOwned>(value: &str) -> Option<T> {
    T::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(value)).ok()
}

impl Labels {
    pub fn parse(purpose: &str, reason: &str, switch: &str) -> Self {
        Self {
            purpose: code(purpose).unwrap_or(Purpose::Unknown),
            reason: code(reason).unwrap_or(Reason::Unknown),
            switch: code(switch).unwrap_or(Switch::Unknown),
        }
    }

    fn drill(&self) -> Drill {
        match (self.purpose, self.reason) {
            (Purpose::Unknown, _) | (Purpose::Drill, Reason::Unknown | Reason::Other) => {
                Drill::Unknown
            }
            (
                Purpose::Drill,
                Reason::MissingDetail | Reason::CaptureGap | Reason::ReferenceUnavailable,
            ) => Drill::Forced,
            (Purpose::Initial | Purpose::Verify | Purpose::Retry, _)
            | (
                Purpose::Drill,
                Reason::Planned
                | Reason::FilterFailure
                | Reason::ChildFailure
                | Reason::WrongRequest
                | Reason::ChangedInput,
            ) => Drill::Other,
        }
    }
}

impl Operation {
    fn of(cmd: &Command) -> Option<Self> {
        use super::args::OutputMode;
        match cmd {
            Command::Run { output, .. } => Some(match output {
                OutputMode::Default => Self::Run,
                OutputMode::Triage => Self::RunTriage,
                OutputMode::Raw => Self::Raw,
                OutputMode::RawWithStdin => Self::RawStdin,
            }),
            Command::Scan {
                rehydrate: false, ..
            } => Some(Self::Scan),
            Command::LogGrep { format, .. } => Some(match format {
                SliceFormat::Raw => Self::GrepRaw,
                SliceFormat::Numbered => Self::Grep,
            }),
            Command::Ipc {
                request: IpcRequest::LogSlice { .. },
                ..
            } => Some(Self::Slice),
            Command::Ipc {
                request: IpcRequest::LogSliceRaw { .. },
                ..
            } => Some(Self::SliceRaw),
            Command::Ipc {
                request: IpcRequest::LogTriage { .. },
                ..
            } => Some(Self::LogTriage),
            Command::Ipc {
                request: IpcRequest::LogView { view, .. },
                ..
            } => Some(match view {
                LogView::Slice { .. } => Self::SliceBudget,
                LogView::Grep {
                    output: ViewFormat::Numbered(_),
                    ..
                } => Self::GrepView,
                LogView::Grep {
                    output: ViewFormat::Raw,
                    ..
                } => Self::GrepViewRaw,
            }),
            Command::Handoff => Some(Self::Handoff),
            Command::Project { .. } => Some(Self::Project),
            Command::Reconcile { .. } => Some(Self::Reconcile),
            Command::Scan {
                rehydrate: true, ..
            }
            | Command::Ipc { .. }
            | Command::Check(_)
            | Command::Help(_)
            | Command::Version
            | Command::Feedback(_)
            | Command::Session(_)
            | Command::Proxy(_)
            | Command::Contour(_)
            | Command::AstCheck { .. }
            | Command::Ca { .. }
            | Command::Install(_)
            | Command::Doctor { .. }
            | Command::Demo
            | Command::Bench
            | Command::Snapshot { .. }
            | Command::Rollback { .. }
            | Command::Diff { .. }
            | Command::VerifyFile { .. }
            | Command::Validate { .. }
            | Command::Eq { .. } => None,
        }
    }

    fn is_log(self) -> bool {
        matches!(
            self,
            Self::Grep
                | Self::GrepRaw
                | Self::Slice
                | Self::SliceRaw
                | Self::LogTriage
                | Self::GrepView
                | Self::GrepViewRaw
                | Self::SliceBudget
        )
    }

    fn is_local(self) -> bool {
        matches!(self, Self::Handoff | Self::Project | Self::Reconcile)
    }

    fn is_raw(self) -> bool {
        matches!(self, Self::Raw | Self::RawStdin)
    }
}

impl Call {
    pub fn start(cmd: &Command, labels: Labels) -> Option<Self> {
        let op = Operation::of(cmd)?;
        let (child, stage) = if op.is_local() {
            (Child::NotApplicable, Stage::LocalInput)
        } else if op.is_log() || op == Operation::Scan {
            (Child::NotApplicable, Stage::Ipc)
        } else {
            (Child::NotStarted, Stage::Unknown)
        };
        Some(Self {
            op,
            labels,
            child,
            stage,
            failure_reason: FailureReason::Unknown,
            partial_omissions: 0,
            input: Streams::default(),
            abort_requested: false,
        })
    }

    pub fn terminated(&mut self, status: IpcTermination) {
        self.child = match status {
            IpcTermination::Success => Child::ExitZero,
            IpcTermination::ExitCode(_) => Child::ExitNonzero,
            IpcTermination::Signal(_) => Child::Signal,
            IpcTermination::SpawnFailed => Child::SpawnFailed,
        };
    }

    pub fn dispatched(&mut self) {
        if self.child == Child::SpawnFailed {
            self.stage = Stage::Spawn;
            self.failure_reason = FailureReason::SpawnFailed;
        } else {
            self.stage = Stage::Ok;
            self.failure_reason = FailureReason::Unknown;
        }
    }
}
