//! Only closed categories and counters can enter the local feedback file.
use broxy_proxy::IpcRequest;
use super::args::{CheckSource, Command, OutputMode};
use super::counter_map::unique;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Case {
    VintPathVisible,
    PromptVisible,
    PrivacyMiss,
    FalseBlock,
    LostReference,
    MissingLines,
    ExcessiveLogOutput,
    WrongResult,
    SlowCommand,
    Pipeline,
    Usability,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Feedback {
    Report,
    Efficiency,
    Step(super::efficiency::Step),
    Bug(Case),
    Suggestion(Case),
}

impl Feedback {
    pub fn parse(action: &str, case: Option<String>) -> Result<Self, String> {
        let usage = "expected feedback <report|efficiency> or feedback <bug|suggestion|step> --case CODE";
        match (action, case) {
            ("report", None) => Ok(Self::Report),
            ("efficiency", None) => Ok(Self::Efficiency),
            ("step", Some(name)) => super::efficiency::code(&name).map(Self::Step)
                .ok_or_else(|| "invalid step outcome, see broxy feedback --help".into()),
            ("bug" | "suggestion", Some(name)) => {
                let code = Case::deserialize(serde::de::value::StrDeserializer::<
                    serde::de::value::Error,
                >::new(&name))
                .map_err(|_| "invalid case code, see broxy feedback --help")?;
                Ok(if action == "bug" {
                    Self::Bug(code)
                } else {
                    Self::Suggestion(code)
                })
            }
            _ => Err(usage.into()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Feature {
    Run,
    Raw,
    Scan,
    Log,
    Precision,
    Snapshot,
    Check,
    CheckBlocked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObserveStatus {
    Ok,
    Blocked,
    Error,
}

/// Original command timing, captured before final delivery or any telemetry I/O.
pub struct Sample {
    pub feature: Feature,
    pub elapsed_ms: u64,
    pub status: ObserveStatus,
    pub impact: super::impact::Impact,
}

impl Feature {
    pub fn of(cmd: &Command) -> Option<Self> {
        match cmd {
            Command::Run {
                output: OutputMode::Default | OutputMode::Triage,
                ..
            } => Some(Self::Run),
            Command::Run { .. } => Some(Self::Raw),
            Command::Scan { .. } => Some(Self::Scan),
            Command::LogGrep { .. } | Command::LogFacts(_) | Command::Ipc {
                request: IpcRequest::LogSlice { .. } | IpcRequest::LogSliceRaw { .. }
                    | IpcRequest::LogTriage { .. } | IpcRequest::LogView { .. }, ..
            } => Some(Self::Log),
            Command::Eq { .. }
            | Command::Diff { .. }
            | Command::VerifyFile { .. }
            | Command::Validate { .. } => Some(Self::Precision),
            Command::Snapshot { .. } | Command::Rollback { .. } => Some(Self::Snapshot),
            Command::Check(args) => match args.source {
                CheckSource::StdinOrFiles(_)
                | CheckSource::UnifiedDiff(_)
                | CheckSource::StagedGit
                | CheckSource::CommitMsg(_) => Some(Self::Check),
                CheckSource::HookSnippet => None,
            },
            Command::Help(_)
            | Command::Handoff
            | Command::Project { .. }
            | Command::Reconcile { .. }
            | Command::Version
            | Command::Feedback(_)
            | Command::Session(_)
            | Command::Proxy(_)
            | Command::Contour(_)
            | Command::AstCheck { .. }
            | Command::Ipc { .. }
            | Command::Ca { .. }
            | Command::Install(_)
            | Command::Doctor { .. }
            | Command::Demo
            | Command::Bench => None,
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    calls: u64,
    errors: u64,
    elapsed_ms: u64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Day {
    #[serde(default)]
    pub impact: super::impact::Impact,
    #[serde(deserialize_with = "unique")]
    bugs: BTreeMap<Case, u64>,
    #[serde(deserialize_with = "unique")]
    suggestions: BTreeMap<Case, u64>,
    #[serde(deserialize_with = "unique")]
    usage: BTreeMap<Feature, Usage>,
}

pub type History = BTreeMap<u64, Day>;

impl Day {
    // Serde reads a struct from an object or an ordered sequence. This field
    // order is the impact1 disk contract, pinned against the previous reader.
    pub fn packed(self) -> impl Serialize {
        let Self {
            impact: i,
            bugs,
            suggestions,
            usage,
        } = self;
        let counters = [
            i.pairs,
            i.input_bytes,
            i.output_bytes,
            i.log_read_bytes,
            i.expanded,
            i.truncated,
            i.privacy_marks,
            i.identifier_marks,
        ];
        let calls: BTreeMap<_, _> = usage
            .into_iter()
            .map(|(key, u)| (key, [u.calls, u.errors, u.elapsed_ms]))
            .collect();
        (counters, bugs, suggestions, calls)
    }

    pub(crate) fn merge(&mut self, other: &Self) {
        self.impact.merge(other.impact);
        for (dest, src) in [
            (&mut self.bugs, &other.bugs),
            (&mut self.suggestions, &other.suggestions),
        ] {
            for (&case, &n) in src {
                let count = dest.entry(case).or_default();
                *count = count.saturating_add(n);
            }
        }
        for (&name, item) in &other.usage {
            let usage = self.usage.entry(name).or_default();
            usage.calls = usage.calls.saturating_add(item.calls);
            usage.errors = usage.errors.saturating_add(item.errors);
            usage.elapsed_ms = usage.elapsed_ms.saturating_add(item.elapsed_ms);
        }
    }

    pub fn week(history: &History, today: u64) -> Self {
        let mut week = Self::default();
        for (_, day) in history.range(today.saturating_sub(6)..=today) {
            week.merge(day);
        }
        week
    }

    pub fn submit(&mut self, feedback: Feedback) {
        let count = match feedback {
            Feedback::Bug(case) => self.bugs.entry(case).or_default(),
            Feedback::Suggestion(case) => self.suggestions.entry(case).or_default(),
            Feedback::Report | Feedback::Efficiency | Feedback::Step(_) => return,
        };
        *count = count.saturating_add(1);
    }

    pub fn observe(&mut self, sample: Sample) {
        let Sample {
            feature,
            elapsed_ms,
            status,
            impact,
        } = sample;
        self.impact.merge(impact);
        let usage = self.usage.entry(feature).or_default();
        usage.calls = usage.calls.saturating_add(1);
        usage.errors = usage
            .errors
            .saturating_add(u64::from(matches!(status, ObserveStatus::Error)));
        usage.elapsed_ms = usage.elapsed_ms.saturating_add(elapsed_ms);
        if matches!(status, ObserveStatus::Blocked) && feature == Feature::Check {
            let blocked = self.usage.entry(Feature::CheckBlocked).or_default();
            blocked.calls = blocked.calls.saturating_add(1);
        }
    }
}
