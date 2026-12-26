//! Pure single-call agent action signal (`BROXY_EFFICIENCY_ACTION`) and legacy precedence.

use std::ffi::OsStr;

use super::{Drill, Labels, Purpose, Reason, Switch, code};

impl Labels {
    pub fn parse(purpose: &str, reason: &str, switch: &str) -> Self {
        Self {
            purpose: code(purpose).unwrap_or(Purpose::Unknown),
            reason: code(reason).unwrap_or(Reason::Unknown),
            switch: code(switch).unwrap_or(Switch::Unknown),
        }
    }

    #[must_use]
    pub fn from_env(signals: &SignalEnv) -> Self {
        resolve_labels(signals)
    }

    pub(super) fn drill(&self) -> Drill {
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

/// Maximum accepted byte length for any efficiency environment label.
const MAX_SIGNAL_BYTES: usize = 32;

/// Presence-preserving snapshot of one caller environment variable.
/// Keeps key presence separate from UTF-8 validity and length limits so
/// legacy precedence is never bypassed by empty, oversized, or non-UTF-8 values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EnvValue {
    Absent,
    PresentText(String),
    PresentUnusable,
}

/// Raw efficiency label inputs captured for a single CLI invocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignalEnv {
    pub purpose: EnvValue,
    pub reason: EnvValue,
    pub action: EnvValue,
    pub switch: EnvValue,
}

/// Validated single-call agent action signal from `BROXY_EFFICIENCY_ACTION`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Action {
    Start,
    Check,
    Read(Reason),
    Repeat(Reason),
}

impl EnvValue {
    /// Captures presence without decoding oversized or non-UTF-8 payloads into strings.
    #[must_use]
    pub fn from_os(value: Option<&OsStr>) -> Self {
        let Some(raw) = value else {
            return Self::Absent;
        };
        if raw.as_encoded_bytes().len() > MAX_SIGNAL_BYTES {
            return Self::PresentUnusable;
        }
        match raw.to_str() {
            Some(text) => Self::PresentText(text.to_owned()),
            None => Self::PresentUnusable,
        }
    }

    /// Returns whether the environment variable key was present at all.
    #[must_use]
    pub const fn is_present(&self) -> bool {
        match self {
            Self::Absent => false,
            Self::PresentText(_) | Self::PresentUnusable => true,
        }
    }

    /// Returns the bounded UTF-8 text when present and usable.
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::PresentText(text) => Some(text.as_str()),
            Self::Absent | Self::PresentUnusable => None,
        }
    }
}

fn parse_strict_reason(raw: &str) -> Option<Reason> {
    if raw.is_empty() || !raw.is_ascii() {
        return None;
    }
    super::code(raw)
}

impl Action {
    /// Parses one strict ASCII `BROXY_EFFICIENCY_ACTION` token without guessing or normalizing.
    #[must_use]
    fn parse(raw: &str) -> Option<Self> {
        if raw.is_empty() || raw.len() > MAX_SIGNAL_BYTES || !raw.is_ascii() {
            return None;
        }
        match raw.split_once(':') {
            None => match raw {
                "start" => Some(Self::Start),
                "check" => Some(Self::Check),
                "read" => Some(Self::Read(Reason::Unknown)),
                "repeat" => Some(Self::Repeat(Reason::Unknown)),
                _ => None,
            },
            Some((verb, raw_reason)) => {
                let reason = parse_strict_reason(raw_reason)?;
                match verb {
                    "read" => Some(Self::Read(reason)),
                    "repeat" => Some(Self::Repeat(reason)),
                    _ => None,
                }
            }
        }
    }

    /// Projects the validated action onto the existing `(Purpose, Reason)` axes.
    #[must_use]
    const fn into_axes(self) -> (Purpose, Reason) {
        match self {
            Self::Start => (Purpose::Initial, Reason::Unknown),
            Self::Check => (Purpose::Verify, Reason::Planned),
            Self::Read(reason) => (Purpose::Drill, reason),
            Self::Repeat(reason) => (Purpose::Retry, reason),
        }
    }
}

pub(super) fn resolve_labels(signals: &SignalEnv) -> Labels {
    if signals.purpose.is_present() || signals.reason.is_present() {
        Labels::parse(
            signals.purpose.as_text().unwrap_or(""),
            signals.reason.as_text().unwrap_or(""),
            signals.switch.as_text().unwrap_or(""),
        )
    } else {
        let (purpose, reason) = signals
            .action
            .as_text()
            .and_then(Action::parse)
            .map_or((Purpose::Unknown, Reason::Unknown), Action::into_axes);
        let switch = signals
            .switch
            .as_text()
            .and_then(super::code)
            .unwrap_or(Switch::Unknown);
        Labels {
            purpose,
            reason,
            switch,
        }
    }
}

#[cfg(test)]
mod tests;
