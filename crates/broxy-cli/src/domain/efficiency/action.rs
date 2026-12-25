//! Pure single-call agent action signal (`BROXY_EFFICIENCY_ACTION`) and legacy precedence.

use std::ffi::OsStr;

use super::{Labels, Purpose, Reason, Switch};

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
mod tests {
    use super::*;

    const ALL_REASONS: [(&str, Reason); 10] = [
        ("planned", Reason::Planned),
        ("missing_detail", Reason::MissingDetail),
        ("capture_gap", Reason::CaptureGap),
        ("reference_unavailable", Reason::ReferenceUnavailable),
        ("filter_failure", Reason::FilterFailure),
        ("child_failure", Reason::ChildFailure),
        ("wrong_request", Reason::WrongRequest),
        ("changed_input", Reason::ChangedInput),
        ("other", Reason::Other),
        ("unknown", Reason::Unknown),
    ];

    fn env_str(value: Option<&str>) -> EnvValue {
        EnvValue::from_os(value.map(OsStr::new))
    }

    #[test]
    fn parses_all_valid_bare_and_reasoned_actions() {
        for (raw, expected) in [
            ("start", (Purpose::Initial, Reason::Unknown)),
            ("check", (Purpose::Verify, Reason::Planned)),
            ("read", (Purpose::Drill, Reason::Unknown)),
            ("repeat", (Purpose::Retry, Reason::Unknown)),
        ] {
            assert_eq!(Action::parse(raw).map(Action::into_axes), Some(expected));
        }
        for (name, reason) in ALL_REASONS {
            assert_eq!(
                Action::parse(&format!("read:{name}")).map(Action::into_axes),
                Some((Purpose::Drill, reason))
            );
            assert_eq!(
                Action::parse(&format!("repeat:{name}")).map(Action::into_axes),
                Some((Purpose::Retry, reason))
            );
        }
    }

    #[test]
    fn rejects_invalid_ambiguous_whitespace_case_and_non_ascii_actions() {
        let oversized = "repeat:reference_unavailable_extra";
        assert!(oversized.len() > MAX_SIGNAL_BYTES);
        let invalid = [
            "",
            " ",
            " start",
            "start ",
            "start\n",
            "\tcheck",
            "START",
            "Start",
            "Check",
            "Read",
            "Repeat",
            "read:PLANNED",
            "Read:planned",
            "start:planned",
            "start:unknown",
            "start:",
            "check:planned",
            "check:unknown",
            "check:missing_detail",
            "check:",
            "read:",
            "repeat:",
            ":planned",
            "read:bogus",
            "repeat:bogus",
            "read: planned",
            "read :planned",
            "read:planned ",
            "read:planned\n",
            "read:planned\0",
            "read:missing-detail",
            "read:planned:extra",
            "read:planned:",
            "read::planned",
            "initial",
            "verify",
            "drill",
            "retry",
            "unknown",
            "drill:missing_detail",
            "retry:filter_failure",
            "st\u{0430}rt",
            "read\u{ff1a}planned",
            "read:pl\u{0430}nned",
            "\u{feff}start",
            oversized,
        ];
        for bad in invalid {
            assert_eq!(Action::parse(bad), None, "must reject `{bad:?}`");
        }
    }

    #[test]
    fn env_value_preserves_presence_for_empty_oversized_and_non_utf8() {
        assert_eq!(EnvValue::from_os(None), EnvValue::Absent);
        assert!(!EnvValue::Absent.is_present() && EnvValue::Absent.as_text().is_none());

        let empty = env_str(Some(""));
        assert!(empty.is_present() && empty.as_text() == Some(""));

        let exact = "a".repeat(MAX_SIGNAL_BYTES);
        assert_eq!(env_str(Some(&exact)).as_text(), Some(exact.as_str()));

        let over = env_str(Some(&"a".repeat(MAX_SIGNAL_BYTES + 1)));
        assert_eq!(over, EnvValue::PresentUnusable);
        assert!(over.is_present() && over.as_text().is_none());

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let non_utf8 = EnvValue::from_os(Some(OsStr::from_bytes(b"start\xff")));
            assert_eq!(non_utf8, EnvValue::PresentUnusable);
            assert!(non_utf8.is_present() && non_utf8.as_text().is_none());
        }
    }

    #[test]
    fn legacy_presence_always_overrides_action_and_keeps_switch_independent() {
        let action_only = SignalEnv {
            purpose: EnvValue::Absent,
            reason: EnvValue::Absent,
            action: env_str(Some("repeat:filter_failure")),
            switch: env_str(Some("to_raw")),
        };
        assert_eq!(
            Labels::from_env(&action_only),
            Labels::parse("retry", "filter_failure", "to_raw")
        );

        for bad_action in [
            EnvValue::Absent,
            env_str(Some("")),
            env_str(Some("read:bogus")),
            EnvValue::PresentUnusable,
        ] {
            let sig = SignalEnv {
                purpose: EnvValue::Absent,
                reason: EnvValue::Absent,
                action: bad_action,
                switch: env_str(Some("to_triage")),
            };
            assert_eq!(
                Labels::from_env(&sig),
                Labels::parse("unknown", "unknown", "to_triage")
            );
        }

        let legacy_cases = [
            (
                env_str(Some("initial")),
                EnvValue::Absent,
                "repeat:filter_failure",
                "to_raw",
                Labels::parse("initial", "unknown", "to_raw"),
            ),
            (
                EnvValue::Absent,
                env_str(Some("planned")),
                "start",
                "to_summary",
                Labels::parse("unknown", "planned", "to_summary"),
            ),
            (
                env_str(Some("")),
                EnvValue::Absent,
                "check",
                "unchanged",
                Labels::parse("unknown", "unknown", "unchanged"),
            ),
            (
                EnvValue::Absent,
                env_str(Some("")),
                "read:missing_detail",
                "to_raw",
                Labels::parse("unknown", "unknown", "to_raw"),
            ),
            (
                EnvValue::PresentUnusable,
                EnvValue::Absent,
                "check",
                "to_triage",
                Labels::parse("unknown", "unknown", "to_triage"),
            ),
            (
                EnvValue::Absent,
                EnvValue::PresentUnusable,
                "start",
                "other",
                Labels::parse("unknown", "unknown", "other"),
            ),
            (
                env_str(Some("drill")),
                EnvValue::PresentUnusable,
                "repeat:planned",
                "unchanged",
                Labels::parse("drill", "unknown", "unchanged"),
            ),
            (
                EnvValue::PresentUnusable,
                env_str(Some("child_failure")),
                "start",
                "to_raw",
                Labels::parse("unknown", "child_failure", "to_raw"),
            ),
        ];
        for (purpose, reason, action, switch, expected) in legacy_cases {
            let sig = SignalEnv {
                purpose,
                reason,
                action: env_str(Some(action)),
                switch: env_str(Some(switch)),
            };
            assert_eq!(Labels::from_env(&sig), expected);
        }
    }
}
