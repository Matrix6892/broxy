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
