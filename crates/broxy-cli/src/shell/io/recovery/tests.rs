use std::io;

use broxy_vault::{RefHandle, RefKind};

use super::*;

fn log_handle(hex: &str) -> RefHandle {
    RefHandle::build(RefKind::Log, hex, b"log").expect("valid synthetic log handle")
}

fn storage_fault() -> OutputError {
    OutputError::from_io(OutputStream::Stdout, io::Error::from_raw_os_error(28))
}

#[test]
fn unset_protection_never_defaults_to_ok_or_emits_log_ref() {
    let mut rec = RecoveryContext {
        child: Some(ChildState::ExitZero),
        ..RecoveryContext::default()
    };
    let fault = storage_fault();
    let msg = rec.format_fault(&fault, true);
    assert!(msg.contains("protection=unknown"), "{msg}");
    assert!(!msg.contains("protection=ok"), "{msg}");
    assert!(!msg.contains("log_ref="), "{msg}");

    let closed = rec
        .format_reader_closed(OutputStream::Stdout)
        .expect("child present");
    assert!(closed.contains("protection=unknown"), "{closed}");
    assert!(!closed.contains("protection=ok"), "{closed}");
    assert!(!closed.contains("log_ref="), "{closed}");

    // Finalizing an ok run explicitly transitions None -> Passed.
    rec.finalize_ok_protection();
    assert_eq!(rec.protection, Some(ProtectionState::Passed));
    assert!(rec.format_fault(&fault, true).contains("protection=ok"));
}

#[test]
fn presentation_state_owns_partial_omissions_and_trusted_log_ref() {
    let handle = log_handle("a1b2c3d4e5f60718");
    let mut rec = RecoveryContext {
        child: Some(ChildState::ExitZero),
        ..RecoveryContext::default()
    };
    rec.record_presentation(2, Some(handle.clone()));
    rec.finalize_ok_protection();
    assert_eq!(
        rec.protection,
        Some(ProtectionState::Partial { omitted_lines: 2 })
    );

    let fault = storage_fault();
    let msg = rec.format_fault(&fault, true);
    assert!(msg.contains("protection=partial"), "{msg}");
    assert!(msg.contains(&format!("log_ref={}", handle.as_str())), "{msg}");

    let closed = rec
        .format_reader_closed(OutputStream::Stdout)
        .expect("reader closed notice");
    assert!(closed.contains("protection=partial"), "{closed}");
    assert!(
        closed.contains(&format!("log_ref={}", handle.as_str())),
        "{closed}"
    );
}

#[test]
fn refusal_is_monotonic_and_clears_any_recovery_log_ref() {
    let handle = log_handle("fedcba9876543210");
    let mut rec = RecoveryContext {
        child: Some(ChildState::ExitZero),
        ..RecoveryContext::default()
    };
    rec.record_presentation(0, Some(handle));
    rec.protection = Some(ProtectionState::Refused {
        stage: Stage::Redaction,
        reason: FailureReason::MalformedJson,
    });

    // Even if a presentation callback arrived after refusal, protection stays Refused and log_ref stays cleared.
    rec.record_presentation(0, Some(log_handle("0123456789abcdef")));
    assert_eq!(
        rec.protection,
        Some(ProtectionState::Refused {
            stage: Stage::Redaction,
            reason: FailureReason::MalformedJson,
        })
    );
    let msg = rec.format_fault(&storage_fault(), true);
    assert!(msg.contains("protection=refused"), "{msg}");
    assert!(!msg.contains("log_ref="), "{msg}");
}

#[test]
fn finalize_err_clears_log_ref_and_marks_unset_child_refused() {
    let mut rec = RecoveryContext {
        child: Some(ChildState::SpawnFailed),
        ..RecoveryContext::default()
    };
    rec.record_presentation(0, Some(log_handle("1122334455667788")));
    rec.protection = None;
    rec.finalize_err_protection();
    assert_eq!(
        rec.protection,
        Some(ProtectionState::Refused {
            stage: Stage::Unknown,
            reason: FailureReason::Unknown,
        })
    );
    let msg = rec.format_fault(&storage_fault(), true);
    assert!(msg.contains("protection=refused"), "{msg}");
    assert!(!msg.contains("log_ref="), "{msg}");
}
