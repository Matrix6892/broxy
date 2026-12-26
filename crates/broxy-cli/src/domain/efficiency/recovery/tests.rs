use std::collections::BTreeMap;

use super::*;

#[test]
fn classify_skips_pre_spawn_and_normal_runs_and_partitions_post_spawn_triggers() {
    assert_eq!(
        classify_recovery_observation(
            Child::NotStarted,
            Stage::Policy,
            Delivery::Complete,
            RecoveryArtifact::None,
            RecoveryWrite::NotAttempted,
        ),
        RecoveryObservation::NotApplicable
    );
    assert_eq!(
        classify_recovery_observation(
            Child::SpawnFailed,
            Stage::Spawn,
            Delivery::Complete,
            RecoveryArtifact::None,
            RecoveryWrite::NotAttempted,
        ),
        RecoveryObservation::NotApplicable
    );
    assert_eq!(
        classify_recovery_observation(
            Child::ExitZero,
            Stage::Ok,
            Delivery::Complete,
            RecoveryArtifact::LogRef,
            RecoveryWrite::NotAttempted,
        ),
        RecoveryObservation::NotApplicable
    );
    assert_eq!(
        classify_recovery_observation(
            Child::ExitZero,
            Stage::Redaction,
            Delivery::Complete,
            RecoveryArtifact::SafeSummary,
            RecoveryWrite::Written,
        ),
        RecoveryObservation::Recorded {
            trigger: RecoveryTrigger::ProcessingRefusal,
            artifact: RecoveryArtifact::SafeSummary,
            write: RecoveryWrite::Written,
        }
    );
    assert_eq!(
        classify_recovery_observation(
            Child::ExitZero,
            Stage::Ok,
            Delivery::ReaderClosed,
            RecoveryArtifact::LogRef,
            RecoveryWrite::ReaderClosed,
        ),
        RecoveryObservation::Recorded {
            trigger: RecoveryTrigger::DeliveryLoss,
            artifact: RecoveryArtifact::LogRef,
            write: RecoveryWrite::ReaderClosed,
        }
    );
    assert_eq!(
        classify_recovery_observation(
            Child::ExitNonzero,
            Stage::InvalidUtf8,
            Delivery::WriteFault,
            RecoveryArtifact::SafeSummary,
            RecoveryWrite::WriteFault,
        ),
        RecoveryObservation::Recorded {
            trigger: RecoveryTrigger::Both,
            artifact: RecoveryArtifact::SafeSummary,
            write: RecoveryWrite::WriteFault,
        }
    );
}

#[test]
fn thirty_saturated_recovery_days_fit_store_bounds_and_reject_duplicate_keys()
-> Result<(), Box<dyn std::error::Error>> {
    let mut full = RecoveryDay {
        events: u64::MAX,
        child_zero_events: u64::MAX,
        ..RecoveryDay::default()
    };
    for trig in [
        RecoveryTrigger::ProcessingRefusal,
        RecoveryTrigger::DeliveryLoss,
        RecoveryTrigger::Both,
    ] {
        full.by_trigger.insert(trig, u64::MAX);
    }
    for art in [
        RecoveryArtifact::None,
        RecoveryArtifact::SafeSummary,
        RecoveryArtifact::LogRef,
        RecoveryArtifact::PartialStream,
    ] {
        for write in [
            RecoveryWrite::NotAttempted,
            RecoveryWrite::SuppressedNonAgent,
            RecoveryWrite::Written,
            RecoveryWrite::ReaderClosed,
            RecoveryWrite::WriteFault,
        ] {
            full.by_artifact_write
                .entry(art)
                .or_default()
                .insert(write, u64::MAX);
            full.child_zero_by_artifact_write
                .entry(art)
                .or_default()
                .insert(write, u64::MAX);
        }
    }
    let single = serde_json::to_vec(&BTreeMap::from([(100u64, &full)]))?;
    assert!(single.len() <= 4 * 1024, "single day size {}", single.len());
    let month: BTreeMap<u64, &RecoveryDay> = (0..30).map(|age| (100 - age, &full)).collect();
    let packed = serde_json::to_vec(&month)?;
    assert!(packed.len() <= 64 * 1024, "30-day size {}", packed.len());

    // Exact u128 overflow projects to None rather than silently saturating to u64::MAX.
    let rep = RecoveryDay::report(
        [(100u64, full.clone()), (99u64, full)].iter().map(|(d, r)| (d, r)),
        u128::from(u64::MAX) * 2,
        u128::from(u64::MAX) * 2,
        100,
        7,
    );
    assert_eq!(rep.status, RecoveryStatus::Complete);
    assert_eq!(rep.metrics.safe_summary_written, None);
    assert_eq!(rep.metrics.notice_written_total, None);
    assert_eq!(rep.scope_limit, RECOVERY_SCOPE_LIMIT);

    // Duplicate keys in by_artifact_write fail deserialization cleanly.
    let dup = r#"{"events":1,"child_zero_events":1,"by_trigger":{"delivery_loss":1},"by_artifact_write":{"log_ref":{"written":1,"written":2}},"child_zero_by_artifact_write":{}}"#;
    assert!(serde_json::from_str::<RecoveryDay>(dup).is_err());
    Ok(())
}
