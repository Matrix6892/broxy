use std::collections::BTreeMap;

use broxy_proxy::IpcTermination;

use super::*;
use crate::domain::{
    args,
    efficiency::{Call, Event, Flush, Labels, Streams},
};

fn build_day(events: &[(Child, Stage, Delivery)]) -> Day {
    let Ok(cmd) = args::parse(["run", "--", "printf", "x"].into_iter().map(Into::into)) else {
        return Day::default();
    };
    let mut day = Day::default();
    for &(child, stage, delivery) in events {
        if let Some(mut call) = Call::start(&cmd, Labels::parse("initial", "", "")) {
            call.child = child;
            call.stage = stage;
            if child == Child::ExitZero {
                call.terminated(IpcTermination::Success);
            }
            day.record(Event::Finished(
                call,
                delivery,
                Streams::default(),
                Flush::Ordinary,
            ));
        }
    }
    day
}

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
fn recovery_day_deserialization_rejects_empty_matrices_nesting_and_duplicates() {
    // 1) events=1 with empty matrices MUST fail deserialization.
    assert!(serde_json::from_str::<RecoveryDay>(r#"{"events":1}"#).is_err());
    assert!(
        serde_json::from_str::<RecoveryDay>(
            r#"{"events":1,"by_trigger":{"delivery_loss":1},"by_artifact_write":{}}"#
        )
        .is_err()
    );
    // 2) child_zero_events > events MUST fail.
    assert!(
        serde_json::from_str::<RecoveryDay>(
            r#"{"events":1,"child_zero_events":2,"by_trigger":{"delivery_loss":1},"by_artifact_write":{"log_ref":{"written":1}},"child_zero_by_artifact_write":{"log_ref":{"written":2}}}"#
        )
        .is_err()
    );
    // 3) child_zero cell exceeding total matrix cell MUST fail.
    assert!(
        serde_json::from_str::<RecoveryDay>(
            r#"{"events":1,"child_zero_events":1,"by_trigger":{"delivery_loss":1},"by_artifact_write":{"log_ref":{"written":1}},"child_zero_by_artifact_write":{"safe_summary":{"written":1}}}"#
        )
        .is_err()
    );
    // 4) Duplicate keys in by_artifact_write MUST fail.
    assert!(
        serde_json::from_str::<RecoveryDay>(
            r#"{"events":1,"child_zero_events":1,"by_trigger":{"delivery_loss":1},"by_artifact_write":{"log_ref":{"written":1,"written":2}},"child_zero_by_artifact_write":{"log_ref":{"written":1}}}"#
        )
        .is_err()
    );
    // 5) Valid balanced day deserializes cleanly.
    let valid = r#"{"events":1,"child_zero_events":1,"by_trigger":{"delivery_loss":1},"by_artifact_write":{"log_ref":{"written":1}},"child_zero_by_artifact_write":{"log_ref":{"written":1}}}"#;
    assert!(serde_json::from_str::<RecoveryDay>(valid).is_ok());
}

#[test]
fn per_shard_per_day_parity_blocks_cross_day_cross_shard_and_trigger_cancellation() {
    let mut rec_day = RecoveryDay::default();
    rec_day.observe(
        Child::ExitZero,
        RecoveryObservation::Recorded {
            trigger: RecoveryTrigger::DeliveryLoss,
            artifact: RecoveryArtifact::LogRef,
            write: RecoveryWrite::Written,
        },
    );
    let eff_delivery = build_day(&[(Child::ExitZero, Stage::Ok, Delivery::ReaderClosed)]);
    let eff_refusal = build_day(&[(Child::ExitZero, Stage::Redaction, Delivery::Complete)]);
    let empty_eff = History::new();
    let empty_rec = RecoveryHistory::new();

    // 1) Cross-day cancellation: Day 100 missing 1, Day 99 surplus 1 -> equal sums (1==1), MUST be Partial!
    let rep_days = RecoveryDay::report(
        [
            (
                &History::from([(100, build_day(&[(Child::ExitZero, Stage::Ok, Delivery::ReaderClosed)]))]),
                &RecoveryHistory::from([(99, rec_day.clone())]),
            ),
            (&empty_eff, &empty_rec),
        ],
        100,
        7,
    );
    assert_eq!(rep_days.status, RecoveryStatus::Partial);
    assert_eq!(rep_days.metrics.unattributed_events, 1);

    // 2) Cross-shard cancellation on same day: primary missing 1, overflow surplus 1 -> MUST be Partial!
    let rep_shards = RecoveryDay::report(
        [
            (&History::from([(100, eff_delivery)]), &empty_rec),
            (&empty_eff, &RecoveryHistory::from([(100, rec_day.clone())])),
        ],
        100,
        7,
    );
    assert_eq!(rep_shards.status, RecoveryStatus::Partial);
    assert_eq!(rep_shards.metrics.unattributed_events, 1);

    // 3) Trigger mismatch on same day: efficiency had 0 delivery failures (only Redaction refusal),
    //    recovery claims DeliveryLoss -> MUST be Partial!
    let rep_trig = RecoveryDay::report(
        [
            (&History::from([(100, eff_refusal)]), &RecoveryHistory::from([(100, rec_day)])),
            (&empty_eff, &empty_rec),
        ],
        100,
        7,
    );
    assert_eq!(rep_trig.status, RecoveryStatus::Partial);
}

#[test]
fn trigger_totals_must_agree_with_overlaps_in_the_legacy_day() {
    let both = (Child::ExitZero, Stage::Redaction, Delivery::ReaderClosed);
    let stage_only = (Child::NotApplicable, Stage::Ipc, Delivery::Complete);
    let delivery_only = (Child::NotApplicable, Stage::Ok, Delivery::WriteFault);
    let day = build_day(&[both]);
    let limits = day.recovery_denominator();
    assert!(limits.permits(RecoveryTrigger::Both, 1));
    assert!(!limits.permits(RecoveryTrigger::ProcessingRefusal, 1));
    assert!(!limits.permits(RecoveryTrigger::DeliveryLoss, 1));
    let split = build_day(&[stage_only, delivery_only]).recovery_denominator();
    assert!(!split.permits(RecoveryTrigger::Both, 1));
    assert!(split.permits(RecoveryTrigger::ProcessingRefusal, 1));
    assert!(split.permits(RecoveryTrigger::DeliveryLoss, 1));

    let mut observed = RecoveryDay::default();
    observed.observe(
        Child::ExitZero,
        RecoveryObservation::Recorded {
            trigger: RecoveryTrigger::ProcessingRefusal,
            artifact: RecoveryArtifact::None,
            write: RecoveryWrite::Written,
        },
    );
    let report = RecoveryDay::report(
        [
            (&History::from([(100, day)]), &RecoveryHistory::from([(100, observed)])),
            (&History::new(), &RecoveryHistory::new()),
        ],
        100,
        7,
    );
    assert_eq!(report.status, RecoveryStatus::Partial);
}

#[test]
fn thirty_saturated_valid_recovery_days_fit_store_bounds_and_overflow_projects_none()
-> Result<(), Box<dyn std::error::Error>> {
    // Construct a conservation-valid near-saturated day (20 cells x 922_337_203_685_477_580).
    let cell = u64::MAX / 20;
    let total = cell * 20;
    let mut full = RecoveryDay {
        events: total,
        child_zero_events: total,
        ..RecoveryDay::default()
    };
    let trig_share = total / 3;
    full.by_trigger
        .insert(RecoveryTrigger::ProcessingRefusal, trig_share);
    full.by_trigger
        .insert(RecoveryTrigger::DeliveryLoss, trig_share);
    full.by_trigger
        .insert(RecoveryTrigger::Both, total - trig_share * 2);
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
                .insert(write, cell);
            full.child_zero_by_artifact_write
                .entry(art)
                .or_default()
                .insert(write, cell);
        }
    }
    let single = serde_json::to_vec(&BTreeMap::from([(100u64, &full)]))?;
    assert!(single.len() <= 4 * 1024, "single day size {}", single.len());
    // Must round-trip through strict conservation-checking Deserialize!
    let _: RecoveryHistory = serde_json::from_slice(&single)?;
    let month: BTreeMap<u64, &RecoveryDay> = (0..30).map(|age| (100 - age, &full)).collect();
    let packed = serde_json::to_vec(&month)?;
    assert!(packed.len() <= 64 * 1024, "30-day size {}", packed.len());

    // Four written cells per day. Five days fit, six exceed u64::MAX.
    let empty_eff = History::new();
    let empty_rec = RecoveryHistory::new();
    let history: RecoveryHistory = serde_json::from_slice(&packed)?;
    let shards = [(&empty_eff, &history), (&empty_eff, &empty_rec)];
    let fits = RecoveryDay::report(shards, 100, 5);
    assert_eq!(fits.metrics.notice_written_total, Some(total));
    let rep = RecoveryDay::report(shards, 100, 6);
    assert_eq!(rep.metrics.notice_written_total, None);
    assert_eq!(rep.scope_limit, RECOVERY_SCOPE_LIMIT);
    Ok(())
}

#[test]
fn a_spawn_failure_cannot_cover_a_post_spawn_processing_refusal() {
    for (trigger, status) in [
        (RecoveryTrigger::ProcessingRefusal, RecoveryStatus::Partial),
        (RecoveryTrigger::DeliveryLoss, RecoveryStatus::Complete),
    ] {
        let day = build_day(&[
            (Child::SpawnFailed, Stage::Spawn, Delivery::Complete),
            (Child::ExitZero, Stage::Ok, Delivery::ReaderClosed),
        ]);
        let mut observed = RecoveryDay::default();
        observed.observe(
            Child::ExitZero,
            RecoveryObservation::Recorded {
                trigger,
                artifact: RecoveryArtifact::None,
                write: RecoveryWrite::Written,
            },
        );
        let report = RecoveryDay::report(
            [
                (&History::from([(100, day)]), &RecoveryHistory::from([(100, observed)])),
                (&History::new(), &RecoveryHistory::new()),
            ],
            100,
            7,
        );
        assert_eq!(report.status, status);
    }
}
