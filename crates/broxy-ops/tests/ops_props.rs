use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::Instant;

use broxy_ops::{
    AntiSpinConfig, AntiSpinDetector, EqVerdict, FormatKind, HashVerdict, SpinObservation,
    SpinState, SpinVerdict, TxStore, compare_bytes, unified_diff, validate_syntax,
    verify_file_sha256, verify_sha256_bytes,
};
use broxy_vault::domain::salt::encode_lower_hex;
use proptest::prelude::*;
use sha2::{Digest, Sha256};

#[test]
fn detects_every_single_bit_flip_across_all_256_bits_of_sha256() {
    let payload = b"broxy deterministic coprocessor payload";
    let real_bytes: [u8; 32] = Sha256::digest(payload).into();
    let real_hex = encode_lower_hex(&real_bytes);

    let ok = verify_sha256_bytes(payload, &real_hex).expect("verify ok");
    assert!(ok.is_match());

    // Exhaustively flip every single bit 0..256 and prove 100% detection + exact bit position!
    for bit_idx in 0..256usize {
        let mut flipped = real_bytes;
        let byte_idx = bit_idx / 8;
        let bit_in_byte = 7 - (bit_idx % 8);
        flipped[byte_idx] ^= 1u8 << bit_in_byte;
        let flipped_hex = encode_lower_hex(&flipped);

        let verdict = verify_sha256_bytes(payload, &flipped_hex).expect("verify flipped");
        match verdict {
            HashVerdict::Mismatch {
                first_diff_bit,
                first_diff_hex_char,
                ..
            } => {
                assert_eq!(first_diff_bit, bit_idx, "wrong bit position");
                assert_eq!(first_diff_hex_char, bit_idx / 4, "wrong hex char position");
            }
            HashVerdict::Match { .. } => panic!("MISSED 1-bit flip at bit {bit_idx}!"),
        }
    }
}

#[test]
fn validates_json_yaml_toml_and_sql() {
    assert!(validate_syntax(FormatKind::Json, r#"{"a": [1, 2, true]}"#).is_valid());
    assert!(!validate_syntax(FormatKind::Json, r#"{"a": [1, 2,]}"#).is_valid());

    assert!(
        validate_syntax(FormatKind::Yaml, "key: value\nitems:\n  - one\n  - two\n").is_valid(),
        "yaml valid mapping rejected"
    );
    assert!(!validate_syntax(FormatKind::Yaml, "key: [unclosed\n  bad: : :").is_valid());

    assert!(validate_syntax(FormatKind::Toml, "[modules]\nvault = true\n").is_valid());
    assert!(!validate_syntax(FormatKind::Toml, "[modules\nvault =").is_valid());

    assert!(
        validate_syntax(
            FormatKind::Sql,
            "SELECT id, name FROM users WHERE active = 1;"
        )
        .is_valid(),
        "sql valid select rejected"
    );
    assert!(validate_syntax(FormatKind::Sql, "INSERT INTO logs (msg) VALUES ('ok''s');").is_valid());
    assert!(validate_syntax(FormatKind::Sql, "CREATE TABLE users (id INT PRIMARY KEY);").is_valid());
    assert!(validate_syntax(FormatKind::Sql, "ALTER TABLE users ADD COLUMN age INT;").is_valid());
    assert!(validate_syntax(FormatKind::Sql, "ALTER MATERIALIZED VIEW mv_stats RENAME TO mv_new;").is_valid());
    assert!(validate_syntax(FormatKind::Sql, "DROP TABLE IF EXISTS tmp_users;").is_valid());
    assert!(validate_syntax(FormatKind::Sql, "DROP MATERIALIZED VIEW IF EXISTS mv_stats;").is_valid());
    assert!(validate_syntax(FormatKind::Sql, "WITH cte AS (SELECT 1) SELECT * FROM cte;").is_valid());
    assert!(validate_syntax(FormatKind::Sql, "WITH RECURSIVE t(n) AS (SELECT 1) SELECT * FROM t;").is_valid());
    assert!(!validate_syntax(FormatKind::Sql, "CREATE").is_valid());
    assert!(!validate_syntax(FormatKind::Sql, "DROP").is_valid());
    assert!(!validate_syntax(FormatKind::Sql, "DROP foo bar").is_valid());
    assert!(!validate_syntax(FormatKind::Sql, "DROP TABLE IF EXISTS").is_valid());
    assert!(!validate_syntax(FormatKind::Sql, "DROP MATERIALIZED TABLE sample;").is_valid());
    assert!(!validate_syntax(FormatKind::Sql, "ALTER TABLE").is_valid());
    assert!(!validate_syntax(FormatKind::Sql, "ALTER foo bar baz").is_valid());
    assert!(!validate_syntax(FormatKind::Sql, "ALTER MATERIALIZED TABLE sample ADD COLUMN x INT;").is_valid());
    assert!(!validate_syntax(FormatKind::Sql, "WITH cte AS (SELECT 1)").is_valid());
    assert!(!validate_syntax(FormatKind::Sql, "WITH x AS SELECT").is_valid());
    assert!(!validate_syntax(FormatKind::Sql, "WITH x AS () SELECT 1").is_valid());
    assert!(!validate_syntax(FormatKind::Sql, "WITH sample AS (BEGIN) SELECT 1;").is_valid());
    assert!(!validate_syntax(FormatKind::Sql, "WITH x AS (SELECT 1) SELECT FROM x").is_valid());
    assert!(!validate_syntax(FormatKind::Sql, "SELECT FROM users").is_valid());
    assert!(!validate_syntax(FormatKind::Sql, "SELECT id, FROM users WHERE (a = 1").is_valid());
    assert!(!validate_syntax(FormatKind::Sql, "SELECT 'unclosed string").is_valid());
    assert!(!validate_syntax(FormatKind::Sql, "DELETE users WHERE id = 1").is_valid());
}

#[test]
fn unified_diff_reports_exact_additions_removals_and_trailing_newline_changes() {
    let old = "line1\nline2\nline3\n";
    let new = "line1\nline2_modified\nline3\nline4\n";
    let report = unified_diff(old, new, "a.txt", "b.txt");
    assert!(!report.identical);
    assert_eq!(report.removed_lines, 1);
    assert_eq!(report.added_lines, 2);
    assert!(report.unified.contains("-line2"));
    assert!(report.unified.contains("+line2_modified"));
    assert!(report.unified.contains("+line4"));
    assert!(unified_diff(old, old, "a", "a").identical);

    // Trailing newline differences MUST emit a real diff!
    let nl_diff = unified_diff("a", "a\n", "no_nl", "with_nl");
    assert!(!nl_diff.identical);
    assert_eq!(nl_diff.removed_lines, 1);
    assert_eq!(nl_diff.added_lines, 1);
    assert!(nl_diff.unified.contains("\\ No newline at end of file"));
}

#[test]
fn anti_spin_fsm_warns_trips_and_resets_on_success() {
    let mut det = AntiSpinDetector::new(AntiSpinConfig { trip_threshold: 3 });
    assert_eq!(det.state(), SpinState::Healthy);

    let fail1 = SpinObservation {
        command: "cargo test".to_string(),
        exit_code: 101,
        stderr_sample: "error[E0308]: mismatched types at line 42".to_string(),
    };
    let fail2 = SpinObservation {
        command: "cargo   test".to_string(),
        exit_code: 101,
        stderr_sample: "error[E0308]: mismatched types at line 99".to_string(),
    };
    assert_eq!(det.observe(&fail1), SpinVerdict::Continue);
    assert!(matches!(det.observe(&fail2), SpinVerdict::Warn { count: 2, .. }));
    assert!(matches!(det.observe(&fail1), SpinVerdict::BreakLoop { count: 3, .. }));
    assert_eq!(det.state(), SpinState::Tripped { count: 3 });

    // Recovery resets cleanly
    let ok = SpinObservation {
        command: "cargo test".to_string(),
        exit_code: 0,
        stderr_sample: String::new(),
    };
    assert_eq!(det.observe(&ok), SpinVerdict::Continue);
    assert_eq!(det.state(), SpinState::Healthy);
}

#[test]
fn transactional_snapshot_and_rollback_preserves_bytes_and_mode_under_20ms() {
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("broxy_tx_test_{pid}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");

    let target = dir.join("script.sh");
    let original_bytes = b"#!/bin/sh\necho original_v1\n";
    fs::write(&target, original_bytes).expect("write");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o751)).expect("chmod");

    let store = TxStore::new(dir.join(".broxy_tx"));

    let t_snap = Instant::now();
    let snap = store.snapshot(&target).expect("snapshot");
    let snap_ms = t_snap.elapsed().as_secs_f64() * 1000.0;
    assert!(verify_file_sha256(&target, &snap.sha256).expect("verify").is_match());

    // Simulate external file corruption + permission damage (excluded from Broxy latency timing)
    fs::write(&target, b"CORRUPTED").expect("mutate");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).expect("chmod corrupt");

    let t_roll = Instant::now();
    let rolled = store.rollback_latest().expect("rollback");
    let roll_ms = t_roll.elapsed().as_secs_f64() * 1000.0;
    let elapsed_ms = snap_ms + roll_ms;

    assert!(!rolled.deleted_new_file);
    assert_eq!(fs::read(&target).expect("read back"), original_bytes);
    let mode = fs::metadata(&target).expect("meta").permissions().mode() & 0o7777;
    assert_eq!(mode, 0o751, "Unix permissions not preserved!");
    assert!(
        elapsed_ms < 20.0,
        "snapshot + rollback took {elapsed_ms:.3} ms (budget < 20 ms)"
    );

    // Verify rollback rejects corrupted blob WITHOUT overwriting target
    let target2 = dir.join("protected.txt");
    fs::write(&target2, b"good_v1").expect("write v1");
    let snap2 = store.snapshot(&target2).expect("snap v1");
    fs::write(&target2, b"good_v2").expect("write v2");
    // Flip 1 byte in stored snapshot blob
    let blob_path = dir.join(".broxy_tx").join(&snap2.blob_name);
    let mut corrupted = fs::read(&blob_path).expect("read blob");
    corrupted[0] ^= 0x01;
    fs::write(&blob_path, &corrupted).expect("corrupt blob");
    let err = store.rollback_id(&snap2.tx_id);
    assert!(matches!(err, Err(broxy_ops::OpsError::CorruptSnapshot { .. })));
    assert_eq!(fs::read(&target2).expect("still v2"), b"good_v2");

    // Also test rollback of a file that did NOT exist prior to snapshot
    let created_later = dir.join("new_file.txt");
    let snap_new = store.snapshot(&created_later).expect("snap missing");
    assert!(!snap_new.existed);
    fs::write(&created_later, b"accidental").expect("create");
    let rolled_new = store.rollback_id(&snap_new.tx_id).expect("rollback missing");
    assert!(rolled_new.deleted_new_file);
    assert!(!created_later.exists());

    let _ = fs::remove_dir_all(&dir);
}

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES").map_or(default, |value| {
        default.max(value.parse().expect("BROXY_GATE_CASES must be a u32"))
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(ProptestConfig::default().cases)))]
    #[test]
    fn prop_compare_bytes_detects_single_bit_mutation(
        data in proptest::collection::vec(any::<u8>(), 1..256),
        idx_raw in 0usize..256,
        bit in 0u8..8,
    ) {
        let idx = idx_raw % data.len();
        let mut mutated = data.clone();
        mutated[idx] ^= 1u8 << bit;
        prop_assert!(compare_bytes(&data, &data).is_equal());
        let verdict = compare_bytes(&data, &mutated);
        match verdict {
            EqVerdict::Different { first_diff_byte, .. } => {
                prop_assert_eq!(first_diff_byte, idx);
            }
            EqVerdict::Equal { .. } => prop_assert!(false, "missed mutation"),
        }
    }
}

#[test]
fn failed_rollback_rename_cleans_up_its_temporary_file() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("broxy_rename_failure_{}", std::process::id()));
    fs::create_dir(&dir)?;
    let _cleanup = std::mem::DropGuard::new(dir.as_path(), |path| {
        let _removed = fs::remove_dir_all(path);
    });
    let target = dir.join("original");
    fs::write(&target, b"original")?;
    let store = TxStore::new(dir.join("snapshots"));
    let record = store.snapshot(&target)?;
    fs::remove_file(&target)?;
    fs::create_dir(&target)?;

    assert!(matches!(store.rollback_id(&record.tx_id), Err(broxy_ops::OpsError::Io { .. })));
    assert!(target.is_dir());
    assert_eq!(fs::read_dir(&dir)?.count(), 2);
    Ok(())
}
