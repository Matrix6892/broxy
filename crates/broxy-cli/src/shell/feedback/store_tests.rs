use super::*;
use std::{fs, os::unix::fs::PermissionsExt};

fn test_layout(active_limit: usize) -> StoreLayout {
    StoreLayout {
        prefix: "test-store",
        archive_limit: 4096,
        active_limit,
        invalid_text: ErrorText::InvalidFeedback,
        oversized_text: ErrorText::OversizedEfficiency,
        clock_text: ErrorText::EfficiencyClock,
    }
}

fn write_0600(path: &Path, body: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    fs::write(path, body)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[test]
fn committed_increment_survives_failed_archive_cleanup() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let layout = test_layout(4096);
    write_0600(&layout.archive_path(dir), br#"{"99":1,"100":7}"#)?;
    update_store::<u64, _>(
        dir,
        layout,
        100,
        WriteMode::Explicit,
        |v| *v += 1,
        |days| {
            if days.contains_key(&100) {
                encode_json(days)
            } else {
                Err(StorageError::io())
            }
        },
    )?;
    let raw = read_store_raw(dir, layout)?;
    let report: BTreeMap<u64, u64> = parse_store_window(raw, layout, 100)?;
    assert_eq!(report, BTreeMap::from([(99, 1), (100, 8)]));
    Ok(())
}

#[test]
fn failed_active_write_preserves_today_only_in_archive() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let layout_fail = test_layout(4);
    let archive = layout_fail.archive_path(dir);
    let initial = br#"{"99":1,"100":7}"#;
    write_0600(&archive, initial)?;

    let err = update_store::<u64, _>(
        dir,
        layout_fail,
        100,
        WriteMode::Explicit,
        |v| *v += 1,
        encode_json,
    );
    assert!(err.is_err());
    assert!(!layout_fail.active_path(dir).exists());
    assert_eq!(fs::read(&archive)?, initial);

    let layout_ok = test_layout(4096);
    update_store::<u64, _>(
        dir,
        layout_ok,
        100,
        WriteMode::Explicit,
        |v| *v += 1,
        encode_json,
    )?;
    let active_map: BTreeMap<u64, u64> =
        serde_json::from_slice(&fs::read(layout_ok.active_path(dir))?)?;
    let archive_map: BTreeMap<u64, u64> = serde_json::from_slice(&fs::read(&archive)?)?;
    assert_eq!(active_map, BTreeMap::from([(100, 8)]));
    assert_eq!(archive_map, BTreeMap::from([(99, 1)]));
    Ok(())
}

#[test]
fn failed_active_write_preserves_both_prior_active_and_archive_today()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let layout_fail = test_layout(4);
    write_0600(&layout_fail.active_path(dir), br#"{"99":2}"#)?;
    write_0600(&layout_fail.archive_path(dir), br#"{"98":1,"100":7}"#)?;

    let err = update_store::<u64, _>(
        dir,
        layout_fail,
        100,
        WriteMode::Explicit,
        |v| *v += 1,
        encode_json,
    );
    assert!(err.is_err());
    let archive_map: BTreeMap<u64, u64> =
        serde_json::from_slice(&fs::read(layout_fail.archive_path(dir))?)?;
    assert_eq!(archive_map.get(&98), Some(&1));
    assert_eq!(archive_map.get(&99), Some(&2));
    assert_eq!(archive_map.get(&100), Some(&7));
    Ok(())
}
