use std::fs::{self, File};
use std::io::{Read, Write};

use broxy_ops::TxStore;

// A store accepts at most 8 MiB of manifest JSON, including whitespace.
const LIMIT: usize = 8 * 1024 * 1024;

#[test]
fn oversized_valid_history_is_rejected_before_use() -> Result<(), Box<dyn std::error::Error>> {
    let root = super::fixture();
    let path = root.join("manifest.json");
    let mut f = File::create(&path)?;
    std::io::copy(
        &mut std::io::repeat(b' ').take(u64::try_from(LIMIT)?),
        &mut f,
    )?;
    f.write_all(br#"{"snapshots":[]}"#)?;
    let store = TxStore::new(root.to_path_buf());
    let err = store.list().expect_err("oversized history");
    assert!(err.to_string().contains("limit"), "{err}");
    assert!(store.snapshot(&root.join("absent")).is_err());
    Ok(())
}

#[test]
fn append_over_limit_leaves_previous_manifest_and_blobs_intact()
-> Result<(), Box<dyn std::error::Error>> {
    let root = super::fixture();
    let dir = root.join("store");
    let target = root.join("file");
    fs::create_dir(&dir)?;
    fs::write(&target, b"to snapshot")?;
    let path = dir.join("manifest.json");
    let meta = serde_json::json!({"snapshots": [{
        "tx_id":"", "existed":false, "mode":420, "sha256":"", "blob_name":"",
        "target_path":target, "created_at_ms":1
    }]});
    let mut meta = serde_json::to_vec(&meta)?;
    let field = br#""tx_id":""#;
    let at = meta
        .windows(field.len())
        .position(|w| w == field)
        .ok_or("tx_id field")?
        + field.len();
    meta.splice(at..at, std::iter::repeat_n(b'x', LIMIT - meta.len()));
    assert_eq!(meta.len(), LIMIT);
    fs::write(&path, &meta)?;
    let store = TxStore::new(dir.clone());
    assert_eq!(store.list()?.len(), 1);
    assert!(
        store
            .snapshot(&target)
            .expect_err("append over limit")
            .to_string()
            .contains("limit")
    );
    assert_eq!(fs::read(path)?, meta);
    // The old manifest and its lock are the only entries, including hidden ones.
    assert_eq!(fs::read_dir(dir)?.count(), 2);
    Ok(())
}
