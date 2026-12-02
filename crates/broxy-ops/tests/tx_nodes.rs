use std::ffi::OsString;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use broxy_ops::{FsNodeState, TxStore};
use proptest::prelude::*;
use proptest::test_runner::RngSeed;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Image {
    Missing,
    File(Vec<u8>, u32),
    Link(OsString),
}

fn image(path: &Path) -> io::Result<Image> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_symlink() => Ok(Image::Link(fs::read_link(path)?.into_os_string())),
        Ok(m) if m.is_file() => Ok(Image::File(
            fs::read(path)?,
            m.permissions().mode() & 0o7777,
        )),
        Ok(_) => Err(io::Error::other("unexpected fixture entry")),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Image::Missing),
        Err(e) => Err(e),
    }
}

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let env_tmp = std::env::temp_dir();
        let base = if env_tmp.as_os_str().len() > 64 && Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            env_tmp
        };
        let id = broxy_vault::SessionId::mint()?;
        let root = base.join(&id.as_str()[..16]);
        fs::create_dir(&root)?;
        let f = Self(root);
        fs::write(f.0.join("outside"), b"external bytes")?;
        symlink("outside", f.0.join("chain"))?;
        symlink("entry", f.0.join("cycle"))?;
        Ok(f)
    }

    fn entry(&self) -> PathBuf {
        self.0.join("entry")
    }
    fn store(&self) -> TxStore {
        TxStore::new(self.0.join("store"))
    }

    fn replace(&self, value: &Image) -> io::Result<()> {
        let path = self.entry();
        match fs::remove_file(&path) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            Err(_) | Ok(()) => (),
        }
        match value {
            Image::Missing => Ok(()),
            Image::File(bytes, mode) => {
                fs::write(&path, bytes)?;
                fs::set_permissions(path, fs::Permissions::from_mode(*mode))
            }
            Image::Link(link) => symlink(link, path),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("clean fixture");
    }
}

#[derive(Debug, Clone)]
enum Change {
    Remove,
    File(Vec<u8>, u32),
    Link(usize),
    Chmod(u32),
    Edit(Vec<u8>),
}

fn changes() -> impl Strategy<Value = Change> {
    let mode = prop::sample::select(vec![0o444, 0o600, 0o644, 0o755]);
    let bytes = prop::collection::vec(any::<u8>(), 0..64);
    prop_oneof![
        Just(Change::Remove),
        (bytes.clone(), mode.clone()).prop_map(|(b, m)| Change::File(b, m)),
        (0..6usize).prop_map(Change::Link),
        mode.prop_map(Change::Chmod),
        bytes.prop_map(Change::Edit),
    ]
}

fn apply(f: &Fixture, change: Change) -> io::Result<()> {
    match change {
        Change::Remove => f.replace(&Image::Missing),
        Change::File(b, m) => f.replace(&Image::File(b, m)),
        Change::Link(index) => {
            let names = [
                "outside".into(),
                f.0.join("outside").into_os_string(),
                "missing".into(),
                "chain".into(),
                "cycle".into(),
                ".//outside".into(),
            ];
            f.replace(&Image::Link(names[index].clone()))
        }
        Change::Chmod(m) => {
            if let Image::File(_, _) = image(&f.entry())? {
                fs::set_permissions(f.entry(), fs::Permissions::from_mode(m))?;
            }
            Ok(())
        }
        Change::Edit(bytes) => {
            if let Image::File(_, mode) = image(&f.entry())? {
                fs::set_permissions(f.entry(), fs::Permissions::from_mode(mode | 0o200))?;
                fs::write(f.entry(), bytes)?;
            }
            Ok(())
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, rng_seed: RngSeed::Fixed(0xf11e), ..ProptestConfig::default() })]
    #[test]
    fn rollback_restores_directory_entry(initial in changes(), history in prop::collection::vec(changes(), 0..14)) {
        let f = Fixture::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let untouched = image(&f.0.join("outside"))?;
        apply(&f, initial)?;
        let before = image(&f.entry())?;
        let snap = f.store().snapshot(&f.entry())?;
        for change in history { apply(&f, change)?; }
        let removed = before == Image::Missing && image(&f.entry())? != Image::Missing;
        let result = f.store().rollback_id(&snap.tx_id)?;
        prop_assert_eq!(result.deleted_new_file, removed);
        prop_assert_eq!(result.node_state(), &snap.node_state());
        prop_assert_eq!(image(&f.entry())?, before);
        prop_assert_eq!(image(&f.0.join("outside"))?, untouched);
        prop_assert_eq!(fs::read_link(f.0.join("chain"))?, Path::new("outside"));
        prop_assert_eq!(fs::read_link(f.0.join("cycle"))?, Path::new("entry"));
    }
}

#[test]
fn restores_link_entry_and_preserves_independently_edited_referent()
-> Result<(), Box<dyn std::error::Error>> {
    let f = Fixture::new()?;
    symlink("outside", f.entry())?;
    let snap = f.store().snapshot(&f.entry()).map_err(|e| match e {
        broxy_ops::OpsError::Io { path, message } => format!(
            "link snapshot failed ({}): {message}",
            Path::new(&path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&path)
        ),
        other => format!("link snapshot failed: {other}"),
    })?;
    fs::write(f.entry(), b"new referent")?;
    let rolled = f
        .store()
        .rollback_id(&snap.tx_id)
        .map_err(|e| format!("link rollback failed: {e}"))?;
    assert_eq!(
        rolled.node_state(),
        &FsNodeState::Symlink {
            target: "outside".into()
        }
    );
    assert_eq!(fs::read_link(f.entry())?, Path::new("outside"));
    assert_eq!(fs::read(f.0.join("outside"))?, b"new referent");
    Ok(())
}

#[test]
fn removes_a_new_dangling_link_exactly_once() -> Result<(), Box<dyn std::error::Error>> {
    let f = Fixture::new()?;
    f.store().snapshot(&f.entry())?;
    symlink("missing", f.entry())?;
    assert!(f.store().rollback_latest()?.deleted_new_file);
    assert_eq!(image(&f.entry())?, Image::Missing);
    assert!(!f.store().rollback_latest()?.deleted_new_file);
    Ok(())
}

#[test]
fn manifest_round_trips_native_path_bytes() -> Result<(), Box<dyn std::error::Error>> {
    let f = Fixture::new()?;
    let path = f.0.join(OsString::from_vec(vec![0xff]));
    let link = PathBuf::from(OsString::from_vec(vec![0xfe]));
    symlink(&link, &path)?;
    f.store().snapshot(&path)?;
    fs::remove_file(&path)?;
    let rolled = f.store().rollback_latest()?;
    assert_eq!(rolled.target_path, path);
    assert_eq!(fs::read_link(path)?, link);
    Ok(())
}

#[test]
fn directory_and_socket_fail_closed_for_every_saved_state() -> Result<(), Box<dyn std::error::Error>>
{
    let f = Fixture::new()?;
    for original in [
        Image::Missing,
        Image::File(b"saved".into(), 0o600),
        Image::Link("outside".into()),
    ] {
        f.replace(&original)?;
        let snap = f.store().snapshot(&f.entry())?;
        f.replace(&Image::Missing)?;
        fs::create_dir(f.entry())?;
        assert!(f.store().snapshot(&f.entry()).is_err());
        assert!(f.store().rollback_id(&snap.tx_id).is_err());
        fs::remove_dir(f.entry())?;
        let listener = UnixListener::bind(f.entry())?;
        assert!(f.store().snapshot(&f.entry()).is_err());
        assert!(f.store().rollback_id(&snap.tx_id).is_err());
        drop(listener);
    }
    Ok(())
}

#[test]
fn old_manifest_without_node_fields_restores_bytes_and_absence()
-> Result<(), Box<dyn std::error::Error>> {
    let f = Fixture::new()?;
    let root = f.0.join("store");
    fs::create_dir(&root)?;
    fs::write(root.join("old.blob"), b"old")?;
    let digest = broxy_ops::domain::compare::sha256_hex(b"old");
    let records = serde_json::json!({"snapshots": [
        {"tx_id":"old", "target_path":f.entry(), "existed":true, "mode":0o100755,
         "sha256":digest, "blob_name":"old.blob", "created_at_ms":1},
        {"tx_id":"absent", "target_path":f.entry(), "existed":false, "mode":0o644,
         "sha256":"", "blob_name":"", "created_at_ms":2}
    ]});
    fs::write(root.join("manifest.json"), serde_json::to_vec(&records)?)?;
    f.store().rollback_id("old")?;
    assert_eq!(image(&f.entry())?, Image::File(b"old".into(), 0o755));
    assert!(f.store().rollback_latest()?.deleted_new_file);
    Ok(())
}

#[test]
fn store_rejects_its_own_history_including_legacy_records() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = Fixture::new()?;
    let store = fixture.store();
    let snapshot = store.snapshot(&fixture.entry())?;
    let manifest = fixture.0.join("store/manifest.json");
    let original = fs::read(&manifest)?;
    symlink(fixture.0.join("store"), fixture.0.join("alias"))?;
    for target in [&manifest, &fixture.0.join("alias/absent")] {
        assert!(store.snapshot(target).is_err());
        assert_eq!(fs::read(&manifest)?, original);
    }
    let mut legacy: serde_json::Value = serde_json::from_slice(&original)?;
    legacy["snapshots"][0]["target_path"] = serde_json::json!(manifest);
    let bytes = serde_json::to_vec(&legacy)?;
    fs::write(&manifest, &bytes)?;
    assert!(store.rollback_id(&snapshot.tx_id).is_err());
    assert_eq!(fs::read(&manifest)?, bytes);
    // Missing parent followed by `..` into the store must be rejected on both snapshot and restore.
    let traversal = fixture.0.join("missing/../store/manifest.json");
    assert!(store.snapshot(&traversal).is_err());
    legacy["snapshots"][0]["target_path"] = serde_json::json!(&traversal);
    fs::write(&manifest, serde_json::to_vec(&legacy)?)?;
    assert!(store.rollback_id(&snapshot.tx_id).is_err());
    // Dangling intermediate symlink pointing inside the store must be rejected on snapshot and restore.
    let dangling_parent = fixture.0.join("dangling_into_store");
    symlink(fixture.0.join("store/nonexistent_sub"), &dangling_parent)?;
    for via_dangling in [
        dangling_parent.join("file.txt"),
        dangling_parent.join("deep/file.txt"),
    ] {
        assert!(store.snapshot(&via_dangling).is_err());
        legacy["snapshots"][0]["target_path"] = serde_json::json!(&via_dangling);
        fs::write(&manifest, serde_json::to_vec(&legacy)?)?;
        assert!(store.rollback_id(&snapshot.tx_id).is_err());
    }
    // External symlink pointing at the store's manifest is an external link entry and remains operable,
    // whether addressed directly or through a normalized store/.. parent path.
    let ext_link = fixture.0.join("ext_link");
    symlink(&manifest, &ext_link)?;
    for path in [&ext_link, &fixture.0.join("store/../ext_link")] {
        let link_snap = store.snapshot(path)?;
        fs::remove_file(&ext_link)?;
        fs::write(&ext_link, b"replaced")?;
        store.rollback_id(&link_snap.tx_id)?;
        assert_eq!(fs::read_link(&ext_link)?, manifest);
    }
    // Restoring an external path spelled through store/missing_inside/../.. must not create directories inside store.
    assert!(
        store
            .snapshot(&fixture.0.join("store/missing_inside/../restored_dir/file.txt"))
            .is_err()
    );
    let via_store_missing = fixture.0.join("store/missing_inside/../../restored_dir/file.txt");
    fs::create_dir_all(fixture.0.join("restored_dir"))?;
    fs::write(fixture.0.join("restored_dir/file.txt"), b"original")?;
    let snap_ext = store.snapshot(&via_store_missing)?;
    fs::remove_dir_all(fixture.0.join("restored_dir"))?;
    store.rollback_id(&snap_ext.tx_id)?;
    assert_eq!(fs::read(fixture.0.join("restored_dir/file.txt"))?, b"original");
    assert!(!fixture.0.join("store/missing_inside").try_exists()?);
    // If a recorded intermediate directory becomes a regular file, rollback must fail with ENOTDIR
    // rather than collapsing `..` and overwriting a later edit at the sibling path.
    let mid = fixture.0.join("was_dir");
    fs::create_dir(&mid)?;
    let sibling = fixture.0.join("sibling.txt");
    fs::write(&sibling, b"v1")?;
    let via_mid = mid.join("../sibling.txt");
    let mid_snap = store.snapshot(&via_mid)?;
    fs::remove_dir(&mid)?;
    fs::write(&mid, b"regular-file")?;
    fs::write(&sibling, b"v2-later-edit")?;
    assert!(store.rollback_id(&mid_snap.tx_id).is_err());
    assert_eq!(fs::read(&sibling)?, b"v2-later-edit");
    Ok(())
}
