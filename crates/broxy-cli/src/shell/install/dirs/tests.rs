use super::plan_receipt_ancestor_cleanup;
use crate::shell::install::apply::remove_verified_in_dir;
use crate::shell::install::{InstalledFile, Outcome, Target};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;

struct RestoreModes(Vec<PathBuf>);
impl RestoreModes {
    fn new() -> Self {
        Self(Vec::new())
    }
    fn track(&mut self, path: PathBuf) {
        self.0.push(path);
    }
}
impl Drop for RestoreModes {
    fn drop(&mut self) {
        for path in self.0.iter().rev() {
            let _res = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
        }
    }
}

#[test]
fn live_preflight_catches_unreadable_parent_sync_before_receipt_unlink() -> Outcome {
    let tmp = tempfile::tempdir()?;
    let base = fs::canonicalize(tmp.path())?;
    let cfg = base.join(".config");
    let broxy = cfg.join("broxy");
    fs::create_dir_all(&broxy)?;
    let receipt = broxy.join("install-receipt.json");
    let body = b"{}";
    fs::write(&receipt, body)?;
    let expected = InstalledFile::observed(&fs::symlink_metadata(&receipt)?, body);
    let config_lock = File::open(&broxy)?;
    let recorded = BTreeSet::from([cfg.clone(), broxy.clone()]);

    let mut restore = RestoreModes::new();
    restore.track(cfg.clone());
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o300))?;
    let unreadable = File::open(&cfg).is_err();
    let live_plan = plan_receipt_ancestor_cleanup(&Target::Live, &receipt, &config_lock, &recorded);
    let receipt_still_present = receipt.is_file();
    drop(restore);
    if unreadable {
        assert!(live_plan.is_err());
        assert!(receipt_still_present);
    } else {
        assert!(live_plan.is_ok());
    }

    let cleanup = plan_receipt_ancestor_cleanup(&Target::Live, &receipt, &config_lock, &recorded)?;
    remove_verified_in_dir(&Target::Live, &receipt, &config_lock, &expected)?;
    cleanup.execute(&Target::Live, &recorded)?;
    assert!(!broxy.try_exists()? && !cfg.try_exists()?);
    Ok(())
}

#[test]
fn preserved_child_prevents_outer_ancestor_retry_even_under_readonly_parent() -> Outcome {
    let tmp = tempfile::tempdir()?;
    let base = fs::canonicalize(tmp.path())?;
    let home = base.join("home");
    let cfg = home.join(".config");
    let broxy = cfg.join("broxy");
    fs::create_dir_all(&broxy)?;
    let receipt = broxy.join("install-receipt.json");
    let body = b"{}";
    fs::write(&receipt, body)?;
    let expected = InstalledFile::observed(&fs::symlink_metadata(&receipt)?, body);
    fs::write(broxy.join("broxy.toml"), b"profile = 'dev'\n")?;
    let config_lock = File::open(&broxy)?;
    let recorded = BTreeSet::from([cfg.clone(), broxy.clone()]);

    let mut restore = RestoreModes::new();
    restore.track(home.clone());
    restore.track(cfg.clone());
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o300))?;
    fs::set_permissions(&home, fs::Permissions::from_mode(0o500))?;
    let cleanup = plan_receipt_ancestor_cleanup(&Target::Live, &receipt, &config_lock, &recorded)?;
    remove_verified_in_dir(&Target::Live, &receipt, &config_lock, &expected)?;
    cleanup.execute(&Target::Live, &recorded)?;
    drop(restore);
    assert!(!receipt.try_exists()?);
    assert!(broxy.join("broxy.toml").is_file());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn linux_ancestor_cleanup_stays_bound_to_parent_fd_after_rename_in_live_and_staged() -> Outcome {
    for live in [true, false] {
        let tmp = tempfile::tempdir()?;
        let base = fs::canonicalize(tmp.path())?;
        let target = if live {
            Target::Live
        } else {
            Target::new(Some(&base))?
        };
        let parent = base.join("parent");
        let moved = base.join("parent_moved");
        let decoy = base.join("decoy");
        let child = parent.join("broxy");
        fs::create_dir_all(&child)?;
        fs::create_dir_all(decoy.join("broxy"))?;
        let receipt = child.join("install-receipt.json");
        let body = b"{}";
        fs::write(&receipt, body)?;
        let expected = InstalledFile::observed(&fs::symlink_metadata(&receipt)?, body);
        let config_lock = File::open(&child)?;
        let logical_child = if live {
            child.clone()
        } else {
            PathBuf::from("/parent/broxy")
        };
        let recorded = BTreeSet::from([logical_child]);

        let mut restore = RestoreModes::new();
        if !live {
            restore.track(parent.clone());
            restore.track(moved.clone());
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o300))?;
        }
        let cleanup = plan_receipt_ancestor_cleanup(&target, &receipt, &config_lock, &recorded)?;
        fs::rename(&parent, &moved)?;
        fs::rename(&decoy, &parent)?;
        remove_verified_in_dir(&target, &receipt, &config_lock, &expected)?;
        cleanup.execute(&target, &recorded)?;
        drop(restore);
        assert!(!moved.join("broxy").try_exists()?, "original parent's child must be removed");
        assert!(parent.join("broxy").is_dir(), "swapped decoy directory must remain untouched");
    }
    Ok(())
}

#[test]
fn preflight_rejects_empty_ancestor_without_removing_it_and_unlink_rejects_missing_receipt()
-> Outcome {
    let tmp = tempfile::tempdir()?;
    let base = fs::canonicalize(tmp.path())?;
    let broxy = base.join("broxy");
    fs::create_dir_all(&broxy)?;
    let config_lock = File::open(&broxy)?;
    let missing_receipt = broxy.join("install-receipt.json");
    let recorded = BTreeSet::from([broxy.clone()]);
    assert!(
        plan_receipt_ancestor_cleanup(&Target::Live, &missing_receipt, &config_lock, &recorded)
            .is_err()
    );
    assert!(broxy.is_dir(), "empty directory must not be deleted by preflight probe");
    let expected = InstalledFile {
        digest: "0".repeat(64),
        mode: 0o600,
        uid: 0,
        device: None,
        inode: None,
    };
    assert!(remove_verified_in_dir(&Target::Live, &missing_receipt, &config_lock, &expected).is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn linux_ancestor_cleanup_preserves_replaced_child_directory_inode() -> Outcome {
    let tmp = tempfile::tempdir()?;
    let base = fs::canonicalize(tmp.path())?;
    let parent = base.join("parent");
    let child = parent.join("broxy");
    let moved_child = base.join("broxy_moved");
    let replacement = base.join("replacement_empty");
    fs::create_dir_all(&child)?;
    fs::create_dir_all(&replacement)?;
    let receipt = child.join("install-receipt.json");
    let body = b"{}";
    fs::write(&receipt, body)?;
    let expected = InstalledFile::observed(&fs::symlink_metadata(&receipt)?, body);
    let config_lock = File::open(&child)?;
    let recorded = BTreeSet::from([child.clone()]);

    let cleanup = plan_receipt_ancestor_cleanup(&Target::Live, &receipt, &config_lock, &recorded)?;
    remove_verified_in_dir(&Target::Live, &receipt, &config_lock, &expected)?;
    // Replace the planned child directory with a distinct empty directory before execution.
    fs::rename(&child, &moved_child)?;
    fs::rename(&replacement, &child)?;
    let replacement_ino = fs::symlink_metadata(&child)?.ino();
    cleanup.execute(&Target::Live, &recorded)?;
    assert!(child.is_dir(), "replacement directory at child name must be preserved");
    assert_eq!(fs::symlink_metadata(&child)?.ino(), replacement_ino);
    Ok(())
}

#[test]
fn remove_created_dirs_preserves_replaced_empty_directory_inode() -> Outcome {
    let tmp = tempfile::tempdir()?;
    let target = Target::new(Some(tmp.path()))?;
    let logical = PathBuf::from("/home/broxy/.config/broxy");
    let created = super::create_config_dir(&target, &logical, crate::shell::install::Level::User)?;
    let dir = target.path(&logical)?;
    let moved = tmp.path().join("moved_created");
    let replacement = tmp.path().join("replacement_empty");
    fs::create_dir(&replacement)?;
    fs::rename(&dir, &moved)?;
    fs::rename(&replacement, &dir)?;
    let replacement_ino = fs::symlink_metadata(&dir)?.ino();
    super::remove_created_dirs(&target, created)?;
    assert!(dir.is_dir(), "replacement directory must not be removed by rollback");
    assert_eq!(fs::symlink_metadata(&dir)?.ino(), replacement_ino);
    Ok(())
}
