use super::*;
use std::os::unix::fs::PermissionsExt;

fn journal_in(dir: &Path) -> Outcome<Journal> {
    Ok(Journal {
        path: dir.join(RECEIPT),
        lock: File::open(dir)?,
    })
}

#[test]
fn uninstall_recovers_on_both_sides_of_file_publication() -> Outcome {
    for published in [false, true] {
        let root = tempfile::tempdir()?;
        let target = Target::new(Some(root.path()))?;
        let config = Path::new("/etc/broxy");
        let dir = target.path(config)?;
        fs::create_dir_all(&dir)?;
        let journal = journal_in(&dir)?;
        let file = config.join("env.sh");
        let bytes = b"fixture";
        let plan = Layout {
            level: Level::User,
            config: config.into(),
            ca: config.join("ca"),
            files: vec![],
            trust: None,
        };
        let mut receipt = Receipt { ca: plan.ca.clone(), ..Default::default() };
        let mut temp = target.prepare_publication(&journal, &mut receipt, &file, bytes, 0o600)?;
        let disk = read_receipt(&journal.path)?.ok_or("missing receipt")?;
        assert_eq!(disk.phase, Phase::Pending);
        assert_eq!(disk.files.get(&file).ok_or("missing recorded file")?.digest, sha256_hex(bytes));
        assert!(!target.path(&file)?.try_exists()?);
        if published {
            target.commit(temp, &target.path(&file)?, bytes, 0o600, None)?;
        } else {
            temp.write_partial(b"partial staging bytes")?;
        }
        uninstall(&target, &plan, &journal, disk)?;
        assert!(dir.read_dir()?.next().is_none());
    }
    Ok(())
}

#[test]
fn v01_receipts_remain_readable_and_competing_publishers_keep_their_file() -> Outcome {
    for (old, expected) in [(false, Phase::Pending), (true, Phase::Complete)] {
        let wire = serde_json::json!({"files": {}, "directories": [], "ca": "/ca",
            "account": false, "activation":"Files", "complete": old});
        let receipt: Receipt = serde_json::from_value(wire)?;
        assert_eq!(receipt.phase, expected);
        assert_eq!(
            serde_json::to_value(receipt)?
                .get("complete")
                .and_then(serde_json::Value::as_bool),
            Some(old),
            "serialized receipt complete flag must match phase"
        );
    }
    let tmp = tempfile::tempdir()?;
    let target = Target::new(Some(tmp.path()))?;
    let journal = journal_in(tmp.path())?;
    let file = Path::new("/competing");
    let mut receipt = Receipt::default();
    let staged = target.prepare_publication(&journal, &mut receipt, file, b"same bytes", 0o600)?;
    let dest = target.path(file)?;
    fs::write(&dest, b"same bytes")?;
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o600))?;
    assert!(target.commit(staged, &dest, b"same bytes", 0o600, None).is_err());
    assert!(verify(&target, &receipt).is_err());
    let removable = verify_for_uninstall(&target, &receipt)
        .map_err(|e| format!("verify_for_uninstall failed: {e}"))?;
    assert!(!removable.contains_key(file), "competing publisher file must never be scheduled for deletion");
    assert_eq!(fs::read(target.path(file)?)?, b"same bytes");
    Ok(())
}

#[test]
fn verify_rejects_incomplete_or_staged_receipt() -> Outcome {
    let tmp = tempfile::tempdir()?;
    let target = Target::new(Some(tmp.path()))?;
    let mut receipt = Receipt {
        phase: Phase::Applied,
        ..Default::default()
    };
    assert!(verify(&target, &receipt).is_err(), "applied phase must fail verify");
    receipt.phase = Phase::Complete;
    receipt.ca_stage = Some(Scratch::reserved(
        PathBuf::from("/ca-stage"),
        0,
        ScratchKind::CaDir,
    ));
    assert!(verify(&target, &receipt).is_err(), "ca_stage present must fail verify");
    receipt.ca_stage = None;
    receipt.pending = Some(Publication {
        file: PathBuf::from("/env.sh"),
        scratch: Scratch::reserved(PathBuf::from("/stage"), 0, ScratchKind::File),
    });
    assert!(verify(&target, &receipt).is_err(), "pending publication must fail verify");
    receipt.pending = None;
    verify(&target, &receipt)
}

#[test]
fn uninstall_recovers_read_only_reservation_and_preserves_foreign_pending() -> Outcome {
    let tmp = tempfile::tempdir()?;
    let target = Target::new(Some(tmp.path()))?;
    let logical = Path::new("/.broxy-install-stage-test");
    let stage = target.path(logical)?;
    let uid = crate::shell::effective_uid()?;
    let scratch: Scratch = serde_json::from_value(serde_json::json!({"path":logical,"uid":uid}))?;
    fs::write(&stage, [])?;
    fs::set_permissions(&stage, fs::Permissions::from_mode(0o400))?;
    scratch.cleanup(&target, ScratchKind::File)?;
    assert!(!stage.try_exists()?);
    fs::create_dir(&stage)?;
    scratch.cleanup(&target, ScratchKind::File)?;
    assert!(stage.is_dir());
    fs::write(stage.join(KEY), b"existing key")?;
    fs::write(stage.join("foreign"), b"foreign")?;
    scratch.cleanup(&target, ScratchKind::CaDir)?;
    assert_eq!(fs::read(stage.join(KEY))?, b"existing key");
    let pending = tmp.path().join(RECEIPT_PENDING);
    fs::write(&pending, b"other program")?;
    target.cleanup_pending_receipt(tmp.path(), None)?;
    let journal = journal_in(tmp.path())?;
    let mut receipt = Receipt::default();
    target.save(&journal, &mut receipt)?;
    assert_eq!(fs::read(&pending)?, b"other program");
    let slot_path = tmp
        .path()
        .join(receipt.journal_slot.as_deref().ok_or("missing slot")?);
    fs::create_dir(&slot_path)?;
    assert!(target.save(&journal, &mut receipt).is_err());
    assert!(slot_path.is_dir());
    Ok(())
}

#[test]
fn verified_files_and_receipts_preserve_identical_replacements() -> Outcome {
    let tmp = tempfile::tempdir()?;
    let target = Target::new(Some(tmp.path()))?;
    let file = Path::new("/managed");
    let dest = target.path(file)?;
    let journal = journal_in(tmp.path())?;
    let mut receipt = Receipt::default();
    target.publish(&journal, &mut receipt, file, b"managed", 0o600)?;
    // v0.1 receipts have no inode. Verification must bind the observed entry.
    let legacy = receipt.files.get_mut(file).ok_or("missing entry")?;
    legacy.device = None;
    legacy.inode = None;
    let removable = verify_for_uninstall(&target, &receipt)
        .map_err(|e| format!("verify_for_uninstall failed: {e}"))?;
    for path in [&dest, &journal.path] {
        let replacement = tmp.path().join("replacement");
        fs::copy(path, &replacement)?;
        fs::rename(replacement, path)?;
    }
    assert!(
        target
            .remove_verified(&dest, removable.get(file).ok_or("missing candidate")?)
            .is_err()
    );
    assert_eq!(fs::read(&dest)?, b"managed");
    fs::remove_file(&dest)?;
    std::os::unix::fs::symlink(&journal.path, &dest)?;
    assert!(
        target
            .remove_verified(&dest, removable.get(file).ok_or("missing candidate")?)
            .is_err()
    );
    assert_eq!(fs::read_link(&dest)?, journal.path);
    let bytes = fs::read(&journal.path)?;
    assert!(target.save(&journal, &mut receipt).is_err());
    assert_eq!(fs::read(&journal.path)?, bytes);
    Ok(())
}

#[test]
fn uninstall_uses_receipt_when_unmanaged_policy_is_malformed() -> Outcome {
    let tmp = tempfile::tempdir()?;
    let target = Target::new(Some(tmp.path()))?;
    let config = Path::new("/home/broxy/.config/broxy");
    let dir = target.path(config)?;
    fs::create_dir_all(&dir)?;
    let policy = dir.join("broxy.toml");
    fs::write(&policy, b"[invalid")?;
    let journal = journal_in(&dir)?;
    let managed = config.join("env.sh");
    target.publish(
        &journal,
        &mut Receipt::default(),
        &managed,
        b"fixture",
        0o600,
    )?;
    let spec = InstallArgs {
        operation: Operation::Uninstall,
        execution: Execution::Apply,
        level: Level::User,
        root: Some(tmp.path().into()),
        ca_dir: None,
    };
    let mut terminal = crate::shell::io::ShellIo::new(Vec::new(), Vec::new());
    run(&mut terminal, &spec)?;
    assert_eq!(fs::read(policy)?, b"[invalid");
    assert!(!journal.path.try_exists()?);
    assert!(!target.path(&managed)?.try_exists()?);
    Ok(())
}

#[test]
fn pending_receipt_preserves_foreign_json_and_unbound_ca_preserves_foreign_files() -> Outcome {
    let tmp = tempfile::tempdir()?;
    let target = Target::new(Some(tmp.path()))?;
    let config = Path::new("/home/broxy/.config/broxy");
    let dir = target.path(config)?;
    fs::create_dir_all(&dir)?;
    let pending = dir.join(RECEIPT_PENDING);
    for payload in [b"{}".as_slice(), b"{malformed".as_slice(), b"".as_slice()] {
        fs::write(&pending, payload)?;
        target.cleanup_pending_receipt(&dir, None)?;
        assert_eq!(fs::read(&pending)?, payload);
    }
    fs::write(&pending, b"{\"broxy_receipt\":1,\"files\":{")?;
    target.cleanup_pending_receipt(&dir, None)?;
    assert!(!pending.try_exists()?);

    let run_staged = |root: &Path, op, exec, ca_dir| -> Outcome {
        let mut io = crate::shell::io::ShellIo::new(Vec::new(), Vec::new());
        run(&mut io, &InstallArgs {
            operation: op, execution: exec, level: Level::User, root: Some(root.into()), ca_dir,
        })
    };
    for cut in [b"".as_slice(), &RECEIPT_PREFIX[..26]] {
        let managed_root = tempfile::tempdir()?;
        let t = Target::new(Some(managed_root.path()))?;
        let d = t.path(config)?;
        fs::create_dir_all(&d)?;
        let journal = journal_in(&d)?;
        let mut r = Receipt::default();
        t.publish(&journal, &mut r, &config.join("env.sh"), b"x", 0o600)?;
        let slot = r.journal_slot.clone().ok_or("missing journal_slot")?;
        fs::write(d.join(&slot), cut)?;
        fs::write(d.join(RECEIPT_PENDING), b"{}")?;
        run_staged(managed_root.path(), Operation::Uninstall, Execution::Apply, None)?;
        assert!(!d.join(&slot).try_exists()? && !journal.path.try_exists()?);
        assert_eq!(fs::read(d.join(RECEIPT_PENDING))?, b"{}");
    }
    let bad_ver = dir.join("bad-version.json");
    fs::write(&bad_ver, br#"{"broxy_receipt":2,"files":{},"directories":[],"ca":"/ca","account":false,"activation":"Files","complete":true}"#)?;
    assert!(read_receipt(&bad_ver).is_err());
    let long_slot = format!(".broxy-install-receipt.{}.pending", "a".repeat(256));
    for slot in ["../escape", long_slot.as_str()] {
        let bad = dir.join(RECEIPT);
        fs::write(&bad, format!(r#"{{"broxy_receipt":1,"files":{{}},"directories":[],"ca":"/ca","account":false,"activation":"Files","journal_slot":"{slot}","complete":true}}"#))?;
        assert!(read_receipt(&bad).is_err());
        assert!(run_staged(tmp.path(), Operation::Install, Execution::Preview, None).is_err());
        fs::remove_file(&bad)?;
    }
    for (cut, mode, removed) in [
        (b"".as_slice(), 0o600, true), (b"".as_slice(), 0o400, true),
        (b"".as_slice(), 0o000, true), (b"".as_slice(), 0o644, false),
        (b"x".as_slice(), 0o400, false), (&RECEIPT_PREFIX[..26], 0o600, true),
        (RECEIPT_PREFIX, 0o600, true), (br#"{"broxy_receipt":1,"files":{"#, 0o600, true),
    ] {
        let first_root = tempfile::tempdir()?;
        let d = Target::new(Some(first_root.path()))?.path(config)?;
        fs::create_dir_all(&d)?;
        let slot = d.join(".broxy-install-receipt.0123456789abcdef0123456789abcdef.pending");
        fs::write(&slot, cut)?;
        fs::set_permissions(&slot, fs::Permissions::from_mode(mode))?;
        run_staged(first_root.path(), Operation::Uninstall, Execution::Apply, None)?;
        assert_eq!(!slot.try_exists()?, removed);
    }
    let locked_root = tempfile::tempdir()?;
    let locked_target = Target::new(Some(locked_root.path()))?;
    let locked_dir = locked_target.path(config)?;
    fs::create_dir_all(&locked_dir)?;
    let locked_meta = fs::symlink_metadata(&locked_dir)?;
    let peer_lock = File::open(&locked_dir)?;
    peer_lock.try_lock()?;
    let mut lock_io = crate::shell::io::ShellIo::new(Vec::new(), Vec::new());
    let lock_spec = InstallArgs {
        operation: Operation::Install, execution: Execution::Apply, level: Level::User,
        root: Some(locked_root.path().into()), ca_dir: None,
    };
    let created_lock = vec![CreatedDir::from_existing(&locked_target, config.to_owned())?];
    assert!(run_locked(&mut lock_io, &lock_spec, &locked_target, &locked_dir, created_lock).is_err());
    let after_meta = fs::symlink_metadata(&locked_dir)?;
    assert_eq!((after_meta.dev(), after_meta.ino()), (locked_meta.dev(), locked_meta.ino()));
    drop(peer_lock);
    for mode in [0o300, 0o000] {
        let r_root = tempfile::tempdir()?;
        let t = Target::new(Some(r_root.path()))?;
        let d = t.path(config)?;
        fs::create_dir_all(&d)?;
        let sub_logical = config.join("systemd");
        let sub = t.path(&sub_logical)?;
        fs::create_dir(&sub)?;
        fs::set_permissions(&sub, fs::Permissions::from_mode(mode))?;
        let mut rec = Receipt { ca: config.join("ca"), directories: BTreeSet::from([sub_logical]), ..Default::default() };
        let d_journal = journal_in(&d)?;
        t.save(&d_journal, &mut rec)?;
        run_staged(r_root.path(), Operation::Uninstall, Execution::Apply, None)?;
        assert!(!sub.try_exists()? && !d_journal.path.try_exists()?);
    }
    let unreadable = dir.join(RECEIPT_PENDING);
    fs::write(&unreadable, b"locked")?;
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000))?;
    target.save(&journal_in(&dir)?, &mut Receipt::default())?;
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o600))?;
    assert_eq!(fs::read(&unreadable)?, b"locked");
    let bad_ca_root = tempfile::tempdir()?;
    assert!(run_staged(bad_ca_root.path(), Operation::Install, Execution::Apply, Some("relative/ca".into())).is_err());
    assert!(bad_ca_root.path().read_dir()?.next().is_none());

    // Unbound CA reservation must preserve a non-empty directory containing foreign root.pem,
    // and must remove an empty mode-0000 reserved directory cleanly.
    let uid = crate::shell::effective_uid()?;
    let foreign_dir_logical = config.join(".broxy-ca-foreign");
    let foreign_dir = target.path(&foreign_dir_logical)?;
    fs::create_dir(&foreign_dir)?;
    fs::write(foreign_dir.join(broxy_proxy::CA_CERT_FILENAME), b"foreign-marker")?;
    let reserved_foreign = Scratch::reserved(foreign_dir_logical, uid, ScratchKind::CaDir);
    reserved_foreign.cleanup(&target, ScratchKind::CaDir)?;
    assert_eq!(
        fs::read(foreign_dir.join(broxy_proxy::CA_CERT_FILENAME))?,
        b"foreign-marker"
    );

    let empty_0000_logical = config.join(".broxy-ca-empty-0000");
    let empty_0000 = target.path(&empty_0000_logical)?;
    fs::create_dir(&empty_0000)?;
    fs::set_permissions(&empty_0000, fs::Permissions::from_mode(0o000))?;
    let reserved_empty = Scratch::reserved(empty_0000_logical, uid, ScratchKind::CaDir);
    reserved_empty.cleanup(&target, ScratchKind::CaDir)?;
    assert!(!empty_0000.try_exists()?);
    Ok(())
}
