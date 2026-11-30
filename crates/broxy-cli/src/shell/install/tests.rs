use super::*;
use std::io::Write;

#[test]
fn uninstall_recovers_on_both_sides_of_file_publication() -> Outcome {
    for published in [false, true] {
        let root = tempfile::tempdir()?;
        let target = Target::new(Some(root.path()))?;
        let config = Path::new("/etc/broxy");
        let dir = target.path(config)?;
        fs::create_dir_all(&dir)?;
        let journal = dir.join(RECEIPT);
        let file = config.join("env.sh");
        let bytes = b"fixture";
        let plan = Layout {
            level: Level::User,
            config: config.into(),
            ca: config.join("ca"),
            files: vec![],
            trust: None,
        };
        let mut receipt = Receipt {
            ca: plan.ca.clone(),
            ..Default::default()
        };
        let temp = target.prepare_publication(&journal, &mut receipt, &file, bytes, 0o600)?;
        let disk: Receipt = serde_json::from_slice(&fs::read(&journal)?)?;
        assert_eq!(disk.phase, Phase::Pending);
        assert_eq!(
            disk.files.get(&file).ok_or("missing recorded file")?.digest,
            sha256_hex(bytes)
        );
        assert!(!target.path(&file)?.try_exists()?);
        if published {
            target.commit(temp, &target.path(&file)?, bytes, 0o600, false)?;
        } else {
            let (mut partial, _) = temp.keep()?;
            partial.write_all(b"partial staging bytes")?;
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
            Some(old)
        );
    }
    let tmp = tempfile::tempdir()?;
    let target = Target::new(Some(tmp.path()))?;
    let file = Path::new("/competing");
    let journal = tmp.path().join(RECEIPT);
    let mut receipt = Receipt::default();
    let staged = target.prepare_publication(&journal, &mut receipt, file, b"same bytes", 0o600)?;
    target.persist(&target.path(file)?, b"same bytes", 0o600, false)?;
    assert!(
        target
            .commit(staged, &target.path(file)?, b"same bytes", 0o600, false)
            .is_err()
    );
    assert!(verify(&target, &receipt).is_err());
    assert_eq!(fs::read(target.path(file)?)?, b"same bytes");
    Ok(())
}
