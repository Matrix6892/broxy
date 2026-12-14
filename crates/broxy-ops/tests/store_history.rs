use broxy_ops::{StoreSource, TxStore, TxStoreResolver};
use proptest::prelude::*;
use std::fs;
use std::mem::DropGuard;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

type Image = Option<(Vec<u8>, u32)>;

fn read_image(path: &Path) -> Image {
    match fs::read(path) {
        Ok(bytes) => Some((
            bytes,
            fs::metadata(path).expect("stat").permissions().mode() & 0o777,
        )),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => panic!("read fixture: {err}"),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]
    #[test]
    fn independent_store_histories(actions in prop::collection::vec((0usize..2, 0usize..3, 0u8..6, any::<u32>()), 5..50)) {
        let root = std::env::temp_dir().join(format!("broxy-history-{}", broxy_vault::SessionId::mint()?.as_str()));
        fs::create_dir(&root)?;
        let root = DropGuard::new(root, |p| fs::remove_dir_all(p).expect("remove isolated fixture"));
        let projects = [root.join("a"), root.join("b")];
        let state = root.join("state");
        let mut files: [Image; 2] = [None, None];
        let mut history: [[Vec<Image>;3];2] = Default::default();
        for project in &projects { fs::create_dir(project)?; }
        for (p, store, action, value) in actions {
            let cwd = &projects[p];
            let target = cwd.join("target");
            let explicit = root.join(format!("explicit-{p}"));
            let legacy = cwd.join(".broxy/tx");
            let private = TxStoreResolver::resolve_with(cwd, None, Some(&state), None, &root)?;
            prop_assert_eq!(private.source, StoreSource::PrivateState);
            let location = match store {
                0 => private,
                1 => TxStoreResolver::resolve_with(cwd, Some(&explicit), Some(&state), None, &root)?,
                _ => {
                    if !legacy.exists() {
                        prop_assert!(TxStoreResolver::legacy(cwd)?.is_none());
                        prop_assert!(!cwd.join(".broxy").exists());
                        // Simulate a historical snapshot made by an older binary.
                        TxStore::new(legacy.clone()).snapshot(&target)?;
                        history[p][2].push(files[p].clone());
                    }
                    TxStoreResolver::legacy(cwd)?.expect("legacy fixture")
                }
            };
            let tx = location.store();
            match action {
                0 | 1 if store != 2 => {
                    tx.snapshot(&target)?;
                    history[p][store].push(files[p].clone());
                    prop_assert_eq!(fs::metadata(&location.path)?.permissions().mode() & 0o777, 0o700);
                }
                2 => {
                    let mode = 0o600 | (value & 0o177);
                    fs::write(&target, value.to_le_bytes())?;
                    fs::set_permissions(&target, fs::Permissions::from_mode(mode))?;
                    files[p] = Some((value.to_le_bytes().to_vec(), mode));
                }
                3 => {
                    if files[p].take().is_some() { fs::remove_file(&target)?; }
                }
                4 if location.path.exists() => {
                    // Leftovers before manifest rename must never select a partial record.
                    fs::write(location.path.join(".manifest.json.broxy_tmp_interrupted"), b"{")?;
                    fs::write(location.path.join("uncommitted.blob"), b"partial")?;
                }
                _ => {
                    if let Some(previous) = history[p][store].last() {
                        prop_assert_eq!(tx.rollback_latest()?.target_path, target);
                        files[p] = previous.clone();
                    } else { prop_assert!(tx.rollback_latest().is_err()); }
                }
            }
            for (i, project) in projects.iter().enumerate() {
                prop_assert_eq!(read_image(&project.join("target")), files[i].clone());
                prop_assert_eq!(project.join(".broxy").exists(), !history[i][2].is_empty());
            }
        }
    }
}

#[test]
fn temp_is_private_and_a_symlink_cannot_claim_it() -> Result<(), Box<dyn std::error::Error>> {
    let root = std::env::temp_dir().join(format!(
        "broxy-temp-{}",
        broxy_vault::SessionId::mint()?.as_str()
    ));
    fs::create_dir(&root)?;
    let root = DropGuard::new(root, |p| fs::remove_dir_all(p).expect("cleanup"));
    let project = root.join("repo");
    fs::create_dir(&project)?;
    let owner = std::os::unix::fs::MetadataExt::uid(&fs::metadata(&project)?);
    assert_eq!(broxy_ops::shell::effective_uid(), owner);
    let temp = TxStoreResolver::resolve_with(&project, None, Some(&project), None, &root)?;
    assert_eq!(temp.source, StoreSource::PrivateTemp);
    assert_eq!(
        fs::metadata(&temp.path)?.permissions().mode() & 0o777,
        0o700
    );
    fs::remove_dir(&temp.path)?;
    std::os::unix::fs::symlink(&project, &temp.path)?;
    assert!(TxStoreResolver::resolve_with(&project, None, None, None, &root).is_err());
    Ok(())
}

#[test]
fn workspace_identity_uses_canonical_cwd_and_falls_back_outside_repo()
-> Result<(), Box<dyn std::error::Error>> {
    use sha2::{Digest, Sha256};
    use std::os::unix::ffi::OsStrExt;
    let root = std::env::temp_dir().join(format!(
        "broxy-scope-{}",
        broxy_vault::SessionId::mint()?.as_str()
    ));
    fs::create_dir(&root)?;
    let root = DropGuard::new(root, |p| fs::remove_dir_all(p).expect("cleanup"));
    let project = root.join("repo");
    let cwd = project.join("src");
    fs::create_dir_all(&cwd)?;
    fs::create_dir(project.join(".git"))?;
    let alias = root.join("alias");
    std::os::unix::fs::symlink(&cwd, &alias)?;
    let state = root.join("xdg");
    let home = root.join("home");
    let resolve = |dir: &Path, base: &Path| {
        TxStoreResolver::resolve_with(dir, None, Some(base), Some(&home), &root)
    };
    let expected = format!(
        "{:x}",
        Sha256::digest(cwd.canonicalize()?.as_os_str().as_bytes())
    );
    let first = resolve(&cwd, &state)?;
    assert_eq!(first.path, state.join("broxy/tx").join(&expected[..32]));
    assert_eq!(resolve(&alias, &state)?, first);
    let fallback = resolve(&cwd, &project)?;
    assert_eq!(
        fallback.path,
        home.join(".local/state/broxy/tx").join(&expected[..32])
    );
    assert!(!project.join("broxy").exists());
    assert!(TxStoreResolver::legacy(&cwd)?.is_none());
    assert!(!cwd.join(".broxy").exists());
    Ok(())
}
