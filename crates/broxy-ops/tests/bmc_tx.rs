//! Two paths, two manifest slots, and one snapshot in flight at a time.
//! IDs are canonicalized to insertion order. The lock serializes store calls.
//! Unreferenced blobs are observationally equivalent regardless of their bytes.
use broxy_ops::{FsNodeState, OpsError, SnapshotMeta, TxStore};
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
enum Node {
    #[default]
    Absent,
    Regular(u8, u32),
    LinkA,
    LinkB,
}
const NODES: [Node; 6] = [
    Node::Absent,
    Node::Regular(1, 0o600),
    Node::Regular(1, 0o640),
    Node::Regular(2, 0o640),
    Node::LinkA,
    Node::LinkB,
];
impl Node {
    fn regular(self) -> bool {
        matches!(self, Self::Regular(..))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Blob {
    Intact,
    Corrupt,
    Missing,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Record {
    path: usize,
    node: Node,
    blob: Blob,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct State {
    paths: [Node; 2],
    outside: bool,
    manifest: [Option<Record>; 2],
    staged: Option<Record>,
    orphan: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Action {
    Write(usize, Node),
    EditOutside,
    Capture(usize),
    Commit,
    Stop,
    Damage(usize, Blob),
    ById(usize),
    Latest,
}

fn visit_actions(s: State, mut visit: impl FnMut(Action)) {
    for i in 0..2 {
        for node in NODES {
            visit(Action::Write(i, node));
        }
    }
    visit(Action::EditOutside);
    if s.staged.is_some() {
        visit(Action::Commit);
        visit(Action::Stop);
        return;
    }
    for i in 0..2 {
        if s.manifest[1].is_none() {
            visit(Action::Capture(i));
        }
        if s.manifest[i].is_some_and(|r| r.node.regular()) {
            visit(Action::Damage(i, Blob::Missing));
            visit(Action::Damage(i, Blob::Corrupt));
        }
        visit(Action::ById(i));
    }
    visit(Action::Latest);
}

fn record(s: State, a: Action) -> Option<Record> {
    match a {
        Action::ById(i) => s.manifest[i],
        Action::Latest => s.manifest.into_iter().flatten().next_back(),
        _ => None,
    }
}

fn append(s: &mut State, r: Record) {
    s.manifest[usize::from(s.manifest[0].is_some())] = Some(r);
}

fn step(s: &mut State, a: Action) -> bool {
    match a {
        Action::Write(i, n) => s.paths[i] = n,
        Action::EditOutside => s.outside = !s.outside,
        Action::Capture(i) => {
            let r = Record {
                path: i,
                node: s.paths[i],
                blob: Blob::Intact,
            };
            if r.node.regular() {
                s.staged = Some(r);
            } else {
                append(s, r);
            }
        }
        Action::Commit => {
            let r = s.staged.take().expect("enabled commit");
            append(s, r);
        }
        Action::Stop => {
            s.staged = None;
            s.orphan = true;
        }
        Action::Damage(i, damage) => s.manifest[i].as_mut().expect("record").blob = damage,
        Action::ById(_) | Action::Latest => {
            let Some(r) = record(*s, a) else {
                return false;
            };
            if r.blob != Blob::Intact {
                return false;
            }
            s.paths[r.path] = r.node;
        }
    }
    true
}

fn check(before: State, after: State, a: Action, ok: bool) -> bool {
    if a != Action::EditOutside && before.outside != after.outside {
        return false;
    }
    match a {
        Action::ById(_) | Action::Latest => {
            let Some(r) = record(before, a) else {
                return !ok && before == after;
            };
            if r.blob != Blob::Intact {
                return !ok && before == after;
            }
            let mut twice = after;
            ok && step(&mut twice, a)
                && twice == after
                && after.paths[r.path] == r.node
                && after.paths[1 - r.path] == before.paths[1 - r.path]
                && after.manifest == before.manifest
        }
        Action::Stop => {
            before.manifest == after.manifest && after.paths == before.paths && after.orphan
        }
        Action::Capture(i) => {
            let captured = after.staged.or_else(|| record(after, Action::Latest));
            captured.is_some_and(|r| r.node == before.paths[i] && r.path == i)
                && before.paths == after.paths
        }
        _ => true,
    }
}

fn path(parents: &[Option<(usize, Action)>], mut i: usize, last: Action) -> Vec<Action> {
    let mut trace = vec![last];
    while let Some((p, a)) = parents[i] {
        trace.push(a);
        i = p;
    }
    trace.reverse();
    trace
}

#[test]
fn exhaustive() {
    let initial = State::default();
    let mut seen = HashSet::from([initial]);
    let mut queue = VecDeque::from([(initial, 0)]);
    let mut parents = vec![None];
    let mut covered = HashSet::new();
    let mut edges = 0;
    while let Some((s, i)) = queue.pop_front() {
        visit_actions(s, |a| {
            let mut next = s;
            let ok = step(&mut next, a);
            edges += 1;
            assert!(check(s, next, a, ok), "{:?}", path(&parents, i, a));
            // Partition replay by selected record, current target entry,
            // rollback flavor and presence of a previously orphaned blob.
            if matches!(a, Action::ById(_) | Action::Latest)
                && covered.insert((
                    a,
                    record(s, a).map(|r| (r, s.paths[r.path])),
                    s.manifest.iter().flatten().count(),
                    s.orphan,
                ))
            {
                let mut trace = path(&parents, i, a);
                trace.push(a);
                replay(&trace).unwrap_or_else(|e| panic!("{trace:?}: {e}"));
            }
            if next != s && seen.insert(next) {
                queue.push_back((next, parents.len()));
                parents.push(Some((i, a)));
            }
        });
    }
    let missing = covered.iter().filter(|(_, r, _, _)| r.is_none()).count();
    assert!(
        covered
            .iter()
            .any(|(a, r, _, _)| *a == Action::Latest && r.is_none())
    );
    assert!(
        covered
            .iter()
            .any(|(a, r, n, _)| matches!(a, Action::ById(_)) && r.is_none() && *n > 0)
    );
    // Detect accidental pruning even if every remaining transition is valid.
    assert_eq!(
        (seen.len(), edges, covered.len()),
        (108_144, 1_969_920, 1_448)
    );
    eprintln!(
        "tx: {} states, {edges} edges, {} replay traces ({missing} missing)",
        seen.len(),
        covered.len()
    );
}

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn write_node(path: &Path, n: Node) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => (),
    }
    match n {
        Node::Absent => Ok(()),
        Node::Regular(byte, mode) => {
            fs::write(path, [byte])?;
            fs::set_permissions(path, fs::Permissions::from_mode(mode))
        }
        Node::LinkA => symlink("outside", path),
        Node::LinkB => symlink("alias", path),
    }
}
fn read_node(path: &Path) -> Result<Node> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Node::Absent),
        Err(e) => Err(e.into()),
        Ok(m) if m.is_symlink() => match fs::read_link(path)?.to_str() {
            Some("outside") => Ok(Node::LinkA),
            Some("alias") => Ok(Node::LinkB),
            _ => Err("unknown link".into()),
        },
        Ok(m) if m.is_file() => match fs::read(path)?.as_slice() {
            &[byte] => Ok(Node::Regular(byte, m.permissions().mode() & 0o7777)),
            _ => Err("unknown bytes".into()),
        },
        Ok(_) => Err("unexpected entry kind".into()),
    }
}
fn check_meta(meta: &SnapshotMeta, n: Node) {
    match meta.node_state() {
        FsNodeState::Absent => assert_eq!(n, Node::Absent),
        FsNodeState::Symlink { target } => assert_eq!(
            match n {
                Node::LinkA => Some("outside"),
                Node::LinkB => Some("alias"),
                _ => None,
            },
            target.to_str()
        ),
        FsNodeState::RegularFile { sha256, mode, .. } => {
            let Node::Regular(byte, expected_mode) = n else {
                panic!("expected {n:?}")
            };
            assert_eq!(mode, expected_mode);
            assert_eq!(sha256, broxy_ops::domain::compare::sha256_hex(&[byte]));
        }
    }
}

fn replay(trace: &[Action]) -> Result<()> {
    let root = std::env::temp_dir().join(broxy_vault::SessionId::mint()?.as_str());
    fs::create_dir(&root)?;
    let root = std::mem::DropGuard::new(root, |p| fs::remove_dir_all(p).expect("clean tx fixture"));
    let paths = [root.join("first"), root.join("second")];
    let outside = root.join("outside");
    symlink("outside", root.join("alias"))?;
    fs::write(&outside, [0])?;
    let dir = root.join("store");
    let store = TxStore::new(dir.clone());
    let journal = dir.join("manifest.json");
    let mut history = Vec::<SnapshotMeta>::new();
    let mut prepared = None;
    let mut orphans = Vec::<PathBuf>::new();
    let mut state = State::default();
    for &a in trace {
        let before = state;
        let ok = step(&mut state, a);
        match a {
            Action::Write(i, n) => write_node(&paths[i], n)?,
            Action::EditOutside => fs::write(&outside, [u8::from(state.outside)])?,
            Action::Capture(i) => {
                let prior = if journal.try_exists()? {
                    Some(fs::read(&journal)?)
                } else {
                    None
                };
                let meta = store.snapshot(&paths[i])?;
                check_meta(&meta, before.paths[i]);
                if state.staged.is_some() {
                    // Reconstruct the durable cut using genuine manifest and blob bytes.
                    let committed = fs::read(&journal)?;
                    if let Some(bytes) = prior {
                        fs::write(&journal, bytes)?;
                    } else {
                        fs::remove_file(&journal)?;
                    }
                    prepared = Some((meta, committed));
                } else {
                    history.push(meta);
                }
            }
            Action::Commit => {
                let (meta, bytes) = prepared.take().ok_or("no staged record")?;
                fs::write(&journal, bytes)?;
                history.push(meta);
            }
            Action::Stop => {
                let (meta, _) = prepared.take().ok_or("no orphan")?;
                orphans.push(dir.join(meta.blob_name));
            }
            Action::Damage(i, b) => {
                let blob = dir.join(&history[i].blob_name);
                if b == Blob::Missing {
                    if blob.try_exists()? {
                        fs::remove_file(blob)?;
                    }
                } else {
                    fs::write(blob, b"!")?;
                }
            }
            Action::ById(_) | Action::Latest => {
                let result = if let Action::ById(i) = a {
                    store.rollback_id(history.get(i).map_or("absent", |m| m.tx_id.as_str()))
                } else {
                    store.rollback_latest()
                };
                match (result, record(before, a)) {
                    (Ok(r), Some(_)) => {
                        assert!(ok);
                        let expected = if let Action::ById(i) = a {
                            &history[i]
                        } else {
                            history.last().ok_or("empty history")?
                        };
                        assert_eq!(r.tx_id, expected.tx_id);
                        assert_eq!(r.node_state(), &expected.node_state());
                    }
                    (Err(OpsError::CorruptSnapshot { .. }), Some(r)) => {
                        assert_eq!(r.blob, Blob::Corrupt)
                    }
                    (Err(OpsError::Io { .. }), Some(r)) => assert_eq!(r.blob, Blob::Missing),
                    (Err(OpsError::SnapshotNotFound(id)), None) => {
                        assert!(!ok);
                        assert_eq!(
                            id,
                            if a == Action::Latest {
                                "latest"
                            } else {
                                "absent"
                            }
                        );
                    }
                    _ => return Err("unexpected rollback result".into()),
                }
            }
        }
        assert_eq!(store.list()?, history, "{trace:?}");
        assert_eq!(
            [read_node(&paths[0])?, read_node(&paths[1])?],
            state.paths,
            "{trace:?}"
        );
        assert_eq!(fs::read(&outside)?, [u8::from(state.outside)], "{trace:?}");
        for p in &orphans {
            assert!(p.is_file(), "{trace:?}");
        }
    }
    Ok(())
}
