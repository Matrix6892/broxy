//! Process-stop model of two successive write-ahead file publications in a staged
//! user install. The two slots are the CA pair. A preexisting policy is the third
//! slot. Every receipt write uses a deterministic `.broxy-install-receipt.pending`
//! staging file, and every staging entry is reserved in the durable receipt before
//! filesystem allocation, then bound to `(device, inode)` before payload write.
//!
//! Exhaustive BFS explores 100% of reachable crash cuts, competing external
//! replacements between filesystem operations, retries, and verifications, and
//! replays boundary cuts directly against the real `broxy` CLI binary.
//! Scope note: cooperating installers serialize via the config directory flock;
//! standard POSIX provides no atomic compare-and-unlink/compare-and-rename syscall
//! against an uncooperative same-UID writer racing the final syscall pair.
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
enum File {
    #[default]
    Absent,
    Owned,
    Other,
    // Same digest, mode and uid, but a distinct (device, inode) generation.
    MatchingOther,
    Symlink,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Phase {
    Pending,
    Applied,
    Complete,
    Removing,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
enum ScratchRec {
    #[default]
    None,
    Reserved,
    Bound,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
enum Pc {
    #[default]
    Idle,
    Initial,
    ReserveCa,
    CreateCa,
    BindCa,
    ReserveFile,
    CreateStage,
    BindStage,
    LinkDest,
    UnlinkStage,
    Apply,
    ClearCa,
    SaveCa,
    Complete,
    Removing,
    Cleanup,
    CleanupCa,
    SaveActivation,
    Delete(usize),
    Forget,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct State {
    pc: Pc,
    phase: Option<Phase>,
    files: [File; 2],
    recorded: usize,
    pending: ScratchRec,
    stage: File,
    ca_stage: File,
    ca_recorded: ScratchRec,
    pending_receipt: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Action {
    Install,
    Uninstall,
    Verify,
    Next,
    Stop,
    StopDuringSave,
    Replace(usize, File),
    ReplaceStage,
    ReplaceCa,
}

use Action::*;
use File::{Absent, Other, Owned};

fn verify_strict(s: State) -> bool {
    s.phase == Some(Phase::Complete)
        && s.pending == ScratchRec::None
        && s.ca_recorded == ScratchRec::None
        && s.files[..s.recorded].iter().all(|f| *f == Owned)
}

fn is_pending_competing(s: State, idx: usize) -> bool {
    s.pending != ScratchRec::None
        && idx + 1 == s.recorded
        && matches!(s.files[idx], Other | File::MatchingOther | File::Symlink)
}

fn verify_for_uninstall(s: State) -> bool {
    s.files[..s.recorded]
        .iter()
        .enumerate()
        .all(|(i, f)| match f {
            Owned | Absent => true,
            Other | File::MatchingOther | File::Symlink => is_pending_competing(s, i),
        })
}

fn tick(s: &mut State) {
    s.pc = match s.pc {
        Pc::Idle => Pc::Idle,
        Pc::Initial => {
            s.phase = Some(Phase::Pending);
            s.pending_receipt = false;
            Pc::ReserveCa
        }
        Pc::ReserveCa => {
            s.ca_recorded = ScratchRec::Reserved;
            s.pending_receipt = false;
            Pc::CreateCa
        }
        Pc::CreateCa => {
            if s.ca_stage == Absent {
                s.ca_stage = Owned;
                Pc::BindCa
            } else {
                Pc::Idle
            }
        }
        Pc::BindCa => {
            s.ca_recorded = ScratchRec::Bound;
            s.pending_receipt = false;
            Pc::ReserveFile
        }
        Pc::ReserveFile => {
            s.recorded += 1;
            s.pending = ScratchRec::Reserved;
            s.phase = Some(Phase::Pending);
            s.pending_receipt = false;
            Pc::CreateStage
        }
        Pc::CreateStage => {
            if s.stage == Absent {
                s.stage = Owned;
                Pc::BindStage
            } else {
                Pc::Idle
            }
        }
        Pc::BindStage => {
            s.pending = ScratchRec::Bound;
            s.pending_receipt = false;
            Pc::LinkDest
        }
        Pc::LinkDest => {
            let i = s.recorded - 1;
            if s.stage != Owned {
                // Ownership check refuses replaced/missing staging without mutating external entry.
                Pc::Idle
            } else if s.files[i] == Absent {
                s.files[i] = Owned;
                Pc::UnlinkStage
            } else {
                // Competing file at dest: drop only our owned staging inode, preserve dest.
                s.stage = Absent;
                Pc::Idle
            }
        }
        Pc::UnlinkStage => {
            if s.stage == Owned {
                s.stage = Absent;
            }
            Pc::Apply
        }
        Pc::Apply => {
            s.pending = ScratchRec::None;
            s.phase = Some(Phase::Applied);
            s.pending_receipt = false;
            if s.recorded == 2 {
                Pc::ClearCa
            } else {
                Pc::ReserveFile
            }
        }
        Pc::ClearCa => {
            if s.ca_stage == Owned {
                s.ca_stage = Absent;
            }
            Pc::SaveCa
        }
        Pc::SaveCa => {
            s.ca_recorded = ScratchRec::None;
            s.pending_receipt = false;
            Pc::Complete
        }
        Pc::Complete => {
            s.phase = Some(Phase::Complete);
            s.pending_receipt = false;
            Pc::Idle
        }
        Pc::Removing => {
            s.phase = Some(Phase::Removing);
            s.pending_receipt = false;
            Pc::Cleanup
        }
        Pc::Cleanup => {
            if s.pending != ScratchRec::None && s.stage == Owned {
                s.stage = Absent;
            }
            Pc::CleanupCa
        }
        Pc::CleanupCa => {
            if s.ca_recorded != ScratchRec::None && s.ca_stage == Owned {
                s.ca_stage = Absent;
            }
            Pc::SaveActivation
        }
        Pc::SaveActivation => {
            s.pending_receipt = false;
            Pc::Delete(0)
        }
        Pc::Delete(i) if i < s.recorded => {
            if s.files[i] == Owned {
                s.files[i] = Absent;
            }
            Pc::Delete(i + 1)
        }
        Pc::Delete(_) => Pc::Forget,
        Pc::Forget => {
            s.phase = None;
            s.recorded = 0;
            s.pending = ScratchRec::None;
            s.ca_recorded = ScratchRec::None;
            s.pending_receipt = false;
            Pc::Idle
        }
    };
}

fn transition(mut s: State, a: Action) -> State {
    match a {
        Install => {
            if s.phase.is_none() && s.files == [Absent; 2] {
                s.pc = Pc::Initial;
            }
        }
        Uninstall => match s.phase {
            Some(_) if verify_for_uninstall(s) => s.pc = Pc::Removing,
            Some(_) => (),
            None => s.pending_receipt = false,
        },
        Verify => (),
        Next => tick(&mut s),
        Stop => s.pc = Pc::Idle,
        StopDuringSave => {
            s.pending_receipt = true;
            s.pc = Pc::Idle;
        }
        Replace(i, image) => s.files[i] = image,
        ReplaceStage => s.stage = Other,
        ReplaceCa => s.ca_stage = Other,
    }
    s
}

fn actions(s: State, mut visit: impl FnMut(Action)) {
    if s.pc == Pc::Idle {
        for a in [Install, Uninstall, Verify] {
            visit(a);
        }
    } else {
        visit(Next);
        visit(Stop);
        if matches!(
            s.pc,
            Pc::Initial
                | Pc::ReserveCa
                | Pc::BindCa
                | Pc::ReserveFile
                | Pc::BindStage
                | Pc::Apply
                | Pc::SaveCa
                | Pc::Complete
                | Pc::Removing
                | Pc::SaveActivation
        ) {
            visit(StopDuringSave);
        }
    }
    for i in 0..2 {
        visit(Replace(i, Other));
        visit(Replace(i, File::MatchingOther));
        visit(Replace(i, File::Symlink));
    }
    if s.stage != Absent {
        visit(ReplaceStage);
    }
    if s.ca_stage != Absent {
        visit(ReplaceCa);
    }
}

fn clean_uninstall(s: State) -> State {
    let mut current = transition(s, Uninstall);
    while current.pc != Pc::Idle {
        tick(&mut current);
    }
    current
}

fn external_intact(s: State, t: State) -> bool {
    s.files
        .iter()
        .zip(t.files)
        .all(|(&a, b)| !matches!(a, Other | File::MatchingOther | File::Symlink) || a == b)
        && (s.stage != Other || t.stage == Other)
        && (s.ca_stage != Other || t.ca_stage == Other)
}

fn shortest(parents: &[Option<(usize, Action)>], mut i: usize, last: Action) -> Vec<(Pc, Action)> {
    let mut trace = vec![last];
    while let Some((p, a)) = parents[i] {
        trace.push(a);
        i = p;
    }
    trace.reverse();
    let mut s = State::default();
    trace
        .into_iter()
        .map(|a| {
            let pc = s.pc;
            s = transition(s, a);
            (pc, a)
        })
        .collect()
}

#[test]
fn exhaustive() {
    let initial = State::default();
    let mut seen = HashSet::from([initial]);
    let mut todo = VecDeque::from([(initial, 0)]);
    let mut parents = vec![None];
    let mut issues = BTreeMap::new();
    let mut replayed = HashSet::new();
    let mut reachable_no_receipt_pending = HashSet::new();
    let mut edges = 0;
    let mut replayed_competing_dest = 0;
    let mut replayed_symlink = 0;
    let mut replayed_two_hard_links = 0;
    while let Some((s, i)) = todo.pop_front() {
        actions(s, |a| {
            let next = transition(s, a);
            edges += 1;
            let mut issue = |name| {
                issues
                    .entry(name)
                    .or_insert_with(|| shortest(&parents, i, a));
            };
            if a == Next && !external_intact(s, next) {
                issue("external entry changed");
            }
            if a == Verify
                && s.phase.is_some()
                && verify_strict(s)
                && (s.pending != ScratchRec::None
                    || s.ca_recorded != ScratchRec::None
                    || s.phase != Some(Phase::Complete)
                    || s.files[..s.recorded].contains(&Absent))
            {
                issue("verify accepts incomplete state");
            }
            if matches!(a, Stop | StopDuringSave) {
                let clean = clean_uninstall(next);
                if !external_intact(next, clean) {
                    issue("uninstall mutated external entry");
                }
                if verify_for_uninstall(next)
                    && (clean.pending_receipt
                        || clean.stage == Owned
                        || clean.ca_stage == Owned
                        || clean.files.contains(&Owned)
                        || clean.phase.is_some())
                {
                    issue("clean uninstall did not recover");
                }
                // Process-stop and interrupted-save cuts with the same durable
                // receipt and filesystem are indistinguishable to a fresh CLI.
                let pending_idx = next
                    .recorded
                    .checked_sub(1)
                    .filter(|_| next.pending != ScratchRec::None);
                let competing = pending_idx.is_some_and(|i| is_pending_competing(next, i));
                let symlink = pending_idx.is_some_and(|i| next.files[i] == File::Symlink);
                // Destination conflicts are independent of a partial receipt
                // write and CA scratch cleanup. Exercise those combinations on
                // clean destinations, and retain every conflicting destination
                // pair, publication phase and file scratch state separately.
                let conflict = next.files.iter().any(|f| !matches!(f, Owned | Absent));
                let no_receipt_pending = next.phase.is_none() && next.pending_receipt;
                if no_receipt_pending && verify_for_uninstall(next) {
                    reachable_no_receipt_pending.insert(next);
                }
                let ca_cut = (!conflict || no_receipt_pending)
                    .then_some((next.ca_stage, next.ca_recorded, next.pending_receipt));
                let image = (
                    next.files,
                    next.recorded,
                    next.phase,
                    next.pending,
                    next.stage,
                    no_receipt_pending,
                    ca_cut,
                );
                if (verify_for_uninstall(next) || symlink) && replayed.insert(image) {
                    replayed_competing_dest += usize::from(competing);
                    replayed_symlink += usize::from(symlink);
                    replayed_two_hard_links += usize::from(
                        pending_idx.is_some_and(|i| next.stage == Owned && next.files[i] == Owned),
                    );
                    replay(next).unwrap_or_else(|e| panic!("{:?}: {e}", shortest(&parents, i, a)));
                }
            }
            if seen.insert(next) {
                todo.push_back((next, parents.len()));
                parents.push(Some((i, a)));
            }
        });
    }
    let replayed_no_receipt_pending = replayed
        .iter()
        .filter(|image| image.5)
        .count();
    assert_eq!(replayed_no_receipt_pending, reachable_no_receipt_pending.len());
    assert!(replayed_no_receipt_pending >= 64);
    assert!(replayed_competing_dest > 0 && replayed_two_hard_links > 0 && replayed_symlink > 0);
    eprintln!(
        "install: {} states, {edges} edges, {} boundary images replayed ({replayed_competing_dest} pending conflicts, {replayed_symlink} symlinks, {replayed_two_hard_links} two-link images)",
        seen.len(),
        replayed.len()
    );
    assert!(issues.is_empty(), "shortest model witnesses: {issues:?}");
}

const CONFIG: &str = "/home/broxy/.config/broxy";
const NAMES: [&str; 2] = ["root-key.pem", "root.pem"];
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn sample_ca_pems() -> &'static [Vec<u8>; 2] {
    static PEMS: std::sync::OnceLock<[Vec<u8>; 2]> = std::sync::OnceLock::new();
    PEMS.get_or_init(|| {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("ca");
        broxy_proxy::CaAuthority::load_or_create(&dir).expect("generate sample CA");
        [
            fs::read(dir.join("root-key.pem")).expect("read key"),
            fs::read(dir.join("root.pem")).expect("read cert"),
        ]
    })
}

struct RestoreGuard(Vec<std::path::PathBuf>);
impl Drop for RestoreGuard {
    fn drop(&mut self) {
        for p in self.0.iter().rev() {
            let _res = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
        }
    }
}

fn scratch_bound(path: &Path, logical: &str) -> Result<Value> {
    let m = fs::symlink_metadata(path)?;
    Ok(json!({"path":logical,"device":m.dev(),"inode":m.ino(),"uid":m.uid()}))
}

fn scratch_reserved(logical: &str, uid: u32) -> Value {
    json!({"path":logical,"uid":uid})
}

fn cli(root: &Path, op: &str) -> Result<bool> {
    Ok(Command::new(env!("CARGO_BIN_EXE_broxy"))
        .args([op, "--root"])
        .arg(root)
        .output()?
        .status
        .success())
}

// Materialize the BFS cut — including pending receipt temp files, reserved vs bound
// WAL entries, and competing external entries — and verify the real CLI agrees.
fn replay(s: State) -> Result<()> {
    if s.phase.is_none() && s.pending_receipt {
        for cut in [
            b"".as_slice(),
            b"{\"broxy_receipt\":1,\"files\"",
            b"{\"broxy_receipt\":1,\"files\":",
            b"{\"broxy_receipt\":1,\"files\":{",
        ] {
            replay_cut(s, cut)?;
        }
        return Ok(());
    }
    let cut: &[u8] = match (s.recorded + usize::from(s.stage == Owned)) % 3 {
        0 => b"",
        1 => b"{\"broxy_receipt\":1,\"files\"",
        _ => b"{\"broxy_receipt\":1,\"files\":{",
    };
    replay_cut(s, cut)
}

fn replay_cut(s: State, pending_cut: &[u8]) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let dir = root.join(&CONFIG[1..]);
    let ca = dir.join("ca");
    fs::create_dir_all(&ca)?;
    fs::set_permissions(&ca, fs::Permissions::from_mode(0o700))?;
    let pems = sample_ca_pems();
    let policy = dir.join("broxy.toml");
    fs::write(&policy, b"profile = 'dev'\n")?;
    let journal = dir.join("install-receipt.json");
    const REPLAY_SLOT: &str = ".broxy-install-receipt.0123456789abcdef0123456789abcdef.pending";
    let pending_journal = dir.join(REPLAY_SLOT);
    let stage = ca.join(".broxy-install-stage-replay");
    let ca_stage = dir.join(".broxy-install-ca-replay");
    let uid = fs::metadata(&dir)?.uid();

    match s.stage {
        Owned => {
            if s.pending == ScratchRec::Reserved {
                fs::write(&stage, b"")?;
            } else {
                fs::write(&stage, b"partial")?;
            }
            fs::set_permissions(&stage, fs::Permissions::from_mode(0o600))?;
        }
        File::Symlink => unreachable!("only destinations can be symlinks"),
        Other | File::MatchingOther => {
            fs::write(&stage, b"external-stage-owner")?;
            fs::set_permissions(&stage, fs::Permissions::from_mode(0o644))?;
        }
        Absent => (),
    }
    match s.ca_stage {
        Owned => {
            fs::create_dir(&ca_stage)?;
            fs::set_permissions(&ca_stage, fs::Permissions::from_mode(0o700))?;
            if s.ca_recorded == ScratchRec::Bound {
                fs::write(ca_stage.join("root.pending"), b"partial")?;
            }
        }
        File::Symlink => unreachable!("only destinations can be symlinks"),
        Other | File::MatchingOther => {
            fs::write(&ca_stage, b"external-ca-owner")?;
            fs::set_permissions(&ca_stage, fs::Permissions::from_mode(0o644))?;
        }
        Absent => (),
    }
    if s.pending_receipt {
        fs::write(&pending_journal, pending_cut)?;
        fs::set_permissions(&pending_journal, fs::Permissions::from_mode(0o600))?;
    }

    let mut files = serde_json::Map::new();
    let mut pending = None;
    for (i, name) in NAMES.iter().enumerate() {
        let dest = ca.join(name);
        let logical = format!("{CONFIG}/ca/{name}");
        match s.files[i] {
            Owned if s.pending == ScratchRec::Bound && i + 1 == s.recorded && s.stage == Owned => {
                fs::write(&stage, &pems[i])?;
                fs::hard_link(&stage, &dest)?;
                let m = fs::symlink_metadata(&dest)?;
                assert_eq!(m.ino(), fs::symlink_metadata(&stage)?.ino());
                assert_eq!(m.nlink(), 2);
            }
            File::Symlink => std::os::unix::fs::symlink(&policy, &dest)?,
            Owned => {
                fs::write(&dest, &pems[i])?;
                fs::set_permissions(&dest, fs::Permissions::from_mode(0o600))?;
            }
            Other => {
                fs::write(&dest, b"external-dest-content")?;
                fs::set_permissions(&dest, fs::Permissions::from_mode(0o600))?;
            }
            File::MatchingOther => {
                fs::write(&dest, &pems[i])?;
                fs::set_permissions(&dest, fs::Permissions::from_mode(0o600))?;
            }
            Absent => (),
        }
        if i < s.recorded {
            let mut entry = json!({
                "digest": broxy_ops::domain::compare::sha256_hex(&pems[i]),
                "mode": 0o600,
                "uid": uid
            });
            if s.pending == ScratchRec::Bound && i + 1 == s.recorded && s.stage == Owned {
                let m = fs::symlink_metadata(&stage)?;
                entry["device"] = json!(m.dev());
                entry["inode"] = json!(m.ino());
            } else if s.files[i] == Owned {
                let m = fs::symlink_metadata(&dest)?;
                entry["device"] = json!(m.dev());
                entry["inode"] = json!(m.ino());
            } else if !(s.pending == ScratchRec::Reserved && i + 1 == s.recorded)
                && matches!(s.files[i], Other | File::MatchingOther | File::Symlink)
            {
                let m = fs::symlink_metadata(&dir)?;
                entry["device"] = json!(m.dev());
                entry["inode"] = json!(m.ino());
            }
            files.insert(logical.clone(), entry);
        }
        if s.pending != ScratchRec::None && i + 1 == s.recorded {
            let stage_logical = format!("{CONFIG}/ca/.broxy-install-stage-replay");
            let scratch_val = match s.pending {
                ScratchRec::Reserved => scratch_reserved(&stage_logical, uid),
                ScratchRec::Bound => {
                    let inode_source = if s.stage == Owned {
                        &stage
                    } else if s.files[i] == Owned {
                        &dest
                    } else {
                        &dir
                    };
                    scratch_bound(inode_source, &stage_logical)?
                }
                ScratchRec::None => unreachable!(),
            };
            pending = Some(json!({"file": logical, "scratch": scratch_val}));
        }
    }
    if let Some(p) = s.phase {
        if p == Phase::Complete {
            let bundle = dir.join("trust-bundle.pem");
            fs::write(&bundle, &pems[1])?;
            fs::set_permissions(&bundle, fs::Permissions::from_mode(0o600))?;
            let bm = fs::symlink_metadata(&bundle)?;
            files.insert(
                format!("{CONFIG}/trust-bundle.pem"),
                json!({
                    "digest": broxy_ops::domain::compare::sha256_hex(&pems[1]),
                    "mode": 0o600,
                    "uid": uid,
                    "device": bm.dev(),
                    "inode": bm.ino(),
                }),
            );
        }
        let mut receipt = json!({
            "broxy_receipt": 1,
            "files": files,
            "directories": [],
            "ca": format!("{CONFIG}/ca"),
            "account": false,
            "activation": "Files",
            "pending": pending,
            "journal_slot": REPLAY_SLOT,
            "phase": format!("{p:?}"),
            "complete": p == Phase::Complete
        });
        let ca_logical = format!("{CONFIG}/.broxy-install-ca-replay");
        match s.ca_recorded {
            ScratchRec::Reserved => {
                receipt["ca_stage"] = scratch_reserved(&ca_logical, uid);
            }
            ScratchRec::Bound => {
                let inode_source = if s.ca_stage == Owned { &ca_stage } else { &dir };
                receipt["ca_stage"] = scratch_bound(inode_source, &ca_logical)?;
            }
            ScratchRec::None => (),
        }
        fs::write(&journal, serde_json::to_vec(&receipt)?)?;
        assert_eq!(cli(root, "install")?, verify_strict(s));
    }

    let after = clean_uninstall(s);
    assert_eq!(cli(root, "uninstall")?, verify_for_uninstall(s));
    for ((name, pem), f) in NAMES.iter().zip(pems.iter()).zip(after.files) {
        let dest = ca.join(name);
        match f {
            Absent => assert_eq!(
                fs::symlink_metadata(&dest).unwrap_err().kind(),
                std::io::ErrorKind::NotFound
            ),
            File::Symlink => assert_eq!(fs::read_link(&dest)?, policy),
            Owned => assert!(dest.try_exists()?),
            Other => assert_eq!(fs::read(&dest)?, b"external-dest-content"),
            File::MatchingOther => assert_eq!(fs::read(&dest)?, *pem),
        }
    }
    match after.stage {
        Absent => assert!(!stage.try_exists()?),
        Owned => assert!(stage.try_exists()?),
        File::Symlink => unreachable!("only destinations can be symlinks"),
        Other | File::MatchingOther => assert_eq!(fs::read(&stage)?, b"external-stage-owner"),
    }
    match after.ca_stage {
        Absent => assert!(!ca_stage.try_exists()?),
        Owned => assert!(ca_stage.try_exists()?),
        File::Symlink => unreachable!("only destinations can be symlinks"),
        Other | File::MatchingOther => assert_eq!(fs::read(&ca_stage)?, b"external-ca-owner"),
    }
    assert_eq!(journal.try_exists()?, after.phase.is_some());
    assert_eq!(pending_journal.try_exists()?, after.pending_receipt);
    assert_eq!(fs::read(&policy)?, b"profile = 'dev'\n");
    Ok(())
}

#[test]
fn completed_install_matches_the_projection() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let dir = root.join(&CONFIG[1..]);
    fs::create_dir_all(&dir)?;
    let policy = dir.join("broxy.toml");
    fs::write(&policy, b"profile = 'dev'\n")?;
    assert!(cli(root, "install")?);
    assert!(cli(root, "install")?);
    let journal = dir.join("install-receipt.json");
    let receipt: Value = serde_json::from_slice(&fs::read(&journal)?)?;
    assert_eq!(receipt["phase"], "Complete");
    assert_eq!(receipt["complete"], true);
    assert!(receipt["pending"].is_null() && receipt["ca_stage"].is_null());
    for name in NAMES {
        let dest = dir.join("ca").join(name);
        let meta = fs::metadata(&dest)?;
        let entry = &receipt["files"][format!("{CONFIG}/ca/{name}")];
        assert_eq!(
            entry["digest"],
            broxy_ops::domain::compare::sha256_hex(&broxy_vault::Zeroizing::new(fs::read(&dest)?))
        );
        assert_eq!(entry["uid"], meta.uid());
        assert_eq!(entry["mode"], meta.mode() & 0o7777);
    }
    // An ordinary user edit must survive both verification and removal.
    let managed = dir.join("env.sh");
    let original = fs::read(&managed)?;
    fs::write(&managed, b"user edit")?;
    assert!(!cli(root, "install")?);
    assert!(!cli(root, "uninstall")?);
    assert_eq!(fs::read(&managed)?, b"user edit");
    assert!(dir.join("ca/root.pem").is_file());
    // Even a byte-identical replacement on a new inode must be detected and preserved.
    let replacement = dir.join("env.sh.replacement");
    fs::write(&replacement, &original)?;
    fs::set_permissions(&replacement, fs::Permissions::from_mode(0o600))?;
    fs::rename(&replacement, &managed)?;
    assert!(!cli(root, "install")?);
    assert!(!cli(root, "uninstall")?);
    assert_eq!(fs::read(&managed)?, original);
    // Restore original recorded inode metadata in receipt to verify normal clean uninstall.
    let mut patched: Value = serde_json::from_slice(&fs::read(&journal)?)?;
    let managed_meta = fs::metadata(&managed)?;
    patched["files"][format!("{CONFIG}/env.sh")]["device"] = json!(managed_meta.dev());
    patched["files"][format!("{CONFIG}/env.sh")]["inode"] = json!(managed_meta.ino());
    fs::write(&journal, serde_json::to_vec(&patched)?)?;
    assert!(cli(root, "install")?);
    assert!(cli(root, "uninstall")?);
    assert!(!journal.try_exists()? && !dir.join("ca").try_exists()?);
    assert_eq!(fs::read(&policy)?, b"profile = 'dev'\n");
    Ok(())
}

#[test]
fn uninstall_recovers_nested_zero_mode_dir_and_preserves_foreign_under_readonly_parent() -> Result<()>
{
    // 1. Nested recorded dirs (systemd + systemd/user) with empty 0000 parent (umask 0777 cut).
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let dir = root.join(&CONFIG[1..]);
    let systemd = root.join("home/broxy/.config/systemd");
    fs::create_dir_all(&dir)?;
    fs::create_dir_all(&systemd)?;
    fs::set_permissions(&systemd, fs::Permissions::from_mode(0o000))?;
    let receipt = json!({
        "broxy_receipt": 1,
        "files": {},
        "directories": [
            "/home/broxy/.config/systemd",
            "/home/broxy/.config/systemd/user"
        ],
        "ca": format!("{CONFIG}/ca"),
        "account": false,
        "activation": "Files",
        "phase": "Pending",
        "complete": false
    });
    let journal = dir.join("install-receipt.json");
    fs::write(&journal, serde_json::to_vec(&receipt)?)?;
    assert!(cli(root, "uninstall")?);
    assert!(!systemd.try_exists()? && !journal.try_exists()?);

    // 2. Managed directory containing a foreign file beneath a read-only 0500 parent.
    let tmp2 = tempfile::tempdir()?;
    let root2 = tmp2.path();
    let dir2 = root2.join(&CONFIG[1..]);
    let ro_parent = root2.join("home/broxy/.config/ro_parent");
    let managed_sub = ro_parent.join("sub");
    fs::create_dir_all(&dir2)?;
    fs::create_dir_all(&managed_sub)?;
    fs::write(managed_sub.join("foreign.txt"), b"keep")?;
    fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o500))?;
    let receipt2 = json!({
        "broxy_receipt": 1,
        "files": {},
        "directories": ["/home/broxy/.config/ro_parent/sub"],
        "ca": format!("{CONFIG}/ca"),
        "account": false,
        "activation": "Files",
        "phase": "Complete",
        "complete": true
    });
    let journal2 = dir2.join("install-receipt.json");
    fs::write(&journal2, serde_json::to_vec(&receipt2)?)?;
    let ok = cli(root2, "uninstall")?;
    fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o700))?;
    assert!(ok);
    assert!(!journal2.try_exists()?);
    assert_eq!(fs::read(managed_sub.join("foreign.txt"))?, b"keep");
    Ok(())
}

#[test]
fn uninstall_handles_readonly_parent_unreadable_child_and_unrecorded_ancestor() -> Result<()> {
    // 1. 0500 parent + unreadable 0300 child containing a subdirectory:
    // Preserved with exit 0 whenever readable or when Linux reports nlink > 2;
    // fails closed with receipt retained on filesystems without nlink > 2 (e.g. Btrfs).
    let tmp1 = tempfile::tempdir()?;
    let root1 = tmp1.path();
    let dir1 = root1.join(&CONFIG[1..]);
    let ro1 = root1.join("home/broxy/.config/ro_sub");
    let child1 = ro1.join("sub");
    fs::create_dir_all(&dir1)?;
    fs::create_dir_all(child1.join("nested"))?;
    fs::set_permissions(&child1, fs::Permissions::from_mode(0o300))?;
    fs::set_permissions(&ro1, fs::Permissions::from_mode(0o500))?;
    let child1_nlink = fs::symlink_metadata(&child1)?.nlink();
    let can_preserve_child1 = fs::read_dir(&child1).is_ok()
        || (cfg!(target_os = "linux") && child1_nlink > 2);
    let r1 = json!({
        "broxy_receipt": 1, "files": {}, "directories": ["/home/broxy/.config/ro_sub/sub"],
        "ca": format!("{CONFIG}/ca"), "account": false, "activation": "Files",
        "phase": "Complete", "complete": true
    });
    let j1 = dir1.join("install-receipt.json");
    fs::write(&j1, serde_json::to_vec(&r1)?)?;
    let ok1 = cli(root1, "uninstall")?;
    let child1_mode = fs::symlink_metadata(&child1)?.mode() & 0o7777;
    fs::set_permissions(&ro1, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&child1, fs::Permissions::from_mode(0o700))?;
    if can_preserve_child1 {
        assert!(ok1);
        assert!(!j1.try_exists()?);
    } else {
        assert!(!ok1);
        assert!(j1.is_file());
    }
    assert_eq!(child1_mode, 0o300);
    assert!(child1.join("nested").is_dir());

    // 2. 0500 parent + unreadable 0300 child with only a regular file:
    // Unprivileged callers without nlink > 2 cannot observe emptiness without chmod (fail closed);
    // privileged callers with effective read access observe the file and preserve it cleanly.
    let tmp2 = tempfile::tempdir()?;
    let root2 = tmp2.path();
    let dir2 = root2.join(&CONFIG[1..]);
    let ro2 = root2.join("home/broxy/.config/ro_file");
    let child2 = ro2.join("sub");
    fs::create_dir_all(&dir2)?;
    fs::create_dir_all(&child2)?;
    fs::write(child2.join("foreign.txt"), b"keep")?;
    fs::set_permissions(&child2, fs::Permissions::from_mode(0o300))?;
    fs::set_permissions(&ro2, fs::Permissions::from_mode(0o500))?;
    let child2_nlink = fs::symlink_metadata(&child2)?.nlink();
    let read_denied = fs::read_dir(&child2).is_err();
    let linux_nlink_preserved = cfg!(target_os = "linux") && child2_nlink > 2;
    let r2 = json!({
        "broxy_receipt": 1, "files": {}, "directories": ["/home/broxy/.config/ro_file/sub"],
        "ca": format!("{CONFIG}/ca"), "account": false, "activation": "Files",
        "phase": "Complete", "complete": true
    });
    let j2 = dir2.join("install-receipt.json");
    fs::write(&j2, serde_json::to_vec(&r2)?)?;
    let ok2 = cli(root2, "uninstall")?;
    let child2_mode = fs::symlink_metadata(&child2)?.mode() & 0o7777;
    fs::set_permissions(&ro2, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&child2, fs::Permissions::from_mode(0o700))?;
    if read_denied && !linux_nlink_preserved {
        assert!(!ok2);
        assert!(j2.is_file());
    } else {
        assert!(ok2);
        assert!(!j2.try_exists()?);
    }
    assert_eq!(child2_mode, 0o300);
    assert_eq!(fs::read(child2.join("foreign.txt"))?, b"keep");

    // 3. Unrecorded 0000 intermediate dir between recorded parent and leaf.
    let tmp3 = tempfile::tempdir()?;
    let root3 = tmp3.path();
    let dir3 = root3.join(&CONFIG[1..]);
    let base3 = root3.join("home/broxy/.config/a");
    let mid3 = base3.join("mid");
    fs::create_dir_all(&dir3)?;
    fs::create_dir_all(mid3.join("leaf"))?;
    fs::set_permissions(&mid3, fs::Permissions::from_mode(0o000))?;
    let search_denied = fs::symlink_metadata(mid3.join("leaf")).is_err();
    let r3 = json!({
        "broxy_receipt": 1, "files": {},
        "directories": ["/home/broxy/.config/a", "/home/broxy/.config/a/mid/leaf"],
        "ca": format!("{CONFIG}/ca"), "account": false, "activation": "Files",
        "phase": "Pending", "complete": false
    });
    let j3 = dir3.join("install-receipt.json");
    fs::write(&j3, serde_json::to_vec(&r3)?)?;
    let ok3 = cli(root3, "uninstall")?;
    fs::set_permissions(&mid3, fs::Permissions::from_mode(0o700))?;
    if search_denied {
        assert!(!ok3);
        assert!(j3.is_file());
    } else {
        assert!(ok3);
        assert!(!j3.try_exists()?);
        assert!(!mid3.join("leaf").try_exists()?);
    }
    Ok(())
}

#[test]
fn uninstall_retains_receipt_when_recorded_ancestor_cannot_be_removed_and_preserves_symlink_leaf()
-> Result<()> {
    // 1. Real staged install: recorded `.config` at 0300 beneath 0500 `/home/broxy` (empty residual and foreign file).
    for with_foreign in [false, true] {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        assert!(cli(root, "install")?);
        let home = root.join("home/broxy");
        let cfg = home.join(".config");
        let journal = root.join(&CONFIG[1..]).join("install-receipt.json");
        assert!(journal.is_file());
        if with_foreign {
            fs::write(cfg.join("keep.txt"), b"foreign")?;
        }
        let _guard1 = RestoreGuard(vec![home.clone(), cfg.clone()]);
        fs::set_permissions(&cfg, fs::Permissions::from_mode(0o300))?;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o500))?;
        let rmdir_denied = fs::remove_dir(&cfg)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
        let first_ok = cli(root, "uninstall")?;
        if rmdir_denied {
            assert!(!first_ok, "expected fail-closed uninstall when parent denies rmdir");
            assert!(journal.is_file(), "receipt must remain on disk until ancestor cleanup can succeed");
            fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
            assert!(cli(root, "uninstall")?, "retry after restoring parent permissions must succeed");
        } else {
            assert!(first_ok);
            if home.try_exists()? {
                fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
            }
        }
        drop(_guard1);
        assert!(!journal.try_exists()?);
        if with_foreign {
            assert_eq!(fs::read(cfg.join("keep.txt"))?, b"foreign");
        } else {
            assert!(!cfg.try_exists()?, "empty recorded .config must be removed on retry");
        }
    }

    // 2. Recorded leaf replaced by a symlink (both user-level and hardened) must be preserved cleanly with exit 0.
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let dir = root.join(&CONFIG[1..]);
    let target_dir = tmp.path().join("external_target");
    fs::create_dir_all(&dir)?;
    fs::create_dir_all(&target_dir)?;
    fs::write(target_dir.join("data.txt"), b"intact")?;
    let leaf = root.join("home/broxy/.config/replaced_leaf");
    std::os::unix::fs::symlink(&target_dir, &leaf)?;
    let receipt = json!({
        "broxy_receipt": 1, "files": {},
        "directories": ["/home/broxy/.config/replaced_leaf"],
        "ca": format!("{CONFIG}/ca"), "account": false, "activation": "Files",
        "phase": "Complete", "complete": true
    });
    let journal = dir.join("install-receipt.json");
    fs::write(&journal, serde_json::to_vec(&receipt)?)?;
    assert!(cli(root, "uninstall")?);
    assert!(!journal.try_exists()?);
    assert!(fs::symlink_metadata(&leaf)?.is_symlink());
    assert_eq!(fs::read(target_dir.join("data.txt"))?, b"intact");

    // 3. Hardened uninstall with interrupted receipt recording `/etc/systemd/system` replaced by a symlink.
    let tmp_h = tempfile::tempdir()?;
    let root_h = tmp_h.path();
    let etc_broxy = root_h.join("etc/broxy");
    let etc_systemd = root_h.join("etc/systemd");
    let ext_h = tmp_h.path().join("external_systemd");
    fs::create_dir_all(&etc_broxy)?;
    fs::create_dir_all(&etc_systemd)?;
    fs::create_dir_all(&ext_h)?;
    fs::write(root_h.join("etc/os-release"), b"ID=debian\n")?;
    fs::write(ext_h.join("marker.txt"), b"keep-hardened")?;
    let sys_leaf = etc_systemd.join("system");
    std::os::unix::fs::symlink(&ext_h, &sys_leaf)?;
    let h_receipt = json!({
        "broxy_receipt": 1, "files": {},
        "directories": ["/etc/systemd/system"],
        "ca": "/etc/broxy/ca", "account": false, "activation": "Files",
        "phase": "Pending", "complete": false
    });
    let h_journal = etc_broxy.join("install-receipt.json");
    fs::write(&h_journal, serde_json::to_vec(&h_receipt)?)?;
    let h_ok = Command::new(env!("CARGO_BIN_EXE_broxy"))
        .args(["uninstall", "--hardened", "--root"])
        .arg(root_h)
        .output()?
        .status
        .success();
    assert!(h_ok);
    assert!(!h_journal.try_exists()?);
    assert!(fs::symlink_metadata(&sys_leaf)?.is_symlink());
    assert_eq!(fs::read(ext_h.join("marker.txt"))?, b"keep-hardened");

    // 4. Existing installation with genuinely user-owned policy + pre-existing CA:
    let tmp_re = tempfile::tempdir()?;
    let root_re = tmp_re.path();
    let cfg_re = root_re.join(&CONFIG[1..]);
    let pre_ca = root_re.join("home/broxy/.config/pre_ca");
    fs::create_dir_all(&cfg_re)?;
    assert!(
        Command::new(env!("CARGO_BIN_EXE_broxy"))
            .args(["ca", "init", "--dir"])
            .arg(&pre_ca)
            .status()?
            .success()
    );
    let policy_re = cfg_re.join("broxy.toml");
    let orig_policy = b"profile = 'dev'\n[proxy.mitm]\nca_dir = '/home/broxy/.config/pre_ca'\n";
    fs::write(&policy_re, orig_policy)?;
    let run_reinstall = |root: &Path| -> Result<std::process::Output> {
        Ok(Command::new(env!("CARGO_BIN_EXE_broxy"))
            .args(["install", "--root"])
            .arg(root)
            .args(["--ca-dir", "/home/broxy/.config/pre_ca"])
            .output()?)
    };
    assert!(run_reinstall(root_re)?.status.success());
    let rec_re: Value = serde_json::from_slice(&fs::read(cfg_re.join("install-receipt.json"))?)?;
    assert!(
        !rec_re["files"]
            .as_object()
            .is_some_and(|m| m.contains_key(&format!("{CONFIG}/broxy.toml"))),
        "pre-existing user policy must be excluded from receipt files"
    );
    let valid_re = run_reinstall(root_re)?;
    assert!(valid_re.status.success());
    assert!(
        String::from_utf8_lossy(&valid_re.stdout).contains("Existing installation verified."),
        "expected verified output on valid reinstall"
    );
    // 4a. Empty/corrupt root.pem in a pre-existing CA must fail read-only CA validation on reinstall.
    let saved_key = fs::read(pre_ca.join("root-key.pem"))?;
    let saved_cert = fs::read(pre_ca.join("root.pem"))?;
    fs::write(pre_ca.join("root.pem"), b"")?;
    let empty_cert_re = run_reinstall(root_re)?;
    assert!(!empty_cert_re.status.success(), "empty root.pem must fail reinstall verification");
    fs::write(pre_ca.join("root.pem"), &saved_cert)?;
    assert!(run_reinstall(root_re)?.status.success());

    // 4b. Rotating pre-existing CA to a second valid Broxy pair must fail installed-trust verification.
    let rot_tmp = tempfile::tempdir()?;
    let rot_dir = rot_tmp.path().join("rot_ca");
    broxy_proxy::CaAuthority::load_or_create(&rot_dir)?;
    fs::write(pre_ca.join("root-key.pem"), fs::read(rot_dir.join("root-key.pem"))?)?;
    fs::write(pre_ca.join("root.pem"), fs::read(rot_dir.join("root.pem"))?)?;
    let rotated_re = run_reinstall(root_re)?;
    assert!(!rotated_re.status.success(), "rotated CA must fail reinstall trust verification");
    assert!(
        String::from_utf8_lossy(&rotated_re.stderr).contains("does not trust active CA"),
        "expected trust mismatch diagnostic, got: {}",
        String::from_utf8_lossy(&rotated_re.stderr)
    );
    fs::write(pre_ca.join("root-key.pem"), &saved_key)?;
    fs::write(pre_ca.join("root.pem"), &saved_cert)?;
    assert!(run_reinstall(root_re)?.status.success());

    // 4c. Changing `ca_dir` in the user-owned policy to an absent path must fail plan/receipt CA agreement.
    fs::write(
        &policy_re,
        b"profile = 'dev'\n[proxy.mitm]\nca_dir = '/home/broxy/.config/absent_ca'\n",
    )?;
    let drifted_re = Command::new(env!("CARGO_BIN_EXE_broxy"))
        .args(["install", "--root"])
        .arg(root_re)
        .output()?;
    assert!(!drifted_re.status.success());
    assert!(
        String::from_utf8_lossy(&drifted_re.stderr).contains("differs from installed CA"),
        "expected plan/receipt CA mismatch diagnostic, got: {}",
        String::from_utf8_lossy(&drifted_re.stderr)
    );
    fs::write(&policy_re, orig_policy)?;

    // 4d. Replacing the pre-existing CA directory with a regular file rejects reinstall with "untrusted directory".
    fs::remove_dir_all(&pre_ca)?;
    fs::write(&pre_ca, b"regular file")?;
    let invalid_re = run_reinstall(root_re)?;
    assert!(!invalid_re.status.success());
    assert!(
        String::from_utf8_lossy(&invalid_re.stderr).contains("untrusted directory"),
        "expected untrusted directory diagnostic, got: {}",
        String::from_utf8_lossy(&invalid_re.stderr)
    );

    // 4e. Fresh install with invalid pre-existing CA must fail before writing a Pending receipt,
    // allowing direct retry once fixed without uninstall; ca_dir == config_dir must reject without deadlock.
    let tmp_fresh = tempfile::tempdir()?;
    let root_fresh = tmp_fresh.path();
    let bad_ca = root_fresh.join("home/broxy/.config/bad_ca");
    fs::create_dir_all(&bad_ca)?;
    fs::set_permissions(&bad_ca, fs::Permissions::from_mode(0o700))?;
    fs::write(bad_ca.join("root-key.pem"), &saved_key)?;
    fs::set_permissions(bad_ca.join("root-key.pem"), fs::Permissions::from_mode(0o600))?;
    fs::write(bad_ca.join("root.pem"), b"")?;
    let fresh_fail = Command::new(env!("CARGO_BIN_EXE_broxy"))
        .args(["install", "--root"])
        .arg(root_fresh)
        .args(["--ca-dir", "/home/broxy/.config/bad_ca"])
        .output()?;
    assert!(!fresh_fail.status.success());
    assert!(
        !root_fresh.join(&CONFIG[1..]).join("install-receipt.json").try_exists()?,
        "invalid pre-existing CA must not leave a Pending receipt"
    );
    fs::write(bad_ca.join("root.pem"), &saved_cert)?;
    let fresh_ok = Command::new(env!("CARGO_BIN_EXE_broxy"))
        .args(["install", "--root"])
        .arg(root_fresh)
        .args(["--ca-dir", "/home/broxy/.config/bad_ca"])
        .output()?;
    assert!(fresh_ok.status.success(), "retry after fixing pre-existing CA must succeed directly");

    let tmp_alias = tempfile::tempdir()?;
    let alias_out = Command::new(env!("CARGO_BIN_EXE_broxy"))
        .args(["install", "--root"])
        .arg(tmp_alias.path())
        .args(["--ca-dir", CONFIG])
        .output()?;
    assert!(!alias_out.status.success());
    assert!(
        String::from_utf8_lossy(&alias_out.stderr).contains("separate from config directory")
    );

    // 5. Unreadable 0300 `.config` with an additional foreign subdirectory beneath 0500 `/home/broxy`:
    // On Linux with nlink > 3, uninstall preserves `.config` and the personal directory cleanly with exit 0.
    let tmp_sub = tempfile::tempdir()?;
    let root_sub = tmp_sub.path();
    assert!(cli(root_sub, "install")?);
    let home_sub = root_sub.join("home/broxy");
    let cfg_sub = home_sub.join(".config");
    let personal = cfg_sub.join("personal");
    let journal_sub = root_sub.join(&CONFIG[1..]).join("install-receipt.json");
    fs::create_dir_all(&personal)?;
    fs::write(personal.join("note.txt"), b"keep-dir")?;
    let _guard = RestoreGuard(vec![home_sub.clone(), cfg_sub.clone()]);
    fs::set_permissions(&cfg_sub, fs::Permissions::from_mode(0o300))?;
    fs::set_permissions(&home_sub, fs::Permissions::from_mode(0o500))?;
    let cfg_nlink = fs::symlink_metadata(&cfg_sub)?.nlink();
    let can_preserve = fs::read_dir(&cfg_sub).is_ok() || (cfg!(target_os = "linux") && cfg_nlink > 3);
    let ok_sub = cli(root_sub, "uninstall")?;
    drop(_guard);
    if can_preserve {
        assert!(ok_sub);
        assert!(!journal_sub.try_exists()?);
    } else {
        assert!(!ok_sub);
        assert!(journal_sub.is_file());
    }
    assert_eq!(fs::read(personal.join("note.txt"))?, b"keep-dir");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn ca_init_bare_relative_dir_under_setgid_cwd() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let cwd = tmp.path().join("sgid_cwd");
    fs::create_dir_all(&cwd)?;
    fs::set_permissions(&cwd, fs::Permissions::from_mode(0o2700))?;
    let bin = env!("CARGO_BIN_EXE_broxy");
    for (mask, name) in [("0022", "rel_0022"), ("0777", "rel_0777")] {
        let status = Command::new("/bin/sh")
            .current_dir(&cwd)
            .args(["-c", &format!("umask {mask} && exec \"$1\" ca init --dir \"$2\""), "sh", bin, name])
            .status()?;
        assert!(status.success(), "bare relative ca init failed under umask {mask}");
        let ca = cwd.join(name);
        assert_eq!(fs::symlink_metadata(&ca)?.mode() & 0o7777, 0o700);
        assert_eq!(fs::symlink_metadata(ca.join("root-key.pem"))?.mode() & 0o7777, 0o600);
        assert_eq!(fs::symlink_metadata(ca.join("root.pem"))?.mode() & 0o7777, 0o600);
    }
    let existing = cwd.join("existing_sgid");
    fs::create_dir(&existing)?;
    fs::set_permissions(&existing, fs::Permissions::from_mode(0o2700))?;
    let status = Command::new("/bin/sh")
        .current_dir(&cwd)
        .args(["-c", "umask 0022 && exec \"$1\" ca init --dir \"$2\"", "sh", bin, "existing_sgid"])
        .status()?;
    assert!(!status.success());
    assert_eq!(fs::symlink_metadata(&existing)?.mode() & 0o7777, 0o2700);
    assert!(fs::read_dir(&existing)?.next().is_none());
    Ok(())
}

#[test]
fn trust_material_rejects_extra_pem_invalid_der_and_anchor_layout_drift() -> Result<()> {
    let bin = env!("CARGO_BIN_EXE_broxy");
    // 1. Pre-existing CA with an extra CA cert or truncated trailing PEM fails before Pending receipt.
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let ca_a = root.join("home/broxy/.config/ca_a");
    let ca_b = root.join("home/broxy/.config/ca_b");
    for ca in [&ca_a, &ca_b] {
        assert!(Command::new(bin).args(["ca", "init", "--dir"]).arg(ca).status()?.success());
    }
    let cert_a = fs::read(ca_a.join("root.pem"))?;
    let cert_b = fs::read(ca_b.join("root.pem"))?;
    let receipt = root.join(&CONFIG[1..]).join("install-receipt.json");
    for bad_pem in [
        [cert_a.as_slice(), cert_b.as_slice()].concat(),
        [cert_a.as_slice(), b"-----BEGIN CERTIFICATE-----\nAAAA\n"].concat(),
    ] {
        fs::write(ca_a.join("root.pem"), &bad_pem)?;
        let out = Command::new(bin)
            .args(["install", "--root"])
            .arg(root)
            .args(["--ca-dir", "/home/broxy/.config/ca_a"])
            .output()?;
        assert!(!out.status.success(), "extra or truncated PEM in root.pem must fail install");
        assert!(!receipt.try_exists()?, "failed pre-existing CA validation must not leave receipt");
    }
    fs::write(ca_a.join("root.pem"), &cert_a)?;
    let ok = Command::new(bin)
        .args(["install", "--root"])
        .arg(root)
        .args(["--ca-dir", "/home/broxy/.config/ca_a"])
        .output()?;
    assert!(ok.status.success(), "repairing root.pem must allow direct install retry");

    // 2. Reinstall rejects a bundle containing active CA + invalid X.509 DER (even if receipt digest matches).
    let bundle_path = root.join(&CONFIG[1..]).join("trust-bundle.pem");
    let mut poisoned = fs::read(&bundle_path)?;
    poisoned.extend_from_slice(b"\n-----BEGIN CERTIFICATE-----\nbm90LXg1MDk=\n-----END CERTIFICATE-----\n");
    fs::write(&bundle_path, &poisoned)?;
    let bm = fs::symlink_metadata(&bundle_path)?;
    let mut rec_val: serde_json::Value = serde_json::from_slice(&fs::read(&receipt)?)?;
    let bundle_key = format!("{CONFIG}/trust-bundle.pem");
    rec_val["files"][&bundle_key]["digest"] = json!(broxy_ops::domain::compare::sha256_hex(&poisoned));
    rec_val["files"][&bundle_key]["device"] = json!(bm.dev());
    rec_val["files"][&bundle_key]["inode"] = json!(bm.ino());
    fs::write(&receipt, serde_json::to_vec(&rec_val)?)?;
    let bad_reinstall = Command::new(bin)
        .args(["install", "--root"])
        .arg(root)
        .args(["--ca-dir", "/home/broxy/.config/ca_a"])
        .output()?;
    assert!(!bad_reinstall.status.success(), "invalid X.509 DER in trust-bundle.pem must fail verify");
    assert!(!String::from_utf8_lossy(&bad_reinstall.stdout).contains("Existing installation verified."));

    // 3. Hardened SUSE reinstall fails when update-ca-trust changes the detected anchor path.
    let tmp_suse = tempfile::tempdir()?;
    let root_suse = tmp_suse.path();
    fs::create_dir_all(root_suse.join("etc"))?;
    fs::write(root_suse.join("etc/os-release"), b"ID=opensuse-leap\n")?;
    let suse_first = Command::new(bin)
        .args(["install", "--hardened", "--root"])
        .arg(root_suse)
        .output()?;
    assert!(suse_first.status.success(), "initial staged hardened SUSE install must succeed");
    fs::create_dir_all(root_suse.join("usr/bin"))?;
    fs::write(root_suse.join("usr/bin/update-ca-trust"), b"#!/bin/sh\n")?;
    let suse_reinstall = Command::new(bin)
        .args(["install", "--hardened", "--root"])
        .arg(root_suse)
        .output()?;
    assert!(!suse_reinstall.status.success(), "changed trust anchor layout must reject reinstall");
    assert!(!String::from_utf8_lossy(&suse_reinstall.stdout).contains("Existing installation verified."));
    Ok(())
}
