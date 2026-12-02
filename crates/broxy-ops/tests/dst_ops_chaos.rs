//! Seeded filesystem histories. Transaction IDs are opaque; worker turns are determined by the seed.
use broxy_ops::{
    DiffKind, DiffOutcome, FormatKind, HashVerdict, OpsError, SnapshotMeta, TxStore,
    ValidationReport, diff_files, validate_syntax, verify_file_sha256,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs, io,
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    sync::mpsc,
    thread,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct SplitMix64(u64);
impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut n = self.0;
        n = (n ^ (n >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        n = (n ^ (n >> 27)).wrapping_mul(0x94d049bb133111eb);
        n ^ (n >> 31)
    }

    fn index(&mut self, bound: usize) -> usize {
        let n = self.next() % u64::try_from(bound).expect("positive fixture bound");
        usize::try_from(n).expect("less than bound")
    }
}

struct Sandbox(PathBuf);
impl Sandbox {
    fn new(seed: u64) -> io::Result<Self> {
        let path =
            std::env::temp_dir().join(format!("broxy-chaos-{}-{seed:x}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }

    fn cleanup(mut self) -> Result<(), String> {
        fs::remove_dir_all(&self.0).map_err(|e| format!("cleanup {}: {e}", self.0.display()))?;
        self.0.clear();
        Ok(())
    }
}
impl Drop for Sandbox {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty()
            && let Err(err) = fs::remove_dir_all(&self.0)
        {
            eprintln!("cleanup {}: {err}", self.0.display());
        }
    }
}

struct Saved {
    meta: SnapshotMeta,
    bytes: Vec<u8>,
    mode: u32,
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn check_image(path: &Path, bytes: &[u8], mode: u32) -> TestResult {
    let meta = fs::symlink_metadata(path)?;
    assert!(meta.is_file());
    assert_eq!(meta.permissions().mode() & 0o7777, mode);
    let actual = fs::read(path)?;
    assert_eq!(digest(&actual), digest(bytes));
    assert_eq!(actual, bytes);
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

fn reference_diff(a: &[u8], b: &[u8]) -> DiffOutcome {
    if a == b {
        return DiffOutcome::Identical;
    }
    let first_diff = match a.iter().zip(b).position(|(x, y)| x != y) {
        Some(i) => {
            let bit = usize::try_from((a[i] ^ b[i]).leading_zeros()).expect("bit in byte");
            DiffKind::Byte {
                byte_index: i,
                bit_in_byte: u8::try_from(bit).expect("bit in byte"),
                global_bit: i * 8 + bit,
            }
        }
        None => DiffKind::LengthOnly {
            common_prefix_bytes: a.len().min(b.len()),
        },
    };
    DiffOutcome::BinaryDiffer {
        len_a: a.len(),
        len_b: b.len(),
        first_diff,
    }
}

fn check_pair(path: &Path, bytes: &[u8], rng: &mut SplitMix64) -> TestResult {
    let peer = path.with_extension("peer");
    let mut other = bytes.to_vec();
    match rng.index(4) {
        0 => other.truncate(rng.index(bytes.len())),
        1 => other.push(1),
        2 => other[rng.index(bytes.len())] ^= 1 << rng.index(8),
        _ => (),
    }
    fs::write(&peer, &other)?;
    assert_eq!(
        diff_files(path, &peer, "a", "b", 0)?,
        reference_diff(bytes, &other)
    );
    let left = Sha256::digest(bytes);
    let right = Sha256::digest(&other);
    let expected = format!("{left:x}");
    let actual = format!("{right:x}");
    assert_eq!(
        verify_file_sha256(path, &expected)?,
        HashVerdict::Match {
            sha256: expected.clone()
        }
    );
    let verdict = verify_file_sha256(&peer, &expected)?;
    let first = (0..256).find(|bit| {
        let mask = 0x80 >> (bit % 8);
        left[bit / 8] & mask != right[bit / 8] & mask
    });
    let reference = match first {
        Some(bit) => HashVerdict::Mismatch {
            expected,
            actual,
            first_diff_hex_char: bit / 4,
            first_diff_bit: bit,
        },
        None => HashVerdict::Match { sha256: actual },
    };
    assert_eq!(verdict, reference);
    Ok(())
}

#[derive(Clone, Copy)]
enum Damage {
    FlipBlob,
    TruncateBlob,
    FlipManifest,
    TruncateManifest,
}

#[derive(Clone, Copy)]
enum Step {
    Corrupt(Damage),
    SwapLink,
    RestrictBlob,
    Concurrent,
    TruncateTarget,
}

fn damage(
    store: &TxStore,
    saved: &Saved,
    root: &Path,
    fault: Damage,
    rng: &mut SplitMix64,
) -> TestResult {
    let manifest = matches!(fault, Damage::FlipManifest | Damage::TruncateManifest);
    let path = if manifest {
        root.join("manifest.json")
    } else {
        root.join(&saved.meta.blob_name)
    };
    let original = fs::read(&path)?;
    let mut damaged = original.clone();
    match fault {
        Damage::FlipBlob => damaged[rng.index(original.len())] ^= 1 << rng.index(8),
        // Invert the high bit of a structural delimiter (invalid UTF-8).
        Damage::FlipManifest => {
            let delimiters: Vec<_> = original
                .iter()
                .enumerate()
                .filter(|(_, b)| **b == b'{')
                .collect();
            damaged[delimiters[rng.index(delimiters.len())].0] ^= 0x80;
        }
        Damage::TruncateBlob | Damage::TruncateManifest => {
            damaged.truncate(rng.index(original.len()))
        }
    }
    fs::write(&path, &damaged)?;
    let result = store.rollback_id(&saved.meta.tx_id);
    if manifest {
        assert!(matches!(result, Err(OpsError::CorruptManifest(_))));
        assert!(matches!(store.list(), Err(OpsError::CorruptManifest(_))));
    } else {
        assert!(matches!(result, Err(OpsError::CorruptSnapshot { .. })));
    }
    fs::write(path, original)?;
    Ok(())
}

// Two barriers in the logical schedule: all snapshots precede all rollbacks.
// Each token authorizes exactly one worker transition and requires its acknowledgement.
fn turns(rng: &mut SplitMix64) -> [usize; 4] {
    let mut lanes = [0, 1, 2, 3];
    for i in (1..lanes.len()).rev() {
        lanes.swap(i, rng.index(i + 1));
    }
    lanes
}

#[test]
fn seed_42_repeats_worker_turns() {
    let schedule = || {
        let mut rng = SplitMix64(42);
        [turns(&mut rng), turns(&mut rng)]
    };
    for _ in 0..3 {
        assert_eq!(schedule(), [[2, 0, 3, 1], [2, 3, 1, 0]]);
    }
}

fn burst(store: &TxStore, root: &Path, tag: u64, rng: &mut SplitMix64) -> TestResult<Vec<String>> {
    thread::scope(|scope| {
        let mut workers = Vec::new();
        let mut channels = Vec::new();
        for lane in 0..4 {
            let (grant, turn) = mpsc::sync_channel(0);
            let (ack, done) = mpsc::sync_channel(0);
            channels.push((grant, done));
            let path = root.join(format!("lane-{lane}"));
            workers.push(scope.spawn(move || -> TestResult<String> {
                turn.recv()?;
                let bytes = format!("{tag:x}/{lane}");
                fs::write(&path, &bytes)?;
                set_mode(&path, 0o640)?;
                let snap = store.snapshot(&path)?;
                fs::write(&path, b"changed")?;
                ack.send(lane)?;
                turn.recv()?;
                assert!(store.list()?.iter().any(|r| r.tx_id == snap.tx_id));
                store.rollback_id(&snap.tx_id)?;
                check_image(&path, bytes.as_bytes(), 0o640)?;
                ack.send(lane)?;
                Ok(snap.tx_id)
            }));
        }
        for phase in ["snapshot", "rollback"] {
            let schedule = turns(rng);
            let mut observed = Vec::new();
            for lane in schedule {
                channels[lane].0.send(())?;
                observed.push(channels[lane].1.recv()?);
            }
            assert_eq!(observed, schedule);
            eprintln!("worker {phase} {observed:?}");
        }
        workers
            .into_iter()
            .map(|w| w.join().expect("worker panic"))
            .collect()
    })
}

fn simulate(seed: u64) -> TestResult {
    use Damage::*;
    use Step::*;
    let mut rng = SplitMix64(seed);
    let sandbox = Sandbox::new(seed)?;
    let work = sandbox.0.join("work");
    fs::create_dir(&work)?;
    let sentinel = sandbox.0.join("sentinel");
    fs::write(&sentinel, b"outside workspace")?;
    set_mode(&sentinel, 0o640)?;
    let target = work.join("target");
    let root = work.join("history");
    let store = TxStore::new(root.clone());
    let mut history = Vec::new();
    let mut ids = BTreeSet::new();

    for _ in 0..3 {
        let mut faults = [
            Corrupt(FlipBlob),
            Corrupt(TruncateBlob),
            Corrupt(FlipManifest),
            Corrupt(TruncateManifest),
            SwapLink,
            RestrictBlob,
            Concurrent,
            TruncateTarget,
        ];
        for i in (1..faults.len()).rev() {
            faults.swap(i, rng.index(i + 1));
        }
        for fault in faults {
            // Distinct old and modified images make a partially published rollback observable.
            let bytes = rng.next().to_le_bytes().repeat(1 + rng.index(8));
            let mode = [0o400, 0o640, 0o700][rng.index(3)];
            if target.exists() {
                set_mode(&target, 0o600)?;
            }
            fs::write(&target, &bytes)?;
            set_mode(&target, mode)?;
            let meta = store.snapshot(&target)?;
            assert_eq!(meta.sha256, digest(&bytes));
            assert!(ids.insert(meta.tx_id.clone()));
            history.push(Saved { meta, bytes, mode });
            let saved = &history[rng.index(history.len())];
            set_mode(&target, 0o600)?;
            fs::write(&target, b"mutated")?;
            match fault {
                Corrupt(fault) => {
                    damage(&store, saved, &root, fault, &mut rng)?;
                    check_image(&target, b"mutated", 0o600)?;
                }
                SwapLink => {
                    fs::remove_file(&target)?;
                    symlink(&sentinel, &target)?;
                    let link = store.snapshot(&target)?;
                    assert!(ids.insert(link.tx_id.clone()));
                    fs::remove_file(&target)?;
                    fs::write(&target, b"replacement")?;
                    store.rollback_id(&link.tx_id)?;
                    assert_eq!(fs::read_link(&target)?, sentinel);
                }
                RestrictBlob => {
                    // Check for effective access (the same suite may run as root in CI).
                    let blob = root.join(&saved.meta.blob_name);
                    let original = fs::metadata(&blob)?.permissions();
                    set_mode(&blob, 0)?;
                    let denied = fs::File::open(&blob).is_err();
                    let result = store.rollback_id(&saved.meta.tx_id);
                    fs::set_permissions(&blob, original)?;
                    if denied {
                        assert!(matches!(result, Err(OpsError::Io { .. })));
                        check_image(&target, b"mutated", 0o600)?;
                    } else {
                        result?;
                    }
                }
                Concurrent => {
                    for id in burst(&store, &work, rng.next(), &mut rng)? {
                        assert!(ids.insert(id));
                    }
                }
                TruncateTarget => fs::File::options().write(true).open(&target)?.set_len(0)?,
            }
            store.rollback_id(&saved.meta.tx_id)?;
            check_image(&target, &saved.bytes, saved.mode)?;
            check_pair(&target, &saved.bytes, &mut rng)?;
            check_image(&sentinel, b"outside workspace", 0o640)?;
            let records = store.list()?;
            assert_eq!(records.len(), ids.len());
            assert_eq!(
                records
                    .into_iter()
                    .map(|r| r.tx_id)
                    .collect::<BTreeSet<_>>(),
                ids
            );
            let json = format!("[{},{}]", rng.next(), history.len());
            assert!(matches!(
                validate_syntax(FormatKind::Json, &json),
                ValidationReport::Valid { .. }
            ));
            assert!(matches!(
                validate_syntax(FormatKind::Json, &json[..json.len() - 1]),
                ValidationReport::Invalid { .. }
            ));
        }
    }
    sandbox.cleanup()?;
    Ok(())
}

#[test]
fn seeded_simulation() {
    let run = |seed| {
        let outcome = std::panic::catch_unwind(|| simulate(seed).expect("simulation step"));
        assert!(
            outcome.is_ok(),
            "Replay: BROXY_DST_SEED=0x{seed:016x} cargo test -p broxy-ops --test dst_ops_chaos"
        );
    };
    if let Ok(raw) = std::env::var("BROXY_DST_SEED") {
        let seed = match raw.strip_prefix("0x") {
            Some(hex) => u64::from_str_radix(hex, 16),
            None => raw.parse(),
        }
        .expect("BROXY_DST_SEED must be decimal or 0x-prefixed hexadecimal");
        run(seed);
    } else {
        let count: std::num::NonZeroU32 = std::env::var("BROXY_DST_SEEDS")
            .unwrap_or_else(|_| "16".into())
            .parse()
            .expect("positive BROXY_DST_SEEDS");
        let mut seeds = SplitMix64(0x42524f5859);
        for _ in 0..count.get() {
            run(seeds.next());
        }
    }
}
