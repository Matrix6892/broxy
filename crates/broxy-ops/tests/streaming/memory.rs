//! Run the operations in a fresh, capped process so other tests and the allocator's
//! previous high-water mark cannot influence the measurement. The parent owns cleanup.
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

use broxy_ops::{
    DiffKind, DiffOutcome, HashVerdict, TxStore, diff_files, read_bounded, verify_file_sha256,
};

const SIZE: usize = 256 * 1024 * 1024;
const CHILD_DIR: &str = "BROXY_STREAM_MEMORY_CHILD_DIR";

fn sparse(path: &Path) -> io::Result<()> {
    let file = File::create_new(path)?;
    let len = u64::try_from(SIZE).expect("size fits u64");
    file.set_len(len)?;
    file.write_all_at(&[0x11], 0)?;
    file.write_all_at(&[0x7e], len / 2)?;
    file.write_all_at(&[0x40], len - 1)?;
    let allocated = file.metadata()?.blocks() * 512;
    assert!(
        allocated < len / 16,
        "fixture is not sparse: {allocated} bytes allocated"
    );
    println!("sparse bytes={len} allocated_bytes={allocated}");
    Ok(())
}

fn oracle(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    // Feed stdin so the output format is independent of the path's native bytes.
    let result = Command::new("sha256sum")
        .stdin(File::open(path)?)
        .output()?;
    assert!(result.status.success());
    let line = std::str::from_utf8(&result.stdout)?;
    Ok(line
        .split_whitespace()
        .next()
        .ok_or("missing SHA-256")?
        .to_owned())
}

fn peak_kib() -> Result<usize, Box<dyn std::error::Error>> {
    let status = read_bounded(File::open("/proc/self/status")?, 64 * 1024)?;
    let status = std::str::from_utf8(&status)?;
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .ok_or("missing VmHWM")?;
    let mut fields = line.split_whitespace();
    let value = fields.next().ok_or("missing high-water mark")?.parse()?;
    assert_eq!(fields.next(), Some("kB"));
    Ok(value)
}

fn late_invalid_utf8(dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    // Even with a permissive text budget the non-UTF-8 input must never be materialized.
    const ASCII: usize = 72 * 1024 * 1024;
    let small = dir.join("small");
    let large = dir.join("late-invalid");
    fs::write(&small, b"B")?;
    let mut file = File::create_new(&large)?;
    io::copy(&mut io::repeat(b'A').take(u64::try_from(ASCII)?), &mut file)?;
    file.write_all(&[0xff])?;
    assert_eq!(
        diff_files(&small, &large, "A", "B", usize::MAX)?,
        DiffOutcome::BinaryDiffer {
            len_a: 1,
            len_b: ASCII + 1,
            first_diff: DiffKind::Byte {
                byte_index: 0,
                bit_in_byte: 6,
                global_bit: 6
            },
        }
    );
    Ok(())
}

fn measure(dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let a = dir.join("a");
    let b = dir.join("b");
    sparse(&a)?;
    sparse(&b)?;
    let expected = oracle(&a)?;
    assert_eq!(
        verify_file_sha256(&a, &expected)?,
        HashVerdict::Match {
            sha256: expected.clone()
        }
    );
    let verify_peak = peak_kib()?;
    assert_eq!(
        diff_files(&a, &b, "A", "B", usize::MAX)?,
        DiffOutcome::Identical
    );
    File::options()
        .write(true)
        .open(&b)?
        .write_all_at(&[0x41], u64::try_from(SIZE - 1)?)?;
    let change = DiffOutcome::BinaryDiffer {
        len_a: SIZE,
        len_b: SIZE,
        first_diff: DiffKind::Byte {
            byte_index: SIZE - 1,
            bit_in_byte: 7,
            global_bit: SIZE * 8 - 1,
        },
    };
    // Exercise both the size cutoff and binary classification with a permissive cutoff.
    for limit in [4096, usize::MAX] {
        assert_eq!(diff_files(&a, &b, "A", "B", limit)?, change);
    }
    late_invalid_utf8(dir)?;
    let diff_peak = peak_kib()?;
    fs::set_permissions(&a, fs::Permissions::from_mode(0o651))?;
    let store = TxStore::new(dir.join("store"));
    let snap = store.snapshot(&a)?;
    assert_eq!(snap.sha256, expected);
    fs::write(&a, b"edited")?;
    let restored = store.rollback_id(&snap.tx_id)?;
    assert_eq!(restored.restored_bytes, SIZE);
    assert_eq!(fs::metadata(&a)?.mode() & 0o7777, 0o651);
    assert_eq!(oracle(&a)?, expected);
    let tx_peak = peak_kib()?;
    println!("sha256={expected} peak_rss_kib verify={verify_peak} diff={diff_peak} tx={tx_peak}");
    assert!(tx_peak < 32 * 1024, "peak RSS reached {tx_peak} KiB");
    Ok(())
}

#[test]
fn sparse_files_under_64_mib_address_space() -> Result<(), Box<dyn std::error::Error>> {
    if let Some(dir) = std::env::var_os(CHILD_DIR) {
        return measure(Path::new(&dir));
    }
    let dir = super::fixture();
    let child = Command::new("sh")
        .args(["-c", "ulimit -v 65536 && exec \"$@\"", "streaming-test"])
        .arg(std::env::current_exe()?)
        .args([
            "--exact",
            "memory::sparse_files_under_64_mib_address_space",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_DIR, &*dir)
        .env("MALLOC_ARENA_MAX", "1")
        .output()?;
    let out = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success(),
        "{out}\n{}",
        String::from_utf8_lossy(&child.stderr)
    );
    assert!(out.contains("peak_rss_kib"), "missing measurement: {out}");
    print!("{out}");
    Ok(())
}
