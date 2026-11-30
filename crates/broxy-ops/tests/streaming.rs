use std::fs;
use std::io::{Cursor, Read};
use std::mem::DropGuard;
use std::ops::Deref;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use broxy_ops::domain::compare::sha256_hex;
use broxy_ops::{
    DiffOutcome, DigestDifference, FsNodeState, HashVerdict, TxStore, compare_bytes, diff_bytes,
    diff_files, read_bounded, verify_file_sha256, verify_sha256_bytes,
};
use broxy_vault::domain::salt::encode_lower_hex;
use proptest::prelude::*;
use sha2::{Digest, Sha256};

const CHUNK: usize = 65_536;

#[path = "streaming/manifest.rs"]
mod manifest;

#[cfg(target_os = "linux")]
#[path = "streaming/memory.rs"]
mod memory;

fn fixture() -> impl Deref<Target = PathBuf> {
    let id = broxy_vault::SessionId::mint().expect("fixture id");
    let dir = std::env::temp_dir().join(id.as_str());
    fs::create_dir(&dir).expect("create fixture");
    DropGuard::new(dir, |d| fs::remove_dir_all(d).expect("clean fixture"))
}

#[test]
fn bounded_read_distinguishes_eof_from_overflow_with_one_extra_byte() {
    for limit in [0, 1, CHUNK] {
        let bytes = vec![0xab; limit];
        assert_eq!(read_bounded(&bytes[..], limit).expect("exact limit"), bytes);
        let mut oversized = Cursor::new(vec![0xcd; limit + 8]);
        assert!(read_bounded(&mut oversized, limit).is_err());
        assert_eq!(
            oversized.position(),
            u64::try_from(limit + 1).expect("limit")
        );
    }
    assert_eq!(
        read_bounded(&b"ok"[..], usize::MAX).expect("max limit"),
        b"ok"
    );
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("read failed"))
        }
    }
    assert!(
        read_bounded(Broken, 10)
            .expect_err("read error")
            .to_string()
            .contains("read failed")
    );
}

fn check_pair(dir: &Path, a: &[u8], b: &[u8], limit: usize) {
    let path_a = dir.join("a");
    let path_b = dir.join("b");
    fs::write(&path_a, a).expect("write a");
    fs::write(&path_b, b).expect("write b");
    let expected = if a != b && a.len().max(b.len()) > limit {
        DiffOutcome::BinaryDiffer {
            len_a: a.len(),
            len_b: b.len(),
            first_diff: compare_bytes(a, b).diff_kind().expect("differing bytes"),
        }
    } else {
        diff_bytes(a, b, "old", "new")
    };
    assert_eq!(
        diff_files(&path_a, &path_b, "old", "new", limit).expect("diff"),
        expected
    );
}

fn check_hash(path: &Path, bytes: &[u8], bit: usize) {
    let digest = sha256_hex(bytes);
    let actual = verify_file_sha256(path, &digest.to_uppercase()).expect("hash");
    assert_eq!(actual, HashVerdict::Match { sha256: digest });
    let mut flipped: [u8; 32] = Sha256::digest(bytes).into();
    flipped[bit / 8] ^= 0x80 >> (bit % 8);
    let wrong = encode_lower_hex(&flipped);
    let actual = verify_file_sha256(path, &wrong).expect("verify mismatch");
    assert_eq!(
        actual,
        verify_sha256_bytes(bytes, &wrong).expect("in-memory")
    );
    assert_eq!(
        actual.digest_difference(),
        Some(DigestDifference {
            first_diff_hex_char: bit / 4,
            first_diff_digest_byte: bit / 8,
            first_diff_bit_in_byte: u8::try_from(bit % 8).expect("bit within a byte"),
            first_diff_digest_bit: bit,
        })
    );
}

fn check_regular_snapshot(dir: &Path, bytes: &[u8], mode: u32) {
    let path = dir.join("saved");
    fs::write(&path, bytes).expect("write saved file");
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("set mode");
    let store = TxStore::new(dir.join("history"));
    let snap = store.snapshot(&path).expect("capture");
    let node = FsNodeState::RegularFile {
        sha256: sha256_hex(bytes),
        blob_name: format!("{}.blob", snap.tx_id),
        mode,
    };
    assert_eq!(snap.node_state(), node);
    fs::remove_file(&path).expect("unlink");
    symlink("missing", &path).expect("replace with dangling link");
    let result = store.rollback_id(&snap.tx_id).expect("restore");
    assert_eq!(result.node_state(), &node);
    assert_eq!(result.restored_bytes, bytes.len());
    assert_eq!(result.restored_mode, mode);
    let meta = fs::symlink_metadata(&path).expect("lstat");
    assert!(meta.is_file());
    assert_eq!(meta.permissions().mode() & 0o7777, mode);
    assert_eq!(fs::read(&path).expect("restored bytes"), bytes);
}

fn bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        5 => prop::collection::vec(any::<u8>(), 0..2048),
        2 => prop::collection::vec(any::<u8>(), CHUNK - 2..2 * CHUNK + 2),
        3 => ".{0,128}".prop_map(String::into_bytes),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]
    #[test]
    fn file_operations_match_their_in_memory_models(
        a in bytes(), b in bytes(), index in any::<usize>(), bit in 0u8..8,
        digest_bit in 0usize..256, mode in 0u32..0o10000,
    ) {
        let dir = fixture();
        let limit = a.len().max(b.len());
        check_pair(&dir, &a, &b, limit);
        check_pair(&dir, &a, &b, limit.saturating_sub(1));
        check_pair(&dir, &a, &a, 0);
        if !a.is_empty() {
            let pos = index % a.len();
            check_pair(&dir, &a, &a[..pos], limit);
            check_pair(&dir, &a[..pos], &a, 0);
            let mut flipped = a.clone();
            flipped[pos] ^= 0x80 >> bit;
            check_pair(&dir, &a, &flipped, limit);
            let expected = sha256_hex(&a);
            prop_assert_eq!(verify_file_sha256(&dir.join("b"), &expected)?, verify_sha256_bytes(&flipped, &expected)?);
        }
        check_hash(&dir.join("a"), &a, digest_bit);
        check_regular_snapshot(&dir, &a, mode | 0o400);
    }
}

#[test]
fn chunk_boundaries_include_the_last_byte_and_strict_prefix() {
    let dir = fixture();
    for size in [0, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK] {
        let a = vec![0xff; size];
        let mut b = a.clone();
        b.push(0);
        check_pair(&dir, &a, &a, 0);
        check_pair(&dir, &a, &b, size);
        check_hash(&dir.join("a"), &a, 255);
        check_regular_snapshot(&dir, &a, 0o6751);
        for offset in [0, CHUNK - 1, CHUNK, size.saturating_sub(1)] {
            if offset < size {
                let mut changed = a.clone();
                changed[offset] ^= 1;
                check_pair(&dir, &a, &changed, size);
            }
        }
    }
}

#[test]
fn text_classification_spans_chunks_and_detects_late_binary_data() {
    let dir = fixture();
    for split in 1..4 {
        let mut a = vec![b'A'; CHUNK - split];
        a.extend_from_slice("🦀\n".as_bytes());
        let mut b = a.clone();
        b[0] = b'B';
        check_pair(&dir, &a, &b, a.len());
        check_pair(&dir, &a, &b, a.len() - 1);
        for tail in [&b"\0"[..], &b"\xff"[..], &b"\xf0\x9f"[..]] {
            let mut binary = b.clone();
            binary.extend_from_slice(tail);
            check_pair(&dir, &a, &binary, binary.len());
            check_pair(&dir, &binary, &a, binary.len());
        }
    }
}

#[test]
fn file_comparison_follows_regular_symlinks_and_reports_path_errors() {
    let dir = fixture();
    let a = dir.join("a");
    let b = dir.join("b");
    fs::write(&a, b"same").expect("write");
    symlink("a", &b).expect("symlink");
    assert_eq!(
        diff_files(&a, &b, "A", "B", 0).expect("diff link"),
        DiffOutcome::Identical
    );
    fs::remove_file(&a).expect("remove");
    assert!(
        matches!(diff_files(&b, &b, "A", "B", 0), Err(broxy_ops::OpsError::Io { path, .. }) if Path::new(&path) == b)
    );
    assert!(diff_files(&dir, &dir, "A", "B", CHUNK).is_err());
}

#[test]
fn corrupt_late_blob_leaves_target_and_directory_entries_intact()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::FileExt;
    let dir = fixture();
    let path = dir.join("target");
    let mut bytes = vec![0x5a; CHUNK + 1];
    fs::write(&path, &bytes)?;
    let history = dir.join("store");
    let store = TxStore::new(history.clone());
    let snap = store.snapshot(&path)?;
    let blob = fs::OpenOptions::new()
        .write(true)
        .open(history.join(&snap.blob_name))?;
    assert_eq!(blob.metadata()?.permissions().mode() & 0o7777, 0o600);
    bytes[CHUNK] ^= 1;
    blob.write_all_at(&bytes[CHUNK..], u64::try_from(CHUNK)?)?;
    fs::remove_file(&path)?;
    symlink("missing", &path)?;
    assert_eq!(
        store.rollback_id(&snap.tx_id),
        Err(broxy_ops::OpsError::CorruptSnapshot {
            tx_id: snap.tx_id,
            expected_sha256: snap.sha256,
            actual_sha256: sha256_hex(&bytes),
        })
    );
    assert_eq!(fs::read_link(path)?, Path::new("missing"));
    assert_eq!(fs::read_dir(&*dir)?.count(), 2);
    Ok(())
}
