//! File comparison keeps both descriptors open across classification and patch generation.
use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};

use super::entry::{io_error, open_read_nonblocking};
use super::stream::{CHUNK_BYTES, read_bounded_at, read_chunk};
use crate::{DiffKind, DiffOutcome, OpsError, compare_bytes, diff_bytes};

/// Compare regular files byte-for-byte. Only differing, NUL-free UTF-8 files
/// within the per-file text budget are materialized for a unified patch.
/// Callers needing a consistent view across concurrent writes must stabilize the inputs.
pub fn diff_files(
    path_a: &Path,
    path_b: &Path,
    label_a: &str,
    label_b: &str,
    max_text_bytes: usize,
) -> Result<DiffOutcome, OpsError> {
    let mut a = DiffFile::open(path_a)?;
    let mut b = DiffFile::open(path_b)?;
    let Some(first_diff) = first_difference(&mut a, &mut b)? else {
        return Ok(DiffOutcome::Identical);
    };
    let len_a = usize::try_from(a.len).map_err(|e| io_error(path_a, e))?;
    let len_b = usize::try_from(b.len).map_err(|e| io_error(path_b, e))?;
    if len_a.max(len_b) > max_text_bytes || !a.is_text()? || !b.is_text()? {
        return Ok(DiffOutcome::BinaryDiffer {
            len_a,
            len_b,
            first_diff,
        });
    }
    Ok(diff_bytes(
        &a.contents(len_a)?,
        &b.contents(len_b)?,
        label_a,
        label_b,
    ))
}

struct DiffFile {
    file: File,
    path: PathBuf,
    len: u64,
}

impl DiffFile {
    fn chunk<'a>(
        &mut self,
        offset: u64,
        buffer: &'a mut [u8; CHUNK_BYTES],
    ) -> Result<&'a [u8], OpsError> {
        let chunk = read_chunk(&mut self.file, buffer).map_err(|e| io_error(&self.path, e))?;
        let count = u64::try_from(chunk.len()).map_err(|e| io_error(&self.path, e))?;
        let remaining = self.len.saturating_sub(offset);
        if remaining < count || (chunk.len() < CHUNK_BYTES && remaining != count) {
            return Err(io_error(
                &self.path,
                "file length changed during comparison",
            ));
        }
        Ok(chunk)
    }

    fn open(path: &Path) -> Result<Self, OpsError> {
        let file = open_read_nonblocking(path)?;
        let meta = file.metadata().map_err(|e| io_error(path, e))?;
        if !meta.is_file() {
            return Err(io_error(path, "expected regular file"));
        }
        Ok(Self {
            file,
            path: path.to_owned(),
            len: meta.len(),
        })
    }

    fn is_text(&mut self) -> Result<bool, OpsError> {
        self.file.rewind().map_err(|e| io_error(&self.path, e))?;
        nul_free_utf8((&mut self.file).take(self.len)).map_err(|e| io_error(&self.path, e))
    }

    fn contents(mut self, expected_len: usize) -> Result<Vec<u8>, OpsError> {
        self.file.rewind().map_err(|e| io_error(&self.path, e))?;
        let bytes = read_bounded_at(&self.path, self.file, expected_len)?;
        if bytes.len() != expected_len {
            return Err(io_error(
                &self.path,
                "file length changed during comparison",
            ));
        }
        Ok(bytes)
    }
}

fn nul_free_utf8(mut reader: impl Read) -> io::Result<bool> {
    let mut buffer = [0; CHUNK_BYTES];
    let mut trailing = 0;
    loop {
        let room = buffer
            .get_mut(trailing..)
            .ok_or_else(|| io::Error::other("invalid UTF-8 tail"))?;
        let chunk = read_chunk(&mut reader, room)?;
        if chunk.is_empty() {
            return Ok(trailing == 0);
        }
        let end = trailing + chunk.len();
        let bytes = buffer
            .get(..end)
            .ok_or_else(|| io::Error::other("invalid chunk length"))?;
        if bytes.contains(&0) {
            return Ok(false);
        }
        match std::str::from_utf8(bytes) {
            Ok(_) => trailing = 0,
            Err(e) if e.error_len().is_none() => {
                // Up to three bytes of the last code point continue in the next chunk.
                buffer.copy_within(e.valid_up_to()..end, 0);
                trailing = end - e.valid_up_to();
            }
            Err(_) => return Ok(false),
        }
    }
}

fn first_difference(a: &mut DiffFile, b: &mut DiffFile) -> Result<Option<DiffKind>, OpsError> {
    let mut left = [0; CHUNK_BYTES];
    let mut right = [0; CHUNK_BYTES];
    let mut offset = 0u64;
    loop {
        let left = a.chunk(offset, &mut left)?;
        let right = b.chunk(offset, &mut right)?;
        if left != right {
            let base = usize::try_from(offset).map_err(|e| io_error(&a.path, e))?;
            let diff = compare_bytes(left, right)
                .diff_kind_at(base)
                .ok_or_else(|| io_error(&a.path, "byte offset exceeds usize"))?;
            return Ok(Some(diff));
        }
        if left.len() < CHUNK_BYTES {
            return Ok(None);
        }
        offset += u64::try_from(left.len()).map_err(|e| io_error(&a.path, e))?;
    }
}
