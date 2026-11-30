//! Fixed-size transfers and explicitly bounded whole-input reads.
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::path::Path;

use super::entry::io_error;
use crate::OpsError;

pub(super) const CHUNK_BYTES: usize = 64 * 1024;

/// Read at most `max_bytes` of content. One extra byte distinguishes overflow from EOF.
pub fn read_bounded(reader: impl Read, max_bytes: usize) -> Result<Vec<u8>, OpsError> {
    read_bounded_at(Path::new("<reader>"), reader, max_bytes)
}

pub(super) fn read_bounded_at(
    path: &Path,
    reader: impl Read,
    max_bytes: usize,
) -> Result<Vec<u8>, OpsError> {
    let limit = u64::try_from(max_bytes).map_err(|e| io_error(path, e))?;
    let mut bytes = Vec::new();
    reader
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| io_error(path, e))?;
    if bytes.len() > max_bytes {
        return Err(io_error(
            path,
            format!("input exceeds {max_bytes}-byte limit"),
        ));
    }
    Ok(bytes)
}

/// Hash the exact bytes transferred, including the final partial chunk.
pub(super) fn copy_sha256(mut reader: impl Read, mut writer: impl Write) -> io::Result<[u8; 32]> {
    let mut hash = Sha256::new();
    let mut buffer = [0; CHUNK_BYTES];
    loop {
        let chunk = read_chunk(&mut reader, &mut buffer)?;
        if chunk.is_empty() {
            return Ok(hash.finalize().into());
        }
        writer.write_all(chunk)?;
        hash.update(chunk);
    }
}

/// Fill a chunk even when a read is short or interrupted. A short chunk means EOF.
pub(super) fn read_chunk<'a>(reader: &mut impl Read, buffer: &'a mut [u8]) -> io::Result<&'a [u8]> {
    let capacity = buffer.len();
    let mut room = &mut *buffer;
    while !room.is_empty() {
        match reader.read(room) {
            Ok(0) => break,
            Ok(n) => {
                room = room
                    .get_mut(n..)
                    .ok_or_else(|| io::Error::other("invalid read count"))?
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let used = capacity - room.len();
    buffer
        .get(..used)
        .ok_or_else(|| io::Error::other("invalid chunk length"))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ShortReads {
        source: io::Cursor<Vec<u8>>,
        calls: usize,
    }

    impl Read for ShortReads {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            assert!(buffer.len() <= CHUNK_BYTES);
            self.calls += 1;
            if self.calls.is_multiple_of(3) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            Read::by_ref(&mut self.source).take(251).read(buffer)
        }
    }

    #[test]
    fn copy_hashes_exactly_the_bytes_delivered_across_short_and_interrupted_reads() -> io::Result<()>
    {
        let bytes: Vec<_> = (0..=255).cycle().take(CHUNK_BYTES + 1).collect();
        let source = ShortReads {
            source: io::Cursor::new(bytes.clone()),
            calls: 0,
        };
        let mut copied = Vec::new();
        let digest = copy_sha256(source, &mut copied)?;
        assert_eq!(copied, bytes);
        assert_eq!(digest, <[u8; 32]>::from(Sha256::digest(&bytes)));
        Ok(())
    }
}
