//! Bounded UTF-8 pipe readers and line-aligned overflow holdback.
//!
//! - `read_utf8`: strict streaming reader for `--raw` (never forwards a corrupt chunk prefix).
//! - `read_utf8_salvaging`: drains pipe to EOF on invalid UTF-8 while forwarding only complete
//!   `\n`-terminated lines strictly preceding the corrupt byte.
//! - `LineBuffer`: holds incomplete trailing lines (up to `MAX_RECOVERY_LINE_BYTES`) out of
//!   overflow redactors/daemons so a corrupt line can be zeroized and discarded cleanly.

use std::io::{self, Read};

use broxy_proxy::domain::stream_redactor::MAX_RECOVERY_LINE_BYTES;
use broxy_vault::Zeroizing;

#[derive(Default)]
pub(super) struct LineBuffer {
    buf: Zeroizing<String>,
    mid_oversized_line: bool,
}

impl LineBuffer {
    pub(super) fn push(
        &mut self,
        chunk: &str,
        mut emit: impl FnMut(&str) -> io::Result<()>,
    ) -> io::Result<()> {
        if let Some(last_nl) = chunk.rfind('\n') {
            let head = chunk
                .get(..=last_nl)
                .ok_or_else(|| io::Error::other("invalid line split"))?;
            let tail = chunk
                .get(last_nl + 1..)
                .ok_or_else(|| io::Error::other("invalid line tail"))?;
            if self.buf.is_empty() {
                emit(head)?;
            } else if self.buf.len().saturating_add(head.len()) <= MAX_RECOVERY_LINE_BYTES {
                let mut combined = Zeroizing::new(std::mem::take(&mut *self.buf));
                combined.push_str(head);
                emit(&combined)?;
            } else {
                let pending = Zeroizing::new(std::mem::take(&mut *self.buf));
                emit(&pending)?;
                emit(head)?;
            }
            self.mid_oversized_line = false;
            if tail.len() > MAX_RECOVERY_LINE_BYTES {
                emit(tail)?;
                self.mid_oversized_line = true;
            } else if !tail.is_empty() {
                self.buf.push_str(tail);
            }
            return Ok(());
        }
        if self.buf.len().saturating_add(chunk.len()) > MAX_RECOVERY_LINE_BYTES {
            if !self.buf.is_empty() {
                let pending = Zeroizing::new(std::mem::take(&mut *self.buf));
                emit(&pending)?;
            }
            emit(chunk)?;
            self.mid_oversized_line = true;
        } else {
            self.buf.push_str(chunk);
        }
        Ok(())
    }

    pub(super) fn flush_eof(
        &mut self,
        mut emit: impl FnMut(&str) -> io::Result<()>,
    ) -> io::Result<()> {
        if !self.buf.is_empty() {
            let pending = Zeroizing::new(std::mem::take(&mut *self.buf));
            emit(&pending)?;
        }
        Ok(())
    }

    /// Zeroizes and discards any incomplete trailing line. Returns `true` iff no prefix of that
    /// incomplete line was previously flushed due to exceeding `MAX_RECOVERY_LINE_BYTES`.
    pub(super) fn discard_incomplete(&mut self) -> bool {
        self.buf = Zeroizing::new(String::new());
        !self.mid_oversized_line
    }
}

pub(super) fn read_utf8(
    reader: impl Read,
    consume: impl FnMut(&str) -> io::Result<()>,
) -> io::Result<Result<(), u64>> {
    read_utf8_mode(reader, false, consume)
}

pub(super) fn read_utf8_salvaging(
    reader: impl Read,
    consume: impl FnMut(&str) -> io::Result<()>,
) -> io::Result<Result<(), u64>> {
    read_utf8_mode(reader, true, consume)
}

fn read_utf8_mode(
    mut reader: impl Read,
    forward_complete_lines_before_error: bool,
    mut consume: impl FnMut(&str) -> io::Result<()>,
) -> io::Result<Result<(), u64>> {
    let mut buf = [0u8; 16384];
    let mut offset = 0u64;
    let mut carry = 0usize;
    loop {
        let tail = buf
            .get_mut(carry..)
            .ok_or_else(|| io::Error::other("invalid UTF-8 carry length"))?;
        let read = match reader.read(tail) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if read == 0 {
            break;
        }
        let end = carry
            .checked_add(read)
            .ok_or_else(|| io::Error::other("read length overflow"))?;
        let chunk = buf
            .get(..end)
            .ok_or_else(|| io::Error::other("invalid read length"))?;
        let valid = match std::str::from_utf8(chunk) {
            Ok(whole) => whole,
            Err(e) if e.error_len().is_some() => {
                let at = offset + u64::try_from(e.valid_up_to()).map_err(io::Error::other)?;
                if forward_complete_lines_before_error && e.valid_up_to() > 0 {
                    let prefix = chunk
                        .get(..e.valid_up_to())
                        .ok_or_else(|| io::Error::other("invalid UTF-8 prefix length"))?;
                    let text = std::str::from_utf8(prefix).map_err(io::Error::other)?;
                    if let Some(nl) = text.rfind('\n')
                        && let Some(complete) = text.get(..=nl)
                    {
                        consume(complete)?;
                    }
                }
                io::copy(&mut reader, &mut io::sink())?;
                return Ok(Err(at));
            }
            Err(e) => {
                let prefix = chunk
                    .get(..e.valid_up_to())
                    .ok_or_else(|| io::Error::other("invalid UTF-8 prefix length"))?;
                std::str::from_utf8(prefix).map_err(io::Error::other)?
            }
        };
        let len = valid.len();
        consume(valid)?;
        offset += u64::try_from(len).map_err(io::Error::other)?;
        carry = end - len;
        buf.copy_within(len..end, 0);
    }
    if carry != 0 {
        return Ok(Err(offset));
    }
    Ok(Ok(()))
}
