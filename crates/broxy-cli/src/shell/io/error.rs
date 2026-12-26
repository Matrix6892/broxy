//! Stream error classification and low-overhead write adapters for [`super::ShellIo`].

use std::fmt;
use std::io::{self, Write};

use broxy_vault::RefHandle;

use super::recovery::extract_log_ref;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputStream {
    Stdout,
    Stderr,
}

#[derive(Debug)]
pub enum OutputError {
    ReaderClosed(OutputStream),
    Fault {
        stream: OutputStream,
        source: io::Error,
    },
}

impl OutputError {
    pub(super) fn from_io(stream: OutputStream, source: io::Error) -> Self {
        if source.kind() == io::ErrorKind::BrokenPipe {
            Self::ReaderClosed(stream)
        } else {
            Self::Fault { stream, source }
        }
    }
}

impl fmt::Display for OutputStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        })
    }
}

impl fmt::Display for OutputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReaderClosed(stream) => write!(f, "{stream} reader closed"),
            Self::Fault { stream, source } => {
                write!(f, "{stream} output failed: {}", source.kind())?;
                if let Some(errno) = source.raw_os_error() {
                    write!(f, " (os error {errno})")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for OutputError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ReaderClosed(_) => None,
            Self::Fault { source, .. } => Some(source),
        }
    }
}

pub(super) struct Counted<W> {
    pub(super) writer: W,
    pub(super) bytes: u64,
}

impl<W: Write> Write for Counted<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.writer.write(buf)?;
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

/// Stack-buffered writer adapter that captures the first verified `RefKind::Log` handle
/// without heap allocation, even when the underlying write fails on byte zero.
pub(super) struct LogRefSniffer<W> {
    writer: W,
    head: [u8; 1024],
    len: usize,
}

impl<W> LogRefSniffer<W> {
    pub(super) const fn new(writer: W) -> Self {
        Self {
            writer,
            head: [0u8; 1024],
            len: 0,
        }
    }

    pub(super) fn captured_handle(&self) -> Option<RefHandle> {
        let slice = self.head.get(..self.len)?;
        let valid_len = match std::str::from_utf8(slice) {
            Ok(_) => slice.len(),
            Err(err) => err.valid_up_to(),
        };
        let text = std::str::from_utf8(slice.get(..valid_len)?).ok()?;
        extract_log_ref(text)
    }
}

impl<W: Write> Write for LogRefSniffer<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let room = self.head.len().saturating_sub(self.len);
        if room > 0 {
            let take = room.min(buf.len());
            if let (Some(dst), Some(src)) = (
                self.head.get_mut(self.len..self.len + take),
                buf.get(..take),
            ) {
                dst.copy_from_slice(src);
                self.len += take;
            }
        }
        self.writer.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}
