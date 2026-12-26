//! Stream error classification and low-overhead write adapters for [`super::ShellIo`].

use std::fmt;
use std::io::{self, Write};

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
