//! Stream error classification and low-overhead write adapters for [`super::ShellIo`].

use crate::domain::efficiency::RecoveryWrite;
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum StderrFlush {
    Ok,
    ReaderClosed,
    WriteFault,
}

impl StderrFlush {
    pub(super) const fn as_recovery_write(self) -> RecoveryWrite {
        match self {
            Self::Ok => RecoveryWrite::Written,
            Self::ReaderClosed => RecoveryWrite::ReaderClosed,
            Self::WriteFault => RecoveryWrite::WriteFault,
        }
    }
}

pub(super) fn flush_eintr(writer: &mut impl Write) -> io::Result<()> {
    loop {
        match writer.flush() {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

pub(super) fn write_notice(writer: &mut impl Write, text: &str) -> RecoveryWrite {
    let mut rest = text.as_bytes();
    while !rest.is_empty() {
        match writer.write(rest) {
            Ok(0) => return RecoveryWrite::WriteFault,
            Ok(n) => {
                let Some(next) = rest.get(n..) else {
                    return RecoveryWrite::WriteFault;
                };
                rest = next;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == io::ErrorKind::BrokenPipe => {
                return RecoveryWrite::ReaderClosed;
            }
            Err(_) => return RecoveryWrite::WriteFault,
        }
    }
    match flush_eintr(writer) {
        Ok(()) => RecoveryWrite::Written,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => RecoveryWrite::ReaderClosed,
        Err(_) => RecoveryWrite::WriteFault,
    }
}
