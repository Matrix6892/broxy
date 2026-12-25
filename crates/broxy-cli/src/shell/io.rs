//! Fallible process output. Commands finish their work even when a reader goes away.

use crate::domain::efficiency::{Call, Delivery, Event, Flush, Streams};
use crate::domain::feedback::Sample;
use crate::domain::impact::Meter;
use broxy_logzoom::{LogView, RawSlice};
use std::fmt;
use std::io::{self, BufWriter, Write};
use std::process::ExitCode;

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
    fn from_io(stream: OutputStream, source: io::Error) -> Self {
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

fn flush(writer: &mut impl Write) -> io::Result<()> {
    loop {
        match writer.flush() {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

mod agent;

struct Counted<W> {
    writer: W,
    bytes: u64,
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

fn emit(
    writer: &mut impl Write,
    stream: OutputStream,
    view: Option<&mut agent::View>,
    message: fmt::Arguments<'_>,
    counter: Option<&mut u64>,
) -> Result<(), OutputError> {
    let Some(total) = counter else {
        return deliver(writer, stream, view, message);
    };
    let mut counted = Counted { writer, bytes: 0 };
    deliver(&mut counted, stream, view, message)?;
    *total = total.saturating_add(counted.bytes);
    Ok(())
}

fn deliver(
    writer: &mut impl Write,
    stream: OutputStream,
    view: Option<&mut agent::View>,
    message: fmt::Arguments<'_>,
) -> Result<(), OutputError> {
    // Commit each message before returning, including progress and the proxy banner.
    let written = match view {
        Some(view) => {
            let text = view.render(message.to_string());
            if let Some(meter) = &mut view.meter {
                meter.output(&text);
            }
            writer.write_all(text.as_bytes())
        }
        None => writer.write_fmt(message),
    }
    .and_then(|()| flush(writer));
    written.map_err(|source| OutputError::from_io(stream, source))
}

/// A command can report progress and still compute its independent exit status.
/// A false return means that this stream could not deliver the complete message.
pub trait Terminal {
    fn observation(&mut self) -> Option<&mut Call>;
    fn defer(&mut self, sample: Sample);
    fn measure(&mut self);
    fn meter(&mut self) -> Option<&mut Meter>;
    fn log_page(&mut self, request: &LogView, page: RawSlice);
    fn out(&mut self, message: fmt::Arguments<'_>) -> bool;
    fn out_line(&mut self, message: fmt::Arguments<'_>) -> bool;
    fn err(&mut self, message: fmt::Arguments<'_>);
    fn err_line(&mut self, message: fmt::Arguments<'_>);
}

/// Owns both process streams. A failed report retires its stream until
/// `finish` combines both output outcomes with the completed command's status.
#[must_use = "finish the terminal to check both streams and get the process exit status"]
pub struct ShellIo<O: Write, E: Write> {
    pub pending: Option<Call>,
    deferred: Option<Sample>,
    output: Streams,
    view: Option<agent::View>,
    stdout: BufWriter<O>,
    stderr: BufWriter<E>,
    stdout_error: Option<OutputError>,
    stderr_error: Option<OutputError>,
}

pub(super) fn agent_mode() -> bool {
    std::env::var_os("BROXY_AGENT").as_deref() == Some("1".as_ref())
}

impl ShellIo<io::Stdout, io::Stderr> {
    pub fn stdio() -> Self {
        let mut terminal = Self::new(io::stdout(), io::stderr());
        if crate::shell::io::agent_mode() {
            terminal.view = Some(agent::View::local());
        }
        terminal
    }
}

impl<O: Write, E: Write> ShellIo<O, E> {
    pub fn new(stdout: O, stderr: E) -> Self {
        Self {
            pending: None,
            deferred: None,
            output: Streams::default(),
            view: None,
            stdout: BufWriter::new(stdout),
            stderr: BufWriter::new(stderr),
            stdout_error: None,
            stderr_error: None,
        }
    }

    fn write_out(&mut self, message: fmt::Arguments<'_>) -> Result<(), OutputError> {
        emit(
            &mut self.stdout,
            OutputStream::Stdout,
            self.view.as_mut(),
            message,
            self.pending.as_ref().map(|_| &mut self.output.stdout),
        )
    }

    fn write_out_line(&mut self, message: fmt::Arguments<'_>) -> Result<(), OutputError> {
        self.write_out(format_args!("{message}\n"))
    }

    fn flush_all(&mut self) -> (Result<(), OutputError>, Flush) {
        // A stream with a definitive failure may still contain an unwritten suffix.
        // Retire it and check the other stream independently.
        let mut phase = Flush::Ordinary;
        let stdout = match self.stdout_error.take() {
            Some(error) => Err(error),
            None => flush(&mut self.stdout).map_err(|e| {
                phase = Flush::LateFailure;
                OutputError::from_io(OutputStream::Stdout, e)
            }),
        };
        let stderr = match self.stderr_error.take() {
            Some(error) => Err(error),
            None => flush(&mut self.stderr).map_err(|e| {
                phase = Flush::LateFailure;
                OutputError::from_io(OutputStream::Stderr, e)
            }),
        };
        let result = match stdout {
            Err(fault @ OutputError::Fault { .. }) => Err(fault),
            other => stderr.and(other),
        };
        (result, phase)
    }

    pub fn finish(mut self, business: ExitCode) -> ExitCode {
        let sample = self.deferred.take();
        self.finish_with(business, |event| {
            let _recorded = super::efficiency::record(event, sample);
        })
    }

    fn finish_with(mut self, business: ExitCode, observe: impl FnOnce(Event)) -> ExitCode {
        let (result, flush) = self.flush_all();
        if let Some(call) = self.pending.take() {
            let delivery = match &result {
                Ok(()) => Delivery::Complete,
                Err(OutputError::ReaderClosed(_)) => Delivery::ReaderClosed,
                Err(OutputError::Fault { .. }) => Delivery::WriteFault,
            };
            observe(Event::Finished(call, delivery, self.output, flush));
        }
        // Disassemble both buffers without retrying a partially delivered message in Drop.
        drop(self.stdout.into_parts());
        let (mut stderr, _) = self.stderr.into_parts();
        if let Err(fault @ OutputError::Fault { .. }) = result {
            // Bounded by the stream, ErrorKind and errno. Never format an arbitrary
            // writer-supplied payload or recursively diagnose the diagnostic.
            let diagnostic = format!("broxy: {fault}\n");
            let _written = stderr.write(diagnostic.as_bytes());
            let _flushed = stderr.flush();
            return ExitCode::from(2);
        }
        business
    }
}

impl<O: Write, E: Write> Terminal for ShellIo<O, E> {
    fn defer(&mut self, sample: Sample) {
        self.deferred = Some(sample);
    }

    fn observation(&mut self) -> Option<&mut Call> {
        self.pending.as_mut()
    }
    fn measure(&mut self) {
        if let Some(view) = &mut self.view {
            view.meter = Some(Meter::default());
        }
    }
    fn meter(&mut self) -> Option<&mut Meter> {
        if self.stdout_error.is_some() || self.stderr_error.is_some() {
            return None;
        }
        self.view.as_mut()?.meter.as_mut()
    }

    fn log_page(&mut self, request: &LogView, mut page: RawSlice) {
        if self.stdout_error.is_none() {
            if let Some(view) = &mut self.view {
                page.text = view.render(page.text);
            }
            request.limit_rendered(&mut page);
            if let Some(meter) = self.meter() {
                meter.output(&page.text);
            }
            // The page is already masked. Count only bytes delivered after limiting it.
            self.stdout_error = emit(
                &mut self.stdout,
                OutputStream::Stdout,
                None,
                format_args!("{}", page.text),
                self.pending.as_ref().map(|_| &mut self.output.stdout),
            ).err();
        }
        if let Some(note) = page.truncation_notice {
            self.err_line(format_args!("broxy: {note}"));
        }
    }

    fn out(&mut self, message: fmt::Arguments<'_>) -> bool {
        if self.stdout_error.is_none() {
            self.stdout_error = self.write_out(message).err();
        }
        self.stdout_error.is_none()
    }

    fn out_line(&mut self, message: fmt::Arguments<'_>) -> bool {
        if self.stdout_error.is_none() {
            self.stdout_error = self.write_out_line(message).err();
        }
        self.stdout_error.is_none()
    }

    fn err(&mut self, message: fmt::Arguments<'_>) {
        if self.stderr_error.is_none() {
            self.stderr_error = emit(
                &mut self.stderr,
                OutputStream::Stderr,
                self.view.as_mut(),
                message,
                self.pending.as_ref().map(|_| &mut self.output.stderr),
            )
            .err();
        }
    }

    fn err_line(&mut self, message: fmt::Arguments<'_>) {
        self.err(format_args!("{message}\n"));
    }
}
#[cfg(test)]
mod tests;
