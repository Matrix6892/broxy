//! Fallible process output. Commands finish their work even when a reader goes away.

use crate::domain::efficiency::{Call, Delivery, Event, Flush, RecoveryWrite, Streams};
use crate::domain::feedback::Sample;
use crate::domain::impact::Meter;
use broxy_logzoom::{LogView, RawSlice};
use std::fmt;
use std::io::{self, BufWriter, Write};
use std::process::ExitCode;

mod agent;
mod error;
mod recovery;
pub use error::{OutputError, OutputStream};
use error::{Counted, StderrFlush, flush_eintr as flush, write_notice};
pub(super) use recovery::{
    ChildState, ChildStop, OutputAvailability, RecoveryContext, RefusalReceipt, format_refusal,
    format_refusal_with_stop,
};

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
    fn recovery(&mut self) -> &mut RecoveryContext;
    fn defer(&mut self, sample: Sample);
    fn measure(&mut self);
    fn meter(&mut self) -> Option<&mut Meter>;
    fn log_page(&mut self, request: &LogView, page: RawSlice);
    fn out(&mut self, message: fmt::Arguments<'_>) -> bool;
    fn out_line(&mut self, message: fmt::Arguments<'_>) -> bool;
    fn err(&mut self, message: fmt::Arguments<'_>);
    fn err_line(&mut self, message: fmt::Arguments<'_>);
    fn written_bytes(&self, stream: OutputStream) -> u64;
}

/// Owns both process streams. A failed report retires its stream until
/// `finish` combines both output outcomes with the completed command's status.
#[must_use = "finish the terminal to check both streams and get the process exit status"]
pub struct ShellIo<O: Write, E: Write> {
    pub pending: Option<Call>,
    recovery: RecoveryContext,
    deferred: Option<Sample>,
    view: Option<agent::View>,
    stdout: BufWriter<Counted<O>>,
    stderr: BufWriter<Counted<E>>,
    stdout_error: Option<OutputError>,
    stderr_error: Option<OutputError>,
    refusal_write_attempted: bool,
}

pub(super) fn agent_mode() -> bool {
    std::env::var_os("BROXY_AGENT").as_deref() == Some("1".as_ref())
}

impl ShellIo<std::fs::File, io::Stderr> {
    pub fn stdio() -> io::Result<Self> {
        use std::os::fd::AsFd;
        // Stdout adds a second line buffer. Count successful writes to the
        // descriptor, including short lines whose final flush could fail.
        let stdout = std::fs::File::from(io::stdout().as_fd().try_clone_to_owned()?);
        let mut terminal = Self::new(stdout, io::stderr());
        if crate::shell::io::agent_mode() {
            terminal.view = Some(agent::View::local());
        }
        Ok(terminal)
    }
}

impl<O: Write, E: Write> ShellIo<O, E> {
    pub fn new(stdout: O, stderr: E) -> Self {
        Self {
            pending: None,
            recovery: RecoveryContext::default(),
            deferred: None,
            view: None,
            stdout: BufWriter::new(Counted {
                writer: stdout,
                bytes: 0,
            }),
            stderr: BufWriter::new(Counted {
                writer: stderr,
                bytes: 0,
            }),
            stdout_error: None,
            stderr_error: None,
            refusal_write_attempted: false,
        }
    }

    fn write_out(&mut self, message: fmt::Arguments<'_>) -> Result<(), OutputError> {
        deliver(
            &mut self.stdout,
            OutputStream::Stdout,
            self.view.as_mut(),
            message,
        )
    }

    fn write_out_line(&mut self, message: fmt::Arguments<'_>) -> Result<(), OutputError> {
        self.write_out(format_args!("{message}\n"))
    }

    fn flush_all(&mut self) -> (Result<(), OutputError>, Flush, StderrFlush) {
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
        let stderr_flush = match &stderr {
            Ok(()) => StderrFlush::Ok,
            Err(OutputError::ReaderClosed(_)) => StderrFlush::ReaderClosed,
            Err(OutputError::Fault { .. }) => StderrFlush::WriteFault,
        };
        let result = match stdout {
            Err(fault @ OutputError::Fault { .. }) => Err(fault),
            other => stderr.and(other),
        };
        (result, phase, stderr_flush)
    }

    pub fn finish(mut self, business: ExitCode) -> ExitCode {
        let sample = self.deferred.take();
        self.finish_with(business, |event| {
            let _recorded = super::efficiency::record(event, sample);
        })
    }

    fn finish_with(mut self, business: ExitCode, observe: impl FnOnce(Event)) -> ExitCode {
        let (result, flush, stderr_flush) = self.flush_all();
        let delivery = match &result {
            Ok(()) => Delivery::Complete,
            Err(OutputError::ReaderClosed(_)) => Delivery::ReaderClosed,
            Err(OutputError::Fault { .. }) => Delivery::WriteFault,
        };
        let output = Streams {
            stdout: self.stdout.get_ref().bytes,
            stderr: self.stderr.get_ref().bytes,
        };
        // Disassemble both buffers without retrying a partially delivered message in Drop.
        drop(self.stdout.into_parts());
        let (mut stderr, _) = self.stderr.into_parts();
        let (recovery_write, final_code) = deliver_recovery_notice(
            &self.recovery,
            NoticeState {
                agent_view: self.view.is_some(),
                refusal_attempted: self.refusal_write_attempted,
                stderr_flush,
            },
            &result,
            &mut stderr.writer,
            business,
        );
        if let Some(mut call) = self.pending.take() {
            call.recovery = self
                .recovery
                .classify_observation(call.child, call.stage, delivery, recovery_write);
            observe(Event::Finished(call, delivery, output, flush));
        }
        final_code
    }
}

struct NoticeState {
    agent_view: bool,
    refusal_attempted: bool,
    stderr_flush: StderrFlush,
}

fn deliver_recovery_notice(
    recovery: &RecoveryContext,
    state: NoticeState,
    result: &Result<(), OutputError>,
    stderr: &mut impl Write,
    business: ExitCode,
) -> (RecoveryWrite, ExitCode) {
    // Refusal receipts are owned and attempted once by `main.rs` before `finish`.
    if recovery.has_refusal_receipt() {
        let code = match result {
            Err(OutputError::Fault { .. }) => ExitCode::from(2),
            Ok(()) | Err(OutputError::ReaderClosed(_)) => business,
        };
        let write = if state.refusal_attempted {
            state.stderr_flush.as_recovery_write()
        } else {
            RecoveryWrite::NotAttempted
        };
        return (write, code);
    }
    match result {
        Err(fault @ OutputError::Fault { .. }) => {
            // Single owner, single attempt: never write again to an already-failed stderr.
            let write = match state.stderr_flush {
                StderrFlush::Ok => {
                    let diagnostic = recovery.format_fault(fault, true);
                    write_notice(stderr, &diagnostic)
                }
                StderrFlush::ReaderClosed | StderrFlush::WriteFault => RecoveryWrite::NotAttempted,
            };
            (write, ExitCode::from(2))
        }
        Err(OutputError::ReaderClosed(OutputStream::Stdout)) => {
            if state.agent_view
                && state.stderr_flush == StderrFlush::Ok
                && let Some(notice) = recovery.format_reader_closed(OutputStream::Stdout)
            {
                let attempt = write_notice(stderr, &notice);
                // Preserve completed child exit code (e.g. 0/47) even if secondary stderr notice fails.
                return (attempt, business);
            }
            let write = match state.stderr_flush {
                StderrFlush::Ok if !state.agent_view => RecoveryWrite::SuppressedNonAgent,
                StderrFlush::Ok | StderrFlush::ReaderClosed | StderrFlush::WriteFault => {
                    RecoveryWrite::NotAttempted
                }
            };
            (write, business)
        }
        Err(OutputError::ReaderClosed(OutputStream::Stderr)) | Ok(()) => {
            (RecoveryWrite::NotAttempted, business)
        }
    }
}

impl<O: Write, E: Write> Terminal for ShellIo<O, E> {
    fn defer(&mut self, sample: Sample) {
        self.deferred = Some(sample);
    }

    fn observation(&mut self) -> Option<&mut Call> {
        self.pending.as_mut()
    }

    fn recovery(&mut self) -> &mut RecoveryContext {
        &mut self.recovery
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
            self.stdout_error = deliver(
                &mut self.stdout,
                OutputStream::Stdout,
                None,
                format_args!("{}", page.text),
            )
            .err();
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
            if self.recovery.has_refusal_receipt() {
                self.refusal_write_attempted = true;
            }
            self.stderr_error = deliver(
                &mut self.stderr,
                OutputStream::Stderr,
                self.view.as_mut(),
                message,
            )
            .err();
        }
    }

    fn err_line(&mut self, message: fmt::Arguments<'_>) {
        self.err(format_args!("{message}\n"));
    }

    fn written_bytes(&self, stream: OutputStream) -> u64 {
        match stream {
            OutputStream::Stdout => self.stdout.get_ref().bytes,
            OutputStream::Stderr => self.stderr.get_ref().bytes,
        }
    }
}
#[cfg(test)]
mod recovery_finish_tests;
#[cfg(test)]
mod tests;
