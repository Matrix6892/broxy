use super::*;
use broxy_vault::Zeroizing;
use proptest::prelude::*;
use std::{cell::Cell, rc::Rc};

#[derive(Debug, Clone, Copy)]
enum Failure {
    Pipe,
    Storage,
    Zero,
}

impl Failure {
    fn write_result(self) -> io::Result<usize> {
        match self {
            Self::Pipe => Err(io::ErrorKind::BrokenPipe.into()),
            Self::Storage => Err(io::Error::from_raw_os_error(28)), // ENOSPC on Unix
            Self::Zero => Ok(0),
        }
    }
}

fn failures() -> impl Strategy<Value = Failure> {
    prop_oneof![
        Just(Failure::Pipe),
        Just(Failure::Storage),
        Just(Failure::Zero)
    ]
}

/// After accepting exactly `limit` bytes, fail once. A retry after a
/// definitive error would therefore be observable in the accepted prefix.
struct Script {
    bytes: Vec<u8>,
    limit: usize,
    chunk: usize,
    failure: Option<Failure>,
    interrupt_write: bool,
    interrupt_flush: bool,
    write_calls: usize,
    flushes: usize,
    fail_flush: Option<(usize, io::ErrorKind)>,
}

impl Script {
    fn new(limit: usize, chunk: usize, failure: Failure) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
            chunk,
            failure: Some(failure),
            interrupt_write: true,
            interrupt_flush: true,
            write_calls: 0,
            flushes: 0,
            fail_flush: None,
        }
    }
}

impl Write for Script {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_calls += 1;
        if std::mem::take(&mut self.interrupt_write) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if self.bytes.len() == self.limit
            && let Some(fail) = self.failure.take()
        {
            return fail.write_result();
        }
        let available = if self.failure.is_some() {
            self.limit - self.bytes.len()
        } else {
            usize::MAX
        };
        let n = buf.len().min(self.chunk).min(available);
        self.bytes.extend(buf.iter().take(n));
        self.interrupt_write = true;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if std::mem::take(&mut self.interrupt_flush) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.interrupt_flush = true;
        self.flushes += 1;
        match self.fail_flush {
            Some((at, kind)) if self.flushes == at => Err(kind.into()),
            _ => Ok(()),
        }
    }
}

struct Witness(Rc<Cell<usize>>);

impl Drop for Witness {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

proptest! {
    #[test]
    fn accepted_prefix_and_business_status_survive_output_failure(
        (message, k) in "[a-z]{0,512}".prop_flat_map(|s| {
            let length = s.len() + 1;
            (Just(s), 0..=length)
        }),
        chunk in 1usize..32, failure in failures(), business in any::<u8>(),
        diagnostic_fails in any::<bool>(),
    ) {
        let mut stdout = Script::new(k, chunk, failure);
        let diagnostic_limit = if diagnostic_fails { 0 } else { usize::MAX };
        let mut stderr = Script::new(diagnostic_limit, usize::MAX, Failure::Storage);
        stderr.interrupt_write = false;
        let mut secret = [42u8; 8];
        let drops = Rc::new(Cell::new(0));
        let code = {
            let _drop = Witness(Rc::clone(&drops));
            let _wipe = Zeroizing::new(secret.iter_mut());
            let mut shell = ShellIo::new(&mut stdout, &mut stderr);
            shell.out(format_args!("{message}"));
            shell.out_line(format_args!(""));
            shell.finish(ExitCode::from(business))
        };
        let wanted = format!("{message}\n");
        let fault = k < wanted.len() && !matches!(failure, Failure::Pipe);
        prop_assert_eq!(&stdout.bytes, &wanted.as_bytes()[..k]);
        prop_assert_eq!(code, ExitCode::from(if fault { 2 } else { business }));
        prop_assert_eq!(!stderr.bytes.is_empty(), fault && !diagnostic_fails);
        prop_assert_eq!(stderr.write_calls, usize::from(fault));
        prop_assert!(stderr.bytes.len() <= 128);
        prop_assert_eq!(drops.get(), 1);
        prop_assert_eq!(secret, [0; 8]);
    }
}

fn flush_errors() -> impl Strategy<Value = Option<io::ErrorKind>> {
    prop_oneof![
        Just(None),
        Just(Some(io::ErrorKind::BrokenPipe)),
        Just(Some(io::ErrorKind::StorageFull)),
        Just(Some(io::ErrorKind::WriteZero)),
    ]
}

proptest! {
    #[test]
    fn late_flush_failure_checks_every_stream_once(
        out in flush_errors(), err in flush_errors(), business in any::<u8>()
    ) {
        let mut stdout = Script::new(usize::MAX, 32, Failure::Pipe);
        let mut stderr = Script::new(usize::MAX, 32, Failure::Pipe);
        stdout.fail_flush = out.map(|kind| (2, kind));
        stderr.fail_flush = err.map(|kind| (2, kind));
        let mut shell = ShellIo::new(&mut stdout, &mut stderr);
        shell.out_line(format_args!("out"));
        shell.err_line(format_args!("err"));
        let status = shell.finish(ExitCode::from(business));
        let hard_fault = [out, err].into_iter().flatten().any(|kind| kind != io::ErrorKind::BrokenPipe);
        prop_assert_eq!(status, ExitCode::from(if hard_fault { 2 } else { business }));
        prop_assert_eq!(stdout.bytes, b"out\n");
        // This writer interrupts the next write, including the one diagnostic attempt.
        prop_assert_eq!(stderr.bytes, b"err\n");
        prop_assert_eq!(stdout.flushes, 2);
        prop_assert_eq!(stderr.flushes, 2);
        prop_assert_eq!(stderr.write_calls, 2 + usize::from(hard_fault));
    }
}

#[test]
fn final_flush_checks_both_streams_and_prioritizes_a_fault() {
    let mut stdout = Script::new(usize::MAX, 2, Failure::Pipe);
    let mut stderr = Script::new(usize::MAX, 2, Failure::Pipe);
    stdout.fail_flush = Some((2, io::ErrorKind::BrokenPipe));
    stderr.fail_flush = Some((2, io::ErrorKind::StorageFull));
    let mut shell = ShellIo::new(&mut stdout, &mut stderr);
    shell.out_line(format_args!("stdout"));
    shell.err_line(format_args!("stderr"));
    assert_eq!(shell.finish(ExitCode::from(17)), ExitCode::from(2));
    assert_eq!(stdout.bytes, b"stdout\n");
    assert!(stderr.bytes.starts_with(b"stderr\n"));
    assert_eq!(stdout.flushes, 2);
    assert!(stderr.flushes >= 2);
}

#[test]
fn storage_error_preserves_stream_and_errno() {
    let mut stdout = Script::new(0, 1, Failure::Storage);
    let mut shell = ShellIo::new(&mut stdout, io::sink());
    assert!(!shell.out_line(format_args!("line")));
    assert!(
        matches!(&shell.stdout_error, Some(OutputError::Fault { stream: OutputStream::Stdout, source }) if source.raw_os_error() == Some(28))
    );
    assert_eq!(shell.finish(ExitCode::SUCCESS), ExitCode::from(2));
    assert!(stdout.bytes.is_empty());
}
