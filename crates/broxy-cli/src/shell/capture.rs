//! Default capture preserves write order. Raw pipelines keep the descriptors independent.
mod stream;
use stream::{Filter, read_utf8};
use super::{endpoint::Endpoint, io::{OutputStream, Terminal}};
use broxy_logzoom::domain::window::{Window, CAPTURE_BYTES as LIMIT};
use crate::domain::args::OutputMode;
use crate::domain::efficiency::{Child, Stage};
use super::efficiency::stage;
use broxy_proxy::IpcTermination;
use std::{
    io::{self, Read},
    os::unix::process::ExitStatusExt,
    process::{Command, ExitStatus, Stdio},
};

pub struct Output {
    pub text: String,
    pub jumps: Vec<(usize,usize)>,
    pub termination: IpcTermination,
    pub code: u8,
    pub truncated: bool,
}

fn termination(status: ExitStatus) -> Result<(IpcTermination, u8), String> {
    match (status.code(), status.signal()) {
        (Some(0), _) => Ok((IpcTermination::Success, 0)),
        (Some(n), _) => Ok((
            IpcTermination::ExitCode(n),
            u8::try_from(n).map_err(|e| e.to_string())?,
        )),
        (None, Some(sig)) => {
            let code = u8::try_from(sig)
                .ok()
                .and_then(|s| 128u8.checked_add(s))
                .ok_or("invalid child signal")?;
            Ok((IpcTermination::Signal(sig), code))
        }
        (None, None) => Err("missing child exit status".into()),
    }
}

fn spawn_error(error: io::Error) -> Result<Output, String> {
    let code = match error.kind() {
        io::ErrorKind::NotFound => 127,
        io::ErrorKind::PermissionDenied | io::ErrorKind::IsADirectory => 126,
        // POSIX ENOEXEC on Linux and Darwin.
        _ if error.raw_os_error() == Some(8) => 126,
        _ => return Err(format!("spawn command: {error}")),
    };
    Ok(Output {
        text: format!("spawn command: {error}\n"),
        termination: IpcTermination::SpawnFailed,
        code,
        truncated: false,
        jumps: Vec::new(),
    })
}

type Captured = (String, Vec<(usize, usize)>, bool);

pub fn run(
    mut command: Command, ep: Option<&Endpoint>, terminal: &mut dyn Terminal, mode: OutputMode,
) -> Result<Output, String> {
    let (out, stdout) = io::pipe().map_err(|e| e.to_string())?;
    let (err, stderr) = match mode {
        OutputMode::Default | OutputMode::Triage => {
            (None, stdout.try_clone().map_err(|e| e.to_string())?)
        }
        OutputMode::Raw | OutputMode::RawWithStdin => {
            let (reader, writer) = io::pipe().map_err(|e| e.to_string())?;
            (Some(reader), writer)
        }
    };
    if mode != OutputMode::RawWithStdin { command.stdin(Stdio::null()); }
    stage(terminal, Stage::Spawn);
    let child = command.stdout(stdout).stderr(stderr).spawn();
    drop(command); // Release both writers so readers can observe EOF.
    let mut child = match child {
        Ok(child) => child,
        Err(error) => {
            if let Some(call) = terminal.observation() { call.child = Child::SpawnFailed; }
            let failure = spawn_error(error)?;
            if err.is_some() { terminal.err(format_args!("{}", failure.text)); }
            return Ok(failure);
        }
    };
    if let Some(call) = terminal.observation() { call.child = Child::Unknown; }
    let capture = std::thread::scope(|scope| {
        let result = match err {
            None => {
                // Count the complete stream even if the excerpt omits the middle.
                let mut reader = out.take(u64::MAX);
                let result = drain(&mut reader, ep);
                if let Some(call) = terminal.observation() {
                    call.input.stdout = u64::MAX - reader.limit();
                }
                if let Ok(Ok((text, _, truncated))) = &result
                    && let Some(meter) = terminal.meter() {
                    meter.input(u64::MAX - reader.limit(), (!truncated).then_some(text));
                }
                result
            }
            Some(err) => raw(scope, out, err, ep, terminal).map(Ok),
        };
        // Stop the writer before joining a reader still blocked on the other pipe.
        if result.is_err() {
            if let Some(call) = terminal.observation() { call.abort_requested = true; }
            let _killed = child.kill();
        }
        result
    });
    stage(terminal, Stage::Wait);
    let status = child.wait().map_err(|e| format!("wait for child: {e}"))?;
    let (termination, code) = termination(status)?;
    if let Some(call) = terminal.observation() {
        call.terminated(termination);
        call.stage = match &capture {
            Err(error) => error.get_ref().and_then(|e| e.downcast_ref::<FilterFailure>())
                .map_or(Stage::Capture, |fault| fault.0),
            Ok(Err(_)) => Stage::InvalidUtf8,
            Ok(Ok(_)) => Stage::Presentation,
        };
    }
    let (text, jumps, truncated) = capture
        .map_err(|e| format!("capture: {e} (child status {code})"))?
        .map_err(|at| format!("non-UTF-8 child output at byte offset {at} (child status {code})"))?;
    Ok(Output { text, jumps, termination, code, truncated })
}

fn drain(reader: impl Read, ep: Option<&Endpoint>) -> io::Result<Result<Captured, u64>> {
    let mut prefix = String::new();
    let mut overflow = None;
    let mut window = Window::default();
    let status = read_utf8(reader, |chunk| {
        if overflow.is_none() && prefix.len() + chunk.len() <= LIMIT {
            prefix.push_str(chunk);
            return Ok(());
        }
        if overflow.is_none() {
            overflow = Some(Filter::new(false)?);
        }
        if let Some(filter) = &mut overflow {
            if !prefix.is_empty() {
                // Start the scanner at byte zero, even when a PEM spans the cut.
                window.push(&filter.filter(ep, Some(&prefix))?);
                prefix = String::new();
            }
            window.push(&filter.filter(ep, Some(chunk))?);
        }
        Ok(())
    })?;
    if let Err(at) = status { return Ok(Err(at)); }
    if let Some(mut filter) = overflow {
        window.push(&filter.filter(ep, None)?);
        let (text, jumps) = window.finish();
        return Ok(Ok((text, jumps, true)));
    }
    Ok(Ok((prefix, Vec::new(), false)))
}

enum Packet {
    Chunk(OutputStream, String),
    End(OutputStream, u64),
}

fn raw<'s>(
    scope: &'s std::thread::Scope<'s, '_>, out: io::PipeReader, err: io::PipeReader,
    ep: Option<&'s Endpoint>, terminal: &mut dyn Terminal,
) -> io::Result<Captured> {
    let mut sample = String::new();
    let (send, recv) = std::sync::mpsc::sync_channel(4);
    let measure = terminal.observation().is_some();
    for (channel, reader) in [(OutputStream::Stdout, out), (OutputStream::Stderr, err)] {
        let tx = send.clone();
        std::thread::Builder::new().spawn_scoped(scope, move || {
            let mut reader = reader.take(u64::MAX);
            let result = pump(&mut reader, ep, |text| {
                let _sent = tx.send(Ok(Packet::Chunk(channel, text)));
            });
            match result {
                Err(error) => { let _sent = tx.send(Err(error)); }
                Ok(()) if measure => {
                    let _sent = tx.send(Ok(Packet::End(channel, u64::MAX - reader.limit())));
                }
                Ok(()) => (),
            }
        })?;
    }
    drop(send);
    for next in recv {
        match next? {
            Packet::End(stream, bytes) => if let Some(call) = terminal.observation() {
                match stream {
                    OutputStream::Stdout => call.input.stdout = bytes,
                    OutputStream::Stderr => call.input.stderr = bytes,
                }
            }
            Packet::Chunk(OutputStream::Stdout, text) => { terminal.out(format_args!("{text}")); }
            Packet::Chunk(OutputStream::Stderr, text) => {
                terminal.err(format_args!("{text}"));
                sample.push_str(&text);
                let cut = sample.ceil_char_boundary(sample.len().saturating_sub(2048));
                sample.drain(..cut);
            }
        }
    }
    Ok((sample, Vec::new(), false))
}

const RAW_DOCUMENT_LIMIT: usize = 1024 * 1024;

// Keep the original diagnostic intact across the reader thread boundary.
#[derive(Debug)]
struct FilterFailure(Stage, io::Error);

impl std::fmt::Display for FilterFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.1.fmt(f)
    }
}

impl std::error::Error for FilterFailure {}

fn pump(reader: impl Read, ep: Option<&Endpoint>, mut emit: impl FnMut(String)) -> io::Result<()> {
    let mut filter = Filter::new(super::io::agent_mode())?;
    let status = read_utf8(reader, |chunk| {
        let text = filter.filter(ep, Some(chunk))?;
        if !text.is_empty() { emit(text); }
        Ok(())
    })?;
    if let Err(at) = status {
        let error = io::Error::other(format!("non-UTF-8 child output at byte offset {at}"));
        return Err(io::Error::other(FilterFailure(Stage::InvalidUtf8, error)));
    }
    emit(filter.filter(ep, None)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::io::Cursor;

    #[test]
    fn truncation_drains_and_validates_the_omitted_suffix() -> io::Result<()> {
        let mut input = "ok\n".repeat(LIMIT / 3 + 100).into_bytes();
        let (text, _, truncated) = drain(Cursor::new(&input), None)?.expect("UTF-8 fixture");
        assert!(truncated && text.len() <= LIMIT && text.ends_with('\n'));
        let at = u64::try_from(input.len()).expect("fixture offset");
        input.push(0xff);
        assert_eq!(drain(Cursor::new(input), None)?, Err(at));
        let first = Cursor::new(b"abc\xe7");
        let next = Cursor::new(b"\x8c\xab");
        assert_eq!(drain(first.chain(next), None)?, Ok(("abc猫".into(), Vec::new(), false)));
        Ok(())
    }

    #[test]
    fn raw_json_crosses_read_boundaries_without_losing_field_roles() -> io::Result<()> {
        for padding in [0, 255, 257, 8192, 16385, 65536] {
            let json = format!(r#"{{"message":"{}","content":"{{\"token\":\"z91\"}}"}}"#, ".".repeat(padding));
            let (left, right) = json.as_bytes().split_at(json.len() - 6);
            let mut out = String::new();
            pump(Cursor::new(left).chain(Cursor::new(right)), None, |s|out.push_str(&s))?;
            assert!(!out.contains("z91") && out.contains("{{ref:sec_"));
            assert!(serde_json::from_str::<serde_json::Value>(&out).is_ok());
        }
        Ok(())
    }

    #[test]
    fn mixed_documents_ignore_pipe_splits() -> io::Result<()> {
        let input = "INFO start\n{\n\"nested\":[{\"clientSecret\":\"aQ7\",\n\"status\":503}]\n}\r\nWARN end\n";
        for cut in 0..=input.len() {
            let (left, right) = input.as_bytes().split_at(cut);
            let mut out = String::new();
            pump(Cursor::new(left).chain(Cursor::new(right)), None, |s| out.push_str(&s))?;
            assert!(!out.contains("aQ7") && out.contains("{{ref:sec_"), "split at {cut}");
            assert!(out.starts_with("INFO start\n") && out.ends_with("\r\nWARN end\n"));
            assert!(out.contains("503"));
        }
        Ok(())
    }

    #[test]
    fn a_broken_credential_is_not_plain_text() -> io::Result<()> {
        for suffix in ["", "\n]", ",\n"] {
            let src = format!("WARN\n{{\"clientSecret\":\"mQ7\"{suffix}");
            let mut out = String::new();
            let result = pump(Cursor::new(src), None, |s| out.push_str(&s));
            assert!(result.is_err() && !out.contains("mQ7"));
        }
        let mut out = String::new();
        pump(Cursor::new("[INFO] progress ["), None, |s| out.push_str(&s))?;
        assert_eq!(out, "[INFO] progress [");
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]
        #[test]
        fn pipe_preserves_interleaved_writes(streams in prop::collection::vec(any::<bool>(), 0..30), status in 0..64u8) {
            let mut script = String::new();
            let mut expected = String::new();
            for (i, stderr) in streams.iter().enumerate() {
                let fd = if *stderr { 2 } else { 1 };
                script.push_str(&format!("printf 'r{i} ' >&{fd}; "));
                expected.push_str(&format!("r{i} "));
            }
            script.push_str(&format!("exit {status}"));
            let mut child = Command::new("sh");
            child.args(["-c", &script]);
            let mut terminal = crate::shell::io::ShellIo::new(io::sink(), io::sink());
            let output = run(child, None, &mut terminal, OutputMode::Default)
                .map_err(TestCaseError::fail)?;
            prop_assert_eq!(output.code, status);
            prop_assert_eq!(output.text, expected);
            prop_assert!(!output.truncated);
        }
    }
}
