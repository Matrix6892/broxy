//! Default capture preserves write order. Raw pipelines keep the descriptors independent.
mod stream;
use stream::{Filter, read_utf8};
use super::{endpoint::Endpoint, io::{OutputStream, Terminal}};
use broxy_logzoom::domain::window::{Window, CAPTURE_BYTES as LIMIT};
use crate::domain::args::OutputMode;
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
        OutputMode::Default => (None, stdout.try_clone().map_err(|e| e.to_string())?),
        OutputMode::Raw | OutputMode::RawWithStdin => {
            let (reader, writer) = io::pipe().map_err(|e| e.to_string())?;
            (Some(reader), writer)
        }
    };
    if mode != OutputMode::RawWithStdin { command.stdin(Stdio::null()); }
    let child = command.stdout(stdout).stderr(stderr).spawn();
    drop(command); // Release both writers so readers can observe EOF.
    let mut child = match child {
        Ok(child) => child,
        Err(error) => {
            let failure = spawn_error(error)?;
            if err.is_some() { terminal.err(format_args!("{}", failure.text)); }
            return Ok(failure);
        }
    };
    let capture = std::thread::scope(|scope| {
        let result = match err {
            None => {
                // Count the complete stream even if the excerpt omits the middle.
                let mut reader = out.take(u64::MAX);
                let result = drain(&mut reader, ep);
                if let Ok(Ok((text, _, truncated))) = &result
                    && let Some(meter) = terminal.meter() {
                    meter.input(u64::MAX - reader.limit(), (!truncated).then_some(text));
                }
                result
            }
            Some(err) => raw(scope, out, err, ep, terminal).map(Ok),
        };
        // Stop the writer before joining a reader still blocked on the other pipe.
        if result.is_err() { let _killed = child.kill(); }
        result
    });
    let status = child.wait().map_err(|e| format!("wait for child: {e}"))?;
    let (termination, code) = termination(status)?;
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
            overflow = Some(Filter::new()?);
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

fn raw<'s>(
    scope: &'s std::thread::Scope<'s, '_>, out: io::PipeReader, err: io::PipeReader,
    ep: Option<&'s Endpoint>, terminal: &mut dyn Terminal,
) -> io::Result<Captured> {
    let mut sample = String::new();
    let (send, recv) = std::sync::mpsc::sync_channel(4);
    for (channel, reader) in [(OutputStream::Stdout, out), (OutputStream::Stderr, err)] {
        let tx = send.clone();
        std::thread::Builder::new().spawn_scoped(scope, move || {
            let result = pump(reader, ep, |text| { let _sent = tx.send(Ok((channel, text))); });
            if let Err(error) = result { let _sent = tx.send(Err(error)); }
        })?;
    }
    drop(send);
    for next in recv {
        match next? {
            (OutputStream::Stdout, text) => { terminal.out(format_args!("{text}")); }
            (OutputStream::Stderr, text) => {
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

fn document_start(prefix: &str) -> bool {
    let head = prefix.trim_start();
    if !head.is_empty() && !head.starts_with(['{', '[', '\x1b']) {
        return false;
    }
    let plain = broxy_logzoom::strip_ansi(head);
    let lead = plain.trim_start();
    if lead.is_empty() { return true; }
    if !lead.starts_with(['{', '[']) { return false; }
    // An incomplete document may still be valid. An [INFO] log is already text.
    match serde_json::from_str::<&serde_json::value::RawValue>(lead) {
        Ok(_) => true,
        Err(e) => e.is_eof(),
    }
}

fn structured_prefix(ep: Option<&Endpoint>, prefix: String) -> io::Result<String> {
    let plain = broxy_logzoom::strip_ansi(&prefix);
    if !plain.trim_start().starts_with(['{', '[']) || serde_json::from_str::<&serde_json::value::RawValue>(&plain).is_err() {
        return Ok(prefix);
    }
    match ep {
        Some(ep) => ep.text(&broxy_proxy::IpcRequest::Redact { text: plain }),
        None => super::runner::local_redact(&plain, &broxy_scanner::ScanPolicy::default()),
    }.map_err(io::Error::other)
}

fn pump(reader: impl Read, ep: Option<&Endpoint>, mut emit: impl FnMut(String)) -> io::Result<()> {
    let mut filter = Filter::new()?;
    // Check at geometrically spaced lengths so one-byte reads still cost O(n).
    // Never downgrade a possible oversized agent document to plain text.
    let mut pending = Some(String::new());
    let mut probe = 0;
    let status = read_utf8(reader, |chunk| {
        if let Some(mut prefix) = pending.take() {
            prefix.push_str(chunk);
            let inspect = prefix.len() >= probe || prefix.len() > RAW_DOCUMENT_LIMIT;
            if !inspect || document_start(&prefix) {
                if prefix.len() <= RAW_DOCUMENT_LIMIT {
                    if inspect { probe = 2 * prefix.len(); }
                    pending = Some(prefix);
                    return Ok(());
                }
                if super::io::agent_mode() {
                    return Err(io::Error::other("raw JSON exceeds 1 MiB agent limit"));
                }
            }
            let text = filter.filter(ep, Some(&prefix))?;
            if !text.is_empty() { emit(text); }
            return Ok(());
        }
        let text = filter.filter(ep, Some(chunk))?;
        if !text.is_empty() { emit(text); }
        Ok(())
    })?;
    if let Err(at) = status {
        return Err(io::Error::other(format!("non-UTF-8 child output at byte offset {at}")));
    }
    if let Some(prefix) = pending && !prefix.is_empty() {
        // Retain the stream's minimum policy even if a manual daemon is less strict.
        let doc = structured_prefix(ep, prefix)?;
        let text = filter.filter(ep, Some(&doc))?;
        if !text.is_empty() { emit(text); }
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
