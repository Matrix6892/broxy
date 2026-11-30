//! Both file descriptors feed one kernel pipe. Keep a bounded UTF-8 prefix and drain to EOF.
use broxy_proxy::IpcTermination;
use std::{
    io::{self, Read},
    os::unix::process::ExitStatusExt,
    process::{Command, ExitStatus, Stdio},
};

// Six JSON escape bytes per input byte still fit the 4 MiB IPC frame.
const LIMIT: usize = 512 * 1024;

pub struct Output {
    pub text: String,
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
    })
}

pub fn run(mut command: Command) -> Result<Output, String> {
    let (reader, writer) = io::pipe().map_err(|e| e.to_string())?;
    let stderr = writer.try_clone().map_err(|e| e.to_string())?;
    command.stdin(Stdio::null()).stdout(writer).stderr(stderr);
    let child = command.spawn();
    drop(command); // Command retains both writers even after a successful spawn.
    let mut child = match child {
        Ok(child) => child,
        Err(error) => return spawn_error(error),
    };
    let capture = drain(reader);
    if capture.is_err() {
        let _killed = child.kill();
    }
    let status = child.wait().map_err(|e| format!("wait for child: {e}"))?;
    let (termination, code) = termination(status)?;
    let (text, truncated) = capture
        .map_err(|e| format!("capture: {e}"))?
        .map_err(|at| {
            format!("non-UTF-8 child output at byte offset {at} (child status {code})")
        })?;
    Ok(Output {
        text,
        termination,
        code,
        truncated,
    })
}

fn drain(mut reader: impl Read) -> io::Result<Result<(String, bool), u64>> {
    let mut buf = [0u8; 16384];
    let mut text = String::new();
    let mut truncated = false;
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
                io::copy(&mut reader, &mut io::sink())?;
                return Ok(Err(
                    offset + u64::try_from(e.valid_up_to()).map_err(io::Error::other)?
                ));
            }
            Err(e) => {
                let prefix = chunk
                    .get(..e.valid_up_to())
                    .ok_or_else(|| io::Error::other("invalid UTF-8 prefix length"))?;
                std::str::from_utf8(prefix).map_err(io::Error::other)?
            }
        };
        let len = valid.len();
        if !truncated {
            let retain = valid.floor_char_boundary((LIMIT - text.len()).min(len));
            text.push_str(
                valid
                    .get(..retain)
                    .ok_or_else(|| io::Error::other("invalid UTF-8 prefix boundary"))?,
            );
            truncated = retain < len;
        }
        offset += u64::try_from(len).map_err(io::Error::other)?;
        carry = end - len;
        buf.copy_within(len..end, 0);
    }
    if carry != 0 {
        return Ok(Err(offset));
    }
    if truncated {
        // A partial credential at the cut may be too short for the scanner to recognize.
        text.truncate(text.rfind('\n').map_or(0, |last| last + 1));
    }
    Ok(Ok((text, truncated)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::io::Cursor;

    #[test]
    fn truncation_drains_and_validates_the_omitted_suffix() -> io::Result<()> {
        let mut input = "ok\n".repeat(LIMIT / 3 + 100).into_bytes();
        let (text, truncated) = drain(Cursor::new(&input))?.expect("UTF-8 fixture");
        assert!(truncated && text.len() <= LIMIT && text.ends_with('\n'));
        let at = u64::try_from(input.len()).expect("fixture offset");
        input.push(0xff);
        assert_eq!(drain(Cursor::new(input))?, Err(at));
        let first = Cursor::new(b"abc\xe7");
        let next = Cursor::new(b"\x8c\xab");
        assert_eq!(drain(first.chain(next))?, Ok(("abc猫".into(), false)));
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
            let output = run(child).map_err(TestCaseError::fail)?;
            prop_assert_eq!(output.code, status);
            prop_assert_eq!(output.text, expected);
            prop_assert!(!output.truncated);
        }
    }
}
