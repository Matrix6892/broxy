use super::*;
use broxy_logzoom::domain::window::CAPTURE_BYTES as LIMIT;
use drain::resolve_utf8_salvage;
use proptest::prelude::*;
use recovery::PresentationBinding;
use std::io::Cursor;

mod soundness;

fn drain(reader: impl Read, ep: Option<&Endpoint>) -> io::Result<Result<Captured, u64>> {
    match super::drain::drain(reader, ep) {
        DrainOutcome::Complete(captured) => Ok(Ok(captured)),
        DrainOutcome::InvalidUtf8 { offset, .. } => Ok(Err(offset)),
        DrainOutcome::Fault { failure, .. } => Err(io::Error::other(failure)),
    }
}

fn pump(reader: impl Read, ep: Option<&Endpoint>, emit: impl FnMut(String)) -> io::Result<()> {
    raw::pump(reader, ep, OutputStream::Stdout, emit).map_err(|e| match e {
        raw::PumpError::Fault { failure, .. } => io::Error::other(failure),
        raw::PumpError::Io(err) => err,
    })
}

#[test]
fn truncation_drains_and_validates_the_omitted_suffix() -> io::Result<()> {
    let mut input = "ok\n".repeat(LIMIT / 3 + 100).into_bytes();
    let captured = drain(Cursor::new(&input), None)?.expect("UTF-8 fixture");
    assert!(captured.truncated && captured.text.len() <= LIMIT && captured.text.ends_with('\n'));
    let at = u64::try_from(input.len()).expect("fixture offset");
    input.push(0xff);
    assert_eq!(drain(Cursor::new(input), None)?.err(), Some(at));
    let first = Cursor::new(b"abc\xe7");
    let next = Cursor::new(b"\x8c\xab");
    let small = drain(first.chain(next), None)?.expect("UTF-8");
    assert_eq!((small.text.as_str(), small.truncated), ("abc猫", false));
    Ok(())
}

#[test]
fn raw_json_crosses_read_boundaries_without_losing_field_roles() -> io::Result<()> {
    for padding in [0, 255, 257, 8192, 16385, 65536] {
        let json = format!(
            r#"{{"message":"{}","content":"{{\"token\":\"z91\"}}"}}"#,
            ".".repeat(padding)
        );
        let (left, right) = json.as_bytes().split_at(json.len() - 6);
        let mut out = String::new();
        pump(Cursor::new(left).chain(Cursor::new(right)), None, |s| {
            out.push_str(&s)
        })?;
        assert!(!out.contains("z91") && out.contains("{{ref:sec_"));
        assert!(serde_json::from_str::<serde_json::Value>(&out).is_ok());
    }
    Ok(())
}

#[test]
fn mixed_documents_ignore_pipe_splits() -> io::Result<()> {
    let input =
        "INFO start\n{\n\"nested\":[{\"clientSecret\":\"aQ7\",\n\"status\":503}]\n}\r\nWARN end\n";
    for cut in 0..=input.len() {
        let (left, right) = input.as_bytes().split_at(cut);
        let mut out = String::new();
        pump(Cursor::new(left).chain(Cursor::new(right)), None, |s| {
            out.push_str(&s)
        })?;
        assert!(
            !out.contains("aQ7") && out.contains("{{ref:sec_"),
            "split at {cut}"
        );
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

#[test]
fn overflow_invalid_utf8_salvages_a_window_without_claiming_a_prefix() -> Result<(), String> {
    let mut input = "ok\n".repeat(LIMIT / 3 + 100).into_bytes();
    let at = u64::try_from(input.len()).map_err(|e| e.to_string())?;
    input.push(0xff);
    let DrainOutcome::InvalidUtf8 { offset, salvage } =
        super::drain::drain(Cursor::new(input), None)
    else {
        return Err("expected invalid UTF-8 outcome".into());
    };
    assert_eq!(offset, at);
    let summary = resolve_utf8_salvage(salvage, None, IpcTermination::Success)
        .ok_or("expected safe triage salvage for clean overflow prefix")?;
    assert_eq!(summary.prefix_lines, None);
    assert!(summary.triage_json.contains("\"truncated\":true"));
    Ok(())
}

#[test]
fn salvage_rejects_open_json_pem_pure_jsonl_and_leaks() {
    let fact = "src/lib.rs:42:13: error[E0308]: mismatched types\n";
    let secret = concat!("sk_live_", "0123456789abcdefghijklmnop");
    let tok_key = "token";
    // Open multi-line JSON or PEM spanning into invalid UTF-8 MUST fail closed (None).
    let open_json = format!("{fact}{{\"{tok_key}\":\"{secret}\",\n");
    assert!(recovery::salvage_utf8_prefix(&open_json, None, IpcTermination::Success).is_none());
    let dashes = "-".repeat(5);
    let open_pem = format!("{fact}{dashes}BEGIN PRIVATE KEY{dashes}\nMIIE\n");
    assert!(recovery::salvage_utf8_prefix(&open_pem, None, IpcTermination::Success).is_none());
    // Pure JSONL MUST fail closed (None).
    assert!(recovery::salvage_utf8_prefix("42\ntrue\n\"x\"\n", None, IpcTermination::Success).is_none());
    // Mixed valid lines with a secret + E0308 salvage ONLY closed-world E0308 with ZERO secret!
    let clean = format!("{fact}INFO {tok_key}={secret}\n");
    let saved = recovery::salvage_utf8_prefix(&clean, None, IpcTermination::Success)
        .expect("closed mixed prefix");
    assert!(saved.triage_json.contains("E0308"));
    assert!(!saved.triage_json.contains(secret));
    assert!(!saved.triage_json.contains("{{ref:log_"));
    // Multi-line malformed presentation salvage stops strictly before open block.
    let multi = format!("{fact}INFO {{\n  \"{tok_key}\": \"{secret}\",\n  \"bad\": NaN\n}}\n");
    let saved = recovery::salvage_presentation_malformed(
        &multi,
        IpcTermination::Success,
        PresentationBinding::Offline,
    )
    .expect("strict pre-fault prefix");
    assert_eq!(saved.prefix_lines, Some(1));
    assert!(saved.triage_json.contains("E0308"));
    assert!(!saved.triage_json.contains(secret));
    // Pure broken document and clean non-failing text return None.
    assert!(
        recovery::salvage_presentation_malformed(
            &format!("{{\"{tok_key}\": NaN}}\n"),
            IpcTermination::Success,
            PresentationBinding::Offline,
        )
        .is_none()
    );
    assert!(
        recovery::salvage_presentation_malformed(
            "ok\n",
            IpcTermination::Success,
            PresentationBinding::Offline,
        )
        .is_none()
    );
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

#[test]
fn capture_lease_keepalive_pings_only_when_idle_and_aborts_on_drop() -> io::Result<()> {
    use std::{
        io::{BufRead, BufReader, Write},
        os::unix::net::UnixListener,
        sync::{Arc, atomic::{AtomicBool, Ordering}},
        thread,
        time::{Duration, Instant},
    };
    let tmp = tempfile::tempdir()?;
    let sock = tmp.path().join("ka.sock");
    let listener = UnixListener::bind(&sock)?;
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let server = thread::spawn(move || -> io::Result<Vec<String>> {
        let mut ops = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !stop_flag.load(Ordering::Relaxed) && Instant::now() < deadline {
            match listener.accept() {
                Ok((mut conn, _)) => {
                    conn.set_read_timeout(Some(Duration::from_secs(1)))?;
                    let mut line = String::new();
                    BufReader::new(&conn).read_line(&mut line)?;
                    let val: serde_json::Value = serde_json::from_str(line.trim())
                        .map_err(io::Error::other)?;
                    let op = val["op"].as_str().unwrap_or("").to_owned();
                    let empty = val["chunk"].as_str() == Some("");
                    ops.push(format!("{op}:{empty}"));
                    writeln!(conn, r#"{{"status":"ok"}}"#)?;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(ops)
    });

    let target = super::super::endpoint::KeepaliveTarget::new(sock, None);
    // 1) Short command (< interval): zero keepalive pings, zero aborts when disarmed.
    let short_id = broxy_proxy::CaptureId::from_entropy([1; 16]);
    let short = keepalive::CaptureLease::start_with_interval(
        target.clone(),
        short_id,
        Duration::from_millis(400),
    );
    short.disarm();

    // 2) Long idle pause (> interval) then drop without disarm: sends empty pings + CaptureAbort.
    let idle_id = broxy_proxy::CaptureId::from_entropy([2; 16]);
    let idle = keepalive::CaptureLease::start_with_interval(
        target,
        idle_id,
        Duration::from_millis(30),
    );
    thread::sleep(Duration::from_millis(120));
    drop(idle);

    stop.store(true, Ordering::Relaxed);
    let ops = server.join().map_err(|_| io::Error::other("server panicked"))??;
    let pings = ops.iter().filter(|s| s.as_str() == "capture_chunk:true").count();
    let aborts = ops.iter().filter(|s| s.as_str() == "capture_abort:false").count();
    assert!(pings >= 2, "expected >= 2 idle pings, got {ops:?}");
    assert_eq!(aborts, 1, "expected 1 abort on drop, got {ops:?}");
    Ok(())
}
