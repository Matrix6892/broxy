//! End-to-end tests for `broxy log slice --raw`, `broxy log grep --raw`,
//! `broxy run --raw`, and compact single-line JSON passthrough.

use broxy_logzoom::{COMPACT_JSON_PASSTHROUGH_MAX_BYTES, is_compact_json_line};
use broxy_proxy::{IpcServer, SessionDaemon};
use std::{
    error::Error,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir)
        .env("XDG_RUNTIME_DIR", dir)
        .current_dir(dir);
    cmd
}

fn success(out: Output) -> Result<String> {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8(out.stdout)?)
}

fn validate_json_stdin(dir: &Path, payload: &str) -> Result<Output> {
    let mut child = cli(dir)
        .args(["validate", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(payload.as_bytes())?;
    }
    Ok(child.wait_with_output()?)
}

fn extract_log_ref(digest: &str) -> Option<String> {
    let start = digest.find("{{ref:log_")?;
    let tail = digest.get(start..)?;
    let end = tail.find("}}")? + 2;
    tail.get(..end).map(str::to_owned)
}

#[test]
fn compact_single_line_json_passes_through_and_redacts_secrets() -> Result {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;

    let secret = concat!("sk_live_", "0123456789abcdefghijklmnop");
    let json = format!(
        r#"{{"verdict":"PASS","token":"{secret}","pad":"{}"}}"#,
        "x".repeat(3_480)
    );
    assert!(json.len() > 3_500 && json.len() < COMPACT_JSON_PASSTHROUGH_MAX_BYTES);

    for socket in ["absent", "live"] {
        let out = success(
            cli(dir)
                .args(["run", "--socket", socket, "--", "printf", "%s\n", &json])
                .output()?,
        )?;
        assert!(
            !out.contains(secret),
            "secret leaked on socket={socket}: {out}"
        );
        assert!(
            out.contains("{{ref:sec_"),
            "expected redacted secret handle on socket={socket}"
        );
        assert!(
            !out.contains("{{ref:log_"),
            "compact 3.5 KiB JSON should not be folded into a log digest"
        );
        let validated = validate_json_stdin(dir, &out)?;
        assert!(
            validated.status.success(),
            "stdout was not valid JSON: {}",
            String::from_utf8_lossy(&validated.stdout)
        );
    }

    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn log_slice_raw_recovers_large_json_and_discloses_truncation_on_stderr() -> Result {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;

    let secret = concat!("sk_live_", "9876543210zyxwvutsrqponmlk");
    let large_json = format!(
        r#"{{"verdict":"PASS","token":"{secret}","items":"{}"}}"#,
        "y".repeat(24 * 1024)
    );

    let digest = success(
        cli(dir)
            .args(["run", "--socket", "live", "--", "printf", "%s\n", &large_json])
            .output()?,
    )?;
    let handle = extract_log_ref(&digest).ok_or("expected compressed log handle")?;

    let numbered = success(
        cli(dir)
            .args(["log", "slice", "--socket", "live", &handle, "1..1"])
            .output()?,
    )?;
    assert!(numbered.starts_with("1: {"));
    assert!(!validate_json_stdin(dir, &numbered)?.status.success());

    let raw_out = cli(dir)
        .args(["log", "slice", "--socket", "live", "--raw", &handle, "1..1"])
        .output()?;
    assert!(raw_out.stderr.is_empty());
    let raw_json = success(raw_out)?;
    assert!(!raw_json.contains(secret), "secret leaked in log slice --raw");
    assert!(raw_json.contains("{{ref:sec_"));
    assert!(raw_json.starts_with("{\"verdict\":\"PASS\""));
    let validated = validate_json_stdin(dir, &raw_json)?;
    assert!(
        validated.status.success(),
        "raw slice failed json validation: {}",
        String::from_utf8_lossy(&validated.stdout)
    );

    // Truncated capture: --raw keeps stdout pure and emits truncation notice on stderr.
    let clipped_digest = success(
        cli(dir)
            .args(["run", "--socket", "live", "--", "yes row | head -n 150000"])
            .output()?,
    )?;
    let clipped_handle =
        extract_log_ref(&clipped_digest).ok_or("expected handle for truncated log")?;
    let trunc_raw = cli(dir)
        .args([
            "log",
            "slice",
            "--socket",
            "live",
            "--raw",
            &clipped_handle,
            "1..200000",
        ])
        .output()?;
    assert!(trunc_raw.status.success());
    let trunc_stdout = String::from_utf8(trunc_raw.stdout)?;
    let trunc_stderr = String::from_utf8(trunc_raw.stderr)?;
    assert!(!trunc_stdout.contains("[broxy log truncated:"));
    assert!(trunc_stdout.starts_with("row\nrow\n"));
    assert!(trunc_stderr.contains("[broxy log truncated: retained lines 1..="));

    // log grep vs log grep --raw
    let multi = "alpha\nneedle one\nbeta\nneedle two\n".repeat(40);
    let multi_digest = success(
        cli(dir)
            .args(["run", "--socket", "live", "--", "printf", "%s", &multi])
            .output()?,
    )?;
    let multi_handle = extract_log_ref(&multi_digest).ok_or("expected multi-line handle")?;
    let grep_num = success(
        cli(dir)
            .args([
                "log",
                "grep",
                "--socket",
                "live",
                "--limit",
                "2",
                &multi_handle,
                "needle",
            ])
            .output()?,
    )?;
    assert_eq!(grep_num, "2: needle one\n4: needle two\n");
    let grep_raw = success(
        cli(dir)
            .args([
                "log",
                "grep",
                "--socket",
                "live",
                "--limit",
                "2",
                "--raw",
                &multi_handle,
                "needle",
            ])
            .output()?,
    )?;
    assert_eq!(grep_raw, "needle one\nneedle two\n");

    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn run_raw_preserves_stdout_on_failure_and_keeps_security_guards() -> Result {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;

    let secret = concat!("sk_live_", "11223344556677889900abcdef");
    let big_fail_json = format!(
        r#"{{"verdict":"FAIL","token":"{secret}","detail":"{}"}}"#,
        "z".repeat(24 * 1024)
    );
    let script = format!("printf '%s\\n' '{big_fail_json}'; exit 1");

    let out = cli(dir)
        .args(["run", "--socket", "live", "--raw", "--shell", "--", &script])
        .output()?;
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8(out.stdout)?;
    assert!(!stdout.contains(secret), "secret leaked in run --raw");
    assert!(stdout.contains("{{ref:sec_"));
    assert!(!stdout.starts_with("FAILED"));
    let validated = validate_json_stdin(dir, &stdout)?;
    assert!(validated.status.success());

    // AST guard still blocks destructive commands under --raw.
    let blocked = cli(dir)
        .args(["run", "--socket", "live", "--raw", "--", "rm", "-rf", "/"])
        .output()?;
    assert_eq!(blocked.status.code(), Some(2));
    assert!(String::from_utf8(blocked.stderr)?.contains("BLOCKED"));

    // --raw is rejected on unrelated IPC commands.
    for bad in [&["burn", "--raw"][..], &["stats", "--raw"]] {
        let res = cli(dir).args(bad).output()?;
        assert_eq!(res.status.code(), Some(2), "{bad:?}");
    }

    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn compact_json_detector_agrees_with_serde_json() {
    let cases = [
        "{}",
        "[]",
        r#"{"k":[1,2,-3.5e-2,true,false,null,"a\"b\\c\/d\b\f\n\r\t\u0041\uD83D\uDE80"]}"#,
        r#"[{"nested":{"empty":{},"arr":[]}}]"#,
        r#"{"trailing":1,}"#,
        r#"[1,2,]"#,
        r#"{"bad_escape":"\q"}"#,
        r#"{"lone_high":"\uD800"}"#,
        r#"{"lone_low":"\uDC00"}"#,
        r#"{"bad_num":01}"#,
        r#"{"bad_frac":1.}"#,
        r#"{"bad_exp":1e+}"#,
        r#"{"ctrl":"a\u0000b"}"#,
        r#"{"raw_ctrl":"a"#,
        r#"{"two":1}{"objs":2}"#,
        r#"{"unclosed":[1,2}"#,
    ];
    for case in cases {
        let serde_container = serde_json::from_str::<serde_json::Value>(case)
            .is_ok_and(|v| v.is_object() || v.is_array());
        assert_eq!(
            is_compact_json_line(case),
            serde_container,
            "mismatch on {case:?}"
        );
    }
}

#[test]
fn raw_pipeline_separates_channels_and_keeps_large_records() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;
    let json = format!("[\"{}\"]\n", "abc ".repeat(150_000));
    std::fs::write(dir.join("data"), &json)?;
    for socket in ["absent", "live"] {
        let out = cli(dir).args(["run", "--socket", socket, "--raw", "--shell", "--",
            "printf warning >&2; cat data; exit 7"]).output()?;
        assert_eq!(out.status.code(), Some(7));
        assert_eq!(out.stderr, b"warning");
        assert_eq!(out.stdout.len(), json.len());
        assert!(out.stdout == json.as_bytes());
        let out = cli(dir).args(["run", "--socket", socket, "--raw", "--stdin", "--", "cat", "-"])
            .stdin(std::fs::File::open(dir.join("data"))?).output()?;
        assert!(out.status.success() && out.stderr.is_empty());
        assert!(out.stdout == json.as_bytes());
    }
    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn long_build_preserves_cause_context_tail_and_redaction() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;
    let pad = "building\n".repeat(70_000);
    let secret = concat!("sk_live_", "0123456789abcdefghijklmnop");
    let log = format!("{pad}error: MIDDLE {secret}\n  --> src/start.rs:5\n{pad}panic: FINAL_CAUSE\n");
    std::fs::write(dir.join("build"), log)?;
    for socket in ["absent", "live"] {
        let out = cli(dir).args(["run","--socket",socket,"--shell","--","cat build; exit 7"]).output()?;
        assert_eq!(out.status.code(), Some(7));
        let summary = String::from_utf8(out.stdout)?;
        for part in ["MIDDLE", "src/start.rs:5", "FINAL_CAUSE", "70001", "140003", "capture truncated"] {
            assert!(summary.contains(part), "missing {part} in {summary}");
        }
        assert!(!summary.contains(secret));
        if socket == "live" {
            let handle = extract_log_ref(&summary).ok_or("missing log reference")?;
            let hits = success(cli(dir).args(["log","grep","--socket",socket,&handle,"FINAL_CAUSE"]).output()?)?;
            assert_eq!(hits, "140003: panic: FINAL_CAUSE\n");
            let slice = success(cli(dir).args(["log","slice","--socket",socket,&handle,"70001..70002"]).output()?)?;
            assert!(slice.starts_with("70001: error: MIDDLE ") && slice.contains("70002:   --> src/start.rs:5"));
            assert!(!slice.contains(secret));
            let gap = cli(dir).args(["log","slice","--raw","--socket",socket,&handle,"60001..60003"]).output()?;
            assert!(gap.status.success() && gap.stdout.is_empty());
            assert!(String::from_utf8(gap.stderr)?.contains("retained lines"));
            let all = cli(dir).args(["log","slice","--raw","--socket",socket,&handle,"1..140003"]).output()?;
            assert!(all.status.success() && all.stdout.len() <= 512 * 1024);
            assert!(String::from_utf8(all.stderr)?.contains("70001..=70004"));
        }
    }
    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn raw_input_is_explicit_and_bad_bytes_never_report_success() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    std::fs::write(dir.join("input"), "not implicitly inherited")?;
    let out = cli(dir).args(["run", "--raw", "--", "cat", "-"])
        .stdin(std::fs::File::open(dir.join("input"))?).output()?;
    assert!(out.status.success() && out.stdout.is_empty());
    let out = cli(dir).args(["run", "--stdin", "--", "touch", "marker"]).output()?;
    assert_eq!(out.status.code(), Some(2));
    assert!(!dir.join("marker").exists());
    let missing = cli(dir).args(["run", "--raw", "--exec", "--", "./missing"]).output()?;
    assert_eq!(missing.status.code(), Some(127));
    assert!(missing.stdout.is_empty());
    assert_eq!(String::from_utf8(missing.stderr)?.matches("spawn command").count(), 1);
    let out = cli(dir).args(["run", "--raw", "--shell", "--", "printf 'bad\\377' >&2; exit 9"]).output()?;
    assert_eq!(out.status.code(), Some(2));
    let error = String::from_utf8(out.stderr)?;
    assert!(error.contains("offset 3") && error.contains("status 9"));
    Ok(())
}

#[test]
fn raw_streams_redact_across_read_boundaries_and_resolve_in_scope() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("broxy.sock"), daemon.client())?;
    let sha = "0123456789abcdef".repeat(4);
    let input = format!("{}sk_li\x1b[32mve_0123456789abcdefghijklmnop\n{sha}\n", " ".repeat(16380));
    std::fs::write(dir.join("tokens"), input)?;
    let mut cmd = cli(dir);
    let out = cmd.env("BROXY_SESSION_ID","raw_test").args(["run","--raw","--shell","--",
        "cat tokens; cat tokens >&2"]).output()?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.stdout,out.stderr);
    let text = String::from_utf8(out.stdout)?;
    assert!(text.contains("{{ref:sec_") && !text.contains("abcdefghijklmnop"));
    let handle = text.lines().last().ok_or("no SHA")?;
    assert!(handle.starts_with("{{ref:sha_"));
    let eq = |scope| cli(dir).env("BROXY_SESSION_ID",scope).args(["eq",handle,&sha]).output();
    assert!(eq("raw_test")?.status.success());
    assert!(!eq("other")?.status.success());
    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn scanned_file_and_recovered_log_share_the_same_private_labels() -> Result {
    let tmp = tempfile::tempdir_in("/tmp")?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;
    let line = r#"{"label":"Private Workstation","status":"reachable","hostname":"mintbox"}"#;
    let mut scan = cli(dir)
        .args(["scan", "--socket", "live"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    scan.stdin
        .take()
        .ok_or("missing input")?
        .write_all(line.as_bytes())?;
    let masked = success(scan.wait_with_output()?)?;
    assert!(!masked.contains("Private") && !masked.contains("mintbox"));
    assert_eq!(masked.matches("{{ref:sec_").count(), 2);
    let body = format!("{line}\n{}", "more\n".repeat(8000));
    let summary = success(
        cli(dir)
            .args(["run", "--socket", "live", "--", "printf", "%s", &body])
            .output()?,
    )?;
    let log = extract_log_ref(&summary).ok_or("missing log")?;
    let slice = success(
        cli(dir)
            .args(["log", "slice", "--socket", "live", "--raw", &log, "1..1"])
            .output()?,
    )?;
    assert_eq!(slice.trim(), masked.trim());
    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}
