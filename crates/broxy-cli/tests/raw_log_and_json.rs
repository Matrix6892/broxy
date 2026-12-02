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
