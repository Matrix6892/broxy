//! End-to-end verification of `--raw` physical delivered-byte accounting (Blocker 5) and
//! bounded filter-refusal child settlement with separated signal/stop reporting (Blocker 6).

use std::{
    error::Error,
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

mod support;

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

const SECRET_TOKEN: &str = concat!("sk_live_", "0123456789abcdefghijklmnop");
const TOK_KEY: &str = "token";

struct Dirs {
    root: PathBuf,
    home: PathBuf,
    runtime: PathBuf,
    state: PathBuf,
}

fn setup_dirs(base: &Path) -> Result<Dirs> {
    let root = base.join("repo");
    let home = base.join("usrdir");
    let runtime = base.join("run");
    let state = base.join("state");
    fs::create_dir_all(root.join(".git"))?;
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&runtime)?;
    fs::create_dir_all(&state)?;
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700))?;
    Ok(Dirs {
        root,
        home,
        runtime,
        state,
    })
}

fn cli(dirs: &Dirs, agent: bool) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.current_dir(&dirs.root)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &dirs.home)
        .env("XDG_RUNTIME_DIR", &dirs.runtime)
        .env("XDG_STATE_HOME", &dirs.state)
        .env("BROXY_SESSION_MODE", "manual")
        .env("BROXY_FEEDBACK", "0")
        .env("BROXY_EFFICIENCY", "0");
    if agent {
        cmd.env("BROXY_AGENT", "1");
    }
    cmd
}

fn pid_is_alive(pid: &str) -> Result<bool> {
    let status = Command::new("kill").args(["-0", pid.trim()]).status()?;
    Ok(status.success())
}

fn read_at_least(reader: &mut impl Read, min_bytes: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while buf.len() < min_bytes {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(chunk.get(..n).ok_or("invalid read slice")?);
    }
    Ok(buf)
}

type Delivery = (Option<i32>, Vec<u8>, Vec<u8>, Duration);

/// Spawns `broxy run --raw --stdin`, waits until `stdout` delivers at least `wait_stdout` bytes
/// and `stderr` delivers at least `wait_stderr` bytes, then releases the child via stdin EOF.
fn run_raw_synced(
    dirs: &Dirs,
    agent: bool,
    script: &str,
    wait_stdout: usize,
    wait_stderr: usize,
) -> Result<Delivery> {
    let mut proc = cli(dirs, agent)
        .args(["run", "--raw", "--stdin", "--shell", "--", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = proc.stdin.take().ok_or("missing stdin")?;
    let mut stdout = proc.stdout.take().ok_or("missing stdout")?;
    let mut stderr = proc.stderr.take().ok_or("missing stderr")?;

    let mut out_buf = read_at_least(&mut stdout, wait_stdout)?;
    let mut err_buf = read_at_least(&mut stderr, wait_stderr)?;
    let release_at = Instant::now();
    let _ = stdin.write_all(b"\n");
    drop(stdin);

    stdout.read_to_end(&mut out_buf)?;
    stderr.read_to_end(&mut err_buf)?;
    let status = proc.wait()?;
    Ok((status.code(), out_buf, err_buf, release_at.elapsed()))
}

#[test]
fn raw_cross_stream_and_both_stream_emitted_bytes_match_delivered_without_telemetry() -> Result {
    let tmp = support::runtime()?;
    let dirs = setup_dirs(tmp.path())?;

    // 1a) Blocker 5 exact reproducer: 22,500 safe stdout bytes delivered, then 0xff on stderr.
    let safe_22500 = "safe row\n".repeat(2_500);
    assert_eq!(safe_22500.len(), 22_500);
    fs::write(dirs.root.join("safe_22500"), &safe_22500)?;
    let (code, out_bytes, err_bytes, _) = run_raw_synced(
        &dirs,
        false,
        "cat safe_22500; exec 1>&-; read _; printf '\\377' >&2",
        22_500,
        0,
    )?;
    assert_eq!(code, Some(2));
    assert_eq!(out_bytes.len(), 22_500);
    let stderr = String::from_utf8(err_bytes)?;
    assert!(stderr.contains("output=partial_stream"), "{stderr}");
    assert!(stderr.contains("stream=stdout, emitted_bytes=22500"), "{stderr}");
    assert!(stderr.contains("child=exit_zero(0)"), "{stderr}");
    assert!(stderr.contains("stop_requested=false"), "{stderr}");
    assert!(!stderr.contains("output=refused_none"), "{stderr}");

    // 1b) Open-stdout variant (StreamScanner lookahead holds trailing bytes until EOF):
    //     reported count must match the exact bytes physically written to stdout.
    let (code, open_out, open_err_bytes, _) = run_raw_synced(
        &dirs,
        false,
        "cat safe_22500; read _; printf '\\377' >&2",
        16_384,
        0,
    )?;
    assert_eq!(code, Some(2));
    assert!(open_out.len() >= 16_384 && open_out.len() <= 22_500);
    let open_err = String::from_utf8(open_err_bytes)?;
    assert!(
        open_err.contains(&format!(
            "stream=stdout, emitted_bytes={}",
            open_out.len()
        )),
        "expected exact {} in {open_err}",
        open_out.len()
    );

    // 2) Reverse cross-stream: safe stderr bytes delivered, then 0xff on stdout.
    let stderr_safe = "warn-line\n".repeat(100);
    fs::write(dirs.root.join("stderr_safe"), &stderr_safe)?;
    let (code, rev_out, rev_err_bytes, _) = run_raw_synced(
        &dirs,
        false,
        "cat stderr_safe >&2; exec 2>&-; read _; printf '\\377'",
        0,
        stderr_safe.len(),
    )?;
    assert_eq!(code, Some(2));
    assert!(rev_out.is_empty());
    let rev_err = String::from_utf8(rev_err_bytes)?;
    let (rev_prefix, rev_receipt) = rev_err
        .split_once("broxy: ")
        .ok_or_else(|| format!("missing broxy receipt in {rev_err}"))?;
    assert_eq!(rev_prefix.len(), stderr_safe.len());
    assert!(rev_receipt.contains("output=partial_stream"), "{rev_receipt}");
    assert!(
        rev_receipt.contains(&format!("stream=stderr, emitted_bytes={}", rev_prefix.len())),
        "{rev_receipt}"
    );

    // 3) Both streams deliver redacted output before stderr fault; secret stays redacted.
    let secret_stdout = format!("ok {TOK_KEY}={SECRET_TOKEN}\n");
    let secret_stderr = format!("err {TOK_KEY}={SECRET_TOKEN}\n{}", "pad-err\n".repeat(100));
    fs::write(dirs.root.join("sec_out"), &secret_stdout)?;
    fs::write(dirs.root.join("sec_err"), &secret_stderr)?;
    let (code, both_out_bytes, both_err_bytes, _) = run_raw_synced(
        &dirs,
        false,
        "cat sec_out; exec 1>&-; cat sec_err >&2; read _; printf '\\377' >&2",
        10,
        100,
    )?;
    assert_eq!(code, Some(2));
    let both_stdout = String::from_utf8(both_out_bytes)?;
    let both_stderr = String::from_utf8(both_err_bytes)?;
    assert!(!both_stdout.contains(SECRET_TOKEN) && !both_stderr.contains(SECRET_TOKEN));
    assert!(both_stdout.contains("{{ref:sec_"), "{both_stdout}");
    let (prefix_err, receipt) = both_stderr
        .split_once("broxy: ")
        .ok_or_else(|| format!("missing broxy receipt in {both_stderr}"))?;
    assert!(prefix_err.contains("{{ref:sec_"), "{prefix_err}");
    let expected_out = both_stdout.len();
    let expected_err = prefix_err.len();
    let expected_total = expected_out + expected_err;
    assert!(
        receipt.contains(&format!(
            "stream=both, emitted_bytes={expected_total}, stdout_emitted_bytes={expected_out}, stderr_emitted_bytes={expected_err}"
        )),
        "expected ({expected_out}, {expected_err}) in {receipt}"
    );
    Ok(())
}

#[test]
fn raw_agent_transform_and_dev_full_count_real_delivered_bytes() -> Result {
    let tmp = support::runtime()?;
    let dirs = setup_dirs(tmp.path())?;

    // 1) Agent mode transforms $REPO, $HOME, and compacts handles on BOTH streams with telemetry OFF.
    let sha = "0123456789abcdef".repeat(4);
    let repo_line = format!(
        "{}/alpha.rs\n{}/beta.rs\n{sha}\n",
        dirs.root.display(),
        dirs.home.display()
    );
    let err_line = format!("{}/warn.log\n{}", dirs.root.display(), "note\n".repeat(150));
    fs::write(dirs.root.join("agent_out"), &repo_line)?;
    fs::write(dirs.root.join("agent_err"), &err_line)?;
    let (code, agent_out_bytes, agent_err_bytes, _) = run_raw_synced(
        &dirs,
        true,
        "cat agent_out; exec 1>&-; cat agent_err >&2; read _; printf '\\377' >&2",
        30,
        100,
    )?;
    assert_eq!(code, Some(2));
    let stdout = String::from_utf8(agent_out_bytes)?;
    let stderr = String::from_utf8(agent_err_bytes)?;
    assert!(stdout.starts_with("$REPO/alpha.rs\n$HOME/beta.rs\n{{ref:sha_"), "{stdout}");
    assert!(!stdout.contains("|len="), "agent view must compact handles: {stdout}");
    assert!(!stdout.contains(&dirs.root.display().to_string()), "{stdout}");
    assert!(stdout.len() < repo_line.len());
    let (prefix_err, receipt) = stderr
        .split_once("broxy: ")
        .ok_or_else(|| format!("missing broxy receipt in {stderr}"))?;
    assert!(prefix_err.starts_with("$REPO/warn.log\n"), "{prefix_err}");
    assert!(!prefix_err.contains(&dirs.root.display().to_string()), "{prefix_err}");
    assert!(prefix_err.len() < err_line.len());
    let out_len = stdout.len();
    let err_len = prefix_err.len();
    let total = out_len + err_len;
    assert!(
        receipt.contains(&format!(
            "stream=both, emitted_bytes={total}, stdout_emitted_bytes={out_len}, stderr_emitted_bytes={err_len}"
        )),
        "post-agent byte count mismatch: {receipt}"
    );

    // 2) Redirected to /dev/full + filter fault -> 0 delivered bytes -> output=refused_none!
    #[cfg(target_os = "linux")]
    {
        fs::write(
            dirs.root.join("full_bad_json"),
            format!(
                "{}{{\"{TOK_KEY}\":\"{SECRET_TOKEN}\",\"bad\":NaN}}\n",
                "safe row\n".repeat(2_500)
            ),
        )?;
        for script in [
            "cat full_bad_json",
            "cat agent_out; exec 1>&-; printf '\\377' >&2",
            "printf x; exec 1>&-; sleep 0.25; printf '\\377' >&2",
        ] {
            let out = cli(&dirs, true)
                .args(["run", "--raw", "--shell", "--", script])
                .stdout(Stdio::from(File::options().write(true).open("/dev/full")?))
                .stderr(Stdio::piped())
                .output()?;
            assert_eq!(out.status.code(), Some(2), "{script}");
            let err = String::from_utf8(out.stderr)?;
            assert!(!err.contains(SECRET_TOKEN), "leaked secret: {err}");
            let refusal_line = err
                .lines()
                .find(|l| l.contains("protection=refused"))
                .ok_or_else(|| format!("missing refusal line in {err}"))?;
            assert!(
                refusal_line.contains("output=refused_none"),
                "expected refused_none on /dev/full for {script}: {refusal_line}"
            );
            assert!(
                !refusal_line.contains("emitted_bytes="),
                "positive emitted_bytes on /dev/full for {script}: {refusal_line}"
            );
        }
    }

    // 3) Ordinary `--raw` contract preserved: independent streams, redaction, exit code kept.
    let ok = cli(&dirs, true)
        .args([
            "run",
            "--raw",
            "--shell",
            "--",
            "cat agent_out; printf 'err-note\\n' >&2; exit 7",
        ])
        .output()?;
    assert_eq!(ok.status.code(), Some(7));
    let ok_stdout = String::from_utf8(ok.stdout)?;
    assert!(ok_stdout.starts_with("$REPO/alpha.rs\n$HOME/beta.rs\n{{ref:sha_"), "{ok_stdout}");
    assert_eq!(String::from_utf8(ok.stderr)?, "err-note\n");
    Ok(())
}

#[test]
fn definitive_encoding_fault_does_not_wait_for_open_descriptors() -> Result {
    let tmp = support::runtime()?;
    let dirs = setup_dirs(tmp.path())?;
    for mode in [None, Some("--triage"), Some("--raw")] {
        let start = Instant::now();
        let output = cli(&dirs, true)
            .arg("run")
            .args(mode)
            .args(["--shell", "--", "printf '\\377'; exec sleep 6"])
            .output()?;
        let err = String::from_utf8(output.stderr)?;
        assert!(start.elapsed() < Duration::from_secs(4), "{mode:?} {err}");
        assert_eq!(output.status.code(), Some(2), "{err}");
        assert!(err.contains("stop_requested=true"), "{err}");
        assert!(err.contains("reason=invalid_utf8"), "{err}");
    }
    Ok(())
}

#[test]
fn eof_refusal_with_closed_fds_and_60s_child_bounds_wait_and_reaps_process() -> Result {
    let tmp = support::runtime()?;
    let dirs = setup_dirs(tmp.path())?;

    // 1) Blocker 6 exact reproducer: 533,400 ordinary bytes + unclosed private JSON,
    //    child closes both stdout and stderr and sleeps 60s. Must terminate promptly and kill child.
    let payload = format!(
        "{}{{\"{TOK_KEY}\":\"{SECRET_TOKEN}\"",
        "ordinary row!\n".repeat(38_100)
    );
    assert!(payload.len() > 533_000);
    fs::write(dirs.root.join("eof_overflow"), &payload)?;
    let pid_file = dirs.root.join("overflow.pid");
    let script = format!(
        "echo $$ > '{}'; cat eof_overflow; exec 1>&- 2>&-; exec sleep 60",
        pid_file.display()
    );
    let started = Instant::now();
    let out = cli(&dirs, true)
        .args(["run", "--shell", "--", &script])
        .output()?;
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(5), "EOF refusal hung for {elapsed:?}");
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr)?;
    assert!(!stderr.contains(SECRET_TOKEN), "secret leaked: {stderr}");
    assert!(stderr.contains("child=signal(9)"), "{stderr}");
    assert!(stderr.contains("stop_requested=true"), "{stderr}");
    assert!(stderr.contains("reason=malformed_json"), "{stderr}");
    assert!(!stderr.contains("aborted_by_broxy"), "{stderr}");
    let child_pid = fs::read_to_string(&pid_file)?;
    assert!(!pid_is_alive(&child_pid)?, "child pid {child_pid} left running!");

    // 2) Single-pipe InvalidUtf8 + closed fds + 60s sleep: also bounded & killed.
    let utf8_pid = dirs.root.join("utf8.pid");
    let utf8_script = format!(
        "echo $$ > '{}'; printf 'ok\\n\\377'; exec 1>&- 2>&-; exec sleep 60",
        utf8_pid.display()
    );
    let started = Instant::now();
    let utf8_out = cli(&dirs, true)
        .args(["run", "--shell", "--", &utf8_script])
        .output()?;
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(utf8_out.status.code(), Some(2));
    let utf8_err = String::from_utf8(utf8_out.stderr)?;
    assert!(utf8_err.contains("child=signal(9)"), "{utf8_err}");
    assert!(utf8_err.contains("stop_requested=true"), "{utf8_err}");
    assert!(!pid_is_alive(&fs::read_to_string(&utf8_pid)?)?);

    // 3) --raw EOF refusal + closed fds + 60s sleep: synchronized stdout delivery, bounded & killed.
    let raw_pid = dirs.root.join("raw.pid");
    let raw_script = format!(
        "echo $$ > '{}'; printf 'hello\\n'; exec 1>&-; read _; printf '\\377' >&2; exec 2>&-; exec sleep 60",
        raw_pid.display()
    );
    let (code, raw_out, raw_err_bytes, elapsed) = run_raw_synced(
        &dirs,
        true,
        &raw_script,
        6,
        0,
    )?;
    assert!(elapsed < Duration::from_secs(5), "--raw EOF refusal hung for {elapsed:?}");
    assert_eq!(code, Some(2));
    assert_eq!(raw_out, b"hello\n");
    let raw_err = String::from_utf8(raw_err_bytes)?;
    assert!(raw_err.contains("child=signal(9)"), "{raw_err}");
    assert!(raw_err.contains("stop_requested=true"), "{raw_err}");
    assert!(raw_err.contains("stream=stdout, emitted_bytes=6"), "{raw_err}");
    assert!(!pid_is_alive(&fs::read_to_string(&raw_pid)?)?);
    Ok(())
}

#[test]
fn ordinary_exit_status_and_mid_stream_signal_separation_hold() -> Result {
    let tmp = support::runtime()?;
    let dirs = setup_dirs(tmp.path())?;

    // 1) Post-EOF refusal where child exits shortly after closing fds: ordinary status preserved.
    let payload = format!(
        "{}{{\"{TOK_KEY}\":\"{SECRET_TOKEN}\"",
        "ordinary row!\n".repeat(38_100)
    );
    fs::write(dirs.root.join("eof_overflow"), &payload)?;
    let fast_nz = cli(&dirs, true)
        .args([
            "run",
            "--shell",
            "--",
            "cat eof_overflow; exec 1>&- 2>&-; sleep 0.02; exit 7",
        ])
        .output()?;
    assert_eq!(fast_nz.status.code(), Some(2));
    let fast_err = String::from_utf8(fast_nz.stderr)?;
    assert!(fast_err.contains("child=exit_nonzero(7)"), "{fast_err}");
    assert!(fast_err.contains("stop_requested=false"), "{fast_err}");

    // 2) Ordinary non-refusal command closing fds and working > eof_grace (400ms > 250ms) finishes cleanly.
    let done_marker = dirs.root.join("done.marker");
    let normal_script = format!(
        "printf 'ok\\n'; exec 1>&- 2>&-; sleep 0.4; printf 'done' > '{}'; exit 0",
        done_marker.display()
    );
    let normal = cli(&dirs, true)
        .args(["run", "--shell", "--", &normal_script])
        .output()?;
    assert!(normal.status.success(), "{}", String::from_utf8_lossy(&normal.stderr));
    assert_eq!(normal.stdout, b"ok\n");
    assert_eq!(fs::read_to_string(&done_marker)?, "done");

    // 3) Mid-stream refusal with live child (>1 MiB open JSON + sleep 60): killed cleanly, separated axes.
    let huge = format!("{{\"msg\":\"{}\"}}", "a".repeat(2 * 1024 * 1024));
    fs::write(dirs.root.join("huge.json"), &huge)?;
    let live_pid = dirs.root.join("live.pid");
    let live_script = format!(
        "echo $$ > '{}'; cat huge.json; exec sleep 60",
        live_pid.display()
    );
    let started = Instant::now();
    let live = cli(&dirs, true)
        .args(["run", "--raw", "--shell", "--", &live_script])
        .output()?;
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(live.status.code(), Some(2));
    let live_err = String::from_utf8(live.stderr)?;
    assert!(live_err.contains("child=signal(9)"), "{live_err}");
    assert!(live_err.contains("stop_requested=true"), "{live_err}");
    assert!(live_err.contains("reason=size_limit"), "{live_err}");
    assert!(!live_err.contains("aborted_by_broxy"), "{live_err}");
    assert!(!pid_is_alive(&fs::read_to_string(&live_pid)?)?);

    // 4) Mid-stream refusal where child kills itself with SIGKILL before Broxy parses it:
    //    never signed as aborted_by_broxy.
    let pre_sig = format!("{}{{\"{TOK_KEY}\": NaN}}\n", "safe row\n".repeat(4_000));
    fs::write(dirs.root.join("pre_sig"), &pre_sig)?;
    let ext_sig = cli(&dirs, true)
        .args(["run", "--raw", "--shell", "--", "cat pre_sig; kill -9 $$"])
        .output()?;
    assert_eq!(ext_sig.status.code(), Some(2));
    let ext_err = String::from_utf8(ext_sig.stderr)?;
    assert!(ext_err.contains("child=signal(9)"), "{ext_err}");
    assert!(!ext_err.contains("aborted_by_broxy"), "{ext_err}");
    Ok(())
}
