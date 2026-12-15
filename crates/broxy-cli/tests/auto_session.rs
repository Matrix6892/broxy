//! Exercise separate CLI processes with a private runtime and no installed daemon.
use broxy_proxy::{IpcRequest, send_ipc_request};
use std::{
    error::Error,
    fs,
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        net::UnixListener,
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;
struct Fixture(tempfile::TempDir);

impl Fixture {
    fn new() -> Result<Self> {
        let tmp = tempfile::tempdir_in("/tmp")?;
        for name in ["a/.git", "a/src", "b", "runtime"] {
            fs::create_dir_all(tmp.path().join(name))?;
        }
        fs::set_permissions(
            tmp.path().join("runtime"),
            fs::Permissions::from_mode(0o700),
        )?;
        fs::write(tmp.path().join("b/.git"), "gitdir: ../a/.git/worktrees/b\n")?;
        Ok(Self(tmp))
    }

    fn cli(&self, project: &str) -> Command {
        self.command(project, env!("CARGO_BIN_EXE_broxy"))
    }

    fn command(&self, project: &str, program: &str) -> Command {
        let mut cmd = Command::new(program);
        cmd.current_dir(self.0.path().join(project))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.0.path())
            .env("XDG_RUNTIME_DIR", self.0.path().join("runtime"));
        cmd
    }

    fn sockets(&self) -> Result<Vec<PathBuf>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(self.0.path().join("runtime"))? {
            let dir = entry?;
            if dir.file_type()?.is_dir() && dir.path().join("ipc").exists() {
                out.push(dir.path().join("ipc"));
            }
        }
        Ok(out)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let Ok(sockets) = self.sockets() else { return };
        for socket in sockets {
            let _ = send_ipc_request(&socket, &IpcRequest::Shutdown);
            let _ = gone(&socket);
        }
    }
}

fn gone(path: &Path) -> Result {
    let start = Instant::now();
    while path.try_exists()? {
        if start.elapsed() > Duration::from_secs(5) {
            return Err("session stayed live".into());
        }
        thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

fn success(out: Output) -> Result<String> {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8(out.stdout)?)
}

#[test]
fn only_the_user_command_inherits_the_callers_lock() -> Result {
    let f = Fixture::new()?;
    let path = f.0.path().join("held");
    let lock = fs::File::create(&path)?;
    lock.try_lock()?;
    let out = f.command("a", "/bin/sh")
        .args(["-c", r#"exec 9>&0; exec "$1" run -- sh -c 'printf child >&9; printf ready'"#,
               "fixture", env!("CARGO_BIN_EXE_broxy")])
        .stdin(Stdio::from(lock))
        .output()?;
    assert_eq!(success(out)?, "ready");
    assert_eq!(fs::read_to_string(&path)?, "child");
    assert!(success(f.cli("a").arg("stats").output()?)?.contains("logs=1"));
    fs::File::open(path)?.try_lock()?;
    Ok(())
}

#[test]
fn references_follow_the_worktree_and_burn_stays_local() -> Result {
    let f = Fixture::new()?;
    let sha = "0123456789abcdef".repeat(4);
    let issue = |w| {
        success(
            f.cli(w)
                .args(["run", "--", "printf", "%s", &sha])
                .output()?,
        )
    };
    let a = issue("a")?;
    let b = issue("b")?;
    assert!(a.starts_with("{{ref:sha_"));
    let eq = |w, h: &str| f.cli(w).args(["eq", h, &sha]).output();
    assert!(eq("a/src", &a)?.status.success());
    assert_eq!(eq("b", &a)?.status.code(), Some(2));
    assert!(success(f.cli("a/src").arg("burn").output()?)?.contains("BURNED"));
    assert_eq!(eq("a", &a)?.status.code(), Some(2));
    assert!(eq("b", &b)?.status.success());
    assert_eq!(f.sockets()?.len(), 2);
    for socket in f.sockets()? {
        assert_eq!(fs::metadata(&socket)?.mode() & 0o777, 0o600);
        let dir = socket.parent().ok_or("session folder")?;
        assert_eq!(fs::metadata(dir)?.mode() & 0o777, 0o700);
        assert_eq!(fs::read_dir(dir)?.count(), 1);
    }
    Ok(())
}

#[test]
fn concurrent_first_runs_share_history_and_recover_a_stale_socket() -> Result {
    let f = Fixture::new()?;
    fs::write(
        f.0.path().join("a/log"),
        "build\n".repeat(10_000) + "error: last\n",
    )?;
    let mut jobs = Vec::new();
    for _ in 0..6 {
        jobs.push(
            f.cli("a")
                .args(["run", "--", "cat", "log"])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?,
        );
    }
    let mut handles = Vec::new();
    for job in jobs {
        let text = success(job.wait_with_output()?)?;
        let at = text.find("{{ref:log_").ok_or("no automatic log handle")?;
        let end = text[at..].find("}}").ok_or("incomplete handle")?;
        handles.push(text[at..at + end + 2].to_owned());
    }
    assert!(success(f.cli("a").arg("stats").output()?)?.contains("logs=6"));
    for h in &handles {
        let line = success(
            f.cli("a/src")
                .args(["log", "slice", h, "10001..10001"])
                .output()?,
        )?;
        assert_eq!(line, "10001: error: last\n");
    }
    let sockets = f.sockets()?;
    assert_eq!(sockets.len(), 1);
    let path = &sockets[0];
    send_ipc_request(path, &IpcRequest::Shutdown)?;
    gone(path)?;
    drop(UnixListener::bind(path)?);
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    let text = success(
        f.cli("a")
            .args(["run", "--shell", "--", "echo once >> count; cat log"])
            .output()?,
    )?;
    assert!(text.contains("{{ref:log_"));
    assert_eq!(fs::read_to_string(f.0.path().join("a/count"))?, "once\n");
    assert_eq!(
        f.cli("a")
            .args(["log", "slice", &handles[0], "1..2"])
            .output()?
            .status
            .code(),
        Some(2)
    );
    Ok(())
}

#[test]
fn inspection_manual_endpoints_and_blocked_commands_do_not_autostart() -> Result {
    let f = Fixture::new()?;
    for args in [
        &["stats"][..],
        &["burn"],
        &["eq", "x", "x"],
        &["run", "--", "rm", "-rf", "/"],
    ] {
        let _ = f.cli("a").args(args).output()?;
    }
    for key in ["BROXY_SESSION_ID", "BROXY_SESSION_FILE"] {
        let out = f
            .cli("a")
            .env(key, "absent")
            .args(["run", "--", "touch", "marker"])
            .output()?;
        assert_eq!(out.status.code(), Some(2));
    }
    assert!(!f.0.path().join("a/marker").exists());
    success(
        f.cli("a")
            .args(["run", "--socket", "missing", "--", "printf", "ok"])
            .output()?,
    )?;
    success(
        f.cli("a")
            .env("BROXY_SESSION_MODE", "manual")
            .args(["run", "--", "printf", "ok"])
            .output()?,
    )?;
    success(f.cli(".").args(["run", "--", "printf", "ok"]).output()?)?;
    assert_eq!(fs::read_dir(f.0.path().join("runtime"))?.count(), 0);
    Ok(())
}

#[test]
fn idle_exit_waits_for_child_and_invalid_paths_fail_before_execution() -> Result {
    let f = Fixture::new()?;
    fs::write(f.0.path().join("a/broxy.toml"), "[vault]\nttl_seconds=1\n")?;
    success(f.cli("a").args(["run", "--", "sleep", "2"]).output()?)?;
    let sockets = f.sockets()?;
    let socket = sockets
        .first()
        .ok_or("no live session after long command")?;
    assert!(success(f.cli("a").arg("stats").output()?)?.contains("logs=1"));
    gone(socket)?;
    fs::write(socket, "keep")?;
    let failed = f.cli("a").args(["run", "--", "touch", "marker"]).output()?;
    assert_eq!(failed.status.code(), Some(2));
    assert!(!f.0.path().join("a/marker").exists());
    assert_eq!(fs::read_to_string(socket)?, "keep");
    fs::remove_file(socket)?;
    Ok(())
}

#[test]
fn scan_opens_one_session_and_doctor_only_observes() -> Result {
    let f = Fixture::new()?;
    let doctor = || success(f.cli("a").arg("doctor").output()?);
    assert!(doctor()?.contains("Workspace session on demand"));
    assert!(f.sockets()?.is_empty());
    let sha = "0123456789abcdef".repeat(4);
    let input = f.0.path().join("input");
    fs::write(&input, &sha)?;
    let handle = success(
        f.cli("a/src")
            .arg("scan")
            .stdin(fs::File::open(input)?)
            .output()?,
    )?;
    assert!(handle.starts_with("{{ref:sha_"));
    assert!(success(f.cli("a").args(["eq", &handle, &sha]).output()?)?.contains("EQUAL"));
    assert!(doctor()?.contains("Workspace session active"));
    assert_eq!(f.sockets()?.len(), 1);
    assert!(!f.0.path().join("runtime/broxy.sock").exists());
    Ok(())
}

#[test]
fn unsafe_runtime_cannot_silently_select_a_different_namespace() -> Result {
    let f = Fixture::new()?;
    let runtime = f.0.path().join("runtime");
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o777))?;
    let out = f.cli("a").args(["run", "--", "touch", "marker"]).output()?;
    assert_eq!(out.status.code(), Some(2));
    assert!(!f.0.path().join("a/marker").exists());
    assert!(f.sockets()?.is_empty());
    Ok(())
}

#[test]
fn session_releases_a_removed_worktree_before_the_idle_deadline() -> Result {
    let f = Fixture::new()?;
    success(f.cli("a").args(["run", "--", "printf", "ready"]).output()?)?;
    let paths = f.sockets()?;
    let socket = paths.first().ok_or("missing IPC socket")?;
    fs::rename(f.0.path().join("a"), f.0.path().join("moved"))?;
    gone(socket)
}

#[test]
fn chat_scopes_keep_private_logs_and_stream_labels() -> Result {
    let f = Fixture::new()?;
    let cli = |id: &str| {
        let mut cmd = f.cli("a");
        cmd.env("CODEX_THREAD_ID", id);
        cmd
    };
    let input = "/srv/agents/team/.t3-vint/projects/sample/src/lib.rs:7";
    let out = success(cli("one").args(["run", "--", "printf", "%s", input]).output()?)?;
    assert_eq!(out, "$REPO/src/lib.rs:7");
    assert!(!cli("two").arg("stats").output()?.status.success());
    let raw = success(cli("two").args(["run", "--raw", "--", "printf", "%s", "/home/example/work"]).output()?)?;
    assert!(raw.starts_with("/home/{{ref:env_") && raw.ends_with("}}/work"));
    assert_eq!(f.sockets()?.len(), 2);
    assert!(success(cli("one").arg("stats").output()?)?.contains("logs=1"));
    Ok(())
}

#[test]
fn agent_view_hides_previews_and_keeps_exact_lookup() -> Result {
    let f = Fixture::new()?;
    let sha = "0123456789abcdef".repeat(4);
    let cmd = || {
        let mut cmd = f.cli("a");
        cmd.env("BROXY_AGENT", "1");
        cmd
    };
    let handle = success(cmd().args(["run", "--", "printf", "%s", &sha]).output()?)?;
    assert!(handle.starts_with("{{ref:sha_") && handle.ends_with("}}") && !handle.contains('|'));
    assert!(cmd().args(["eq", &handle, &sha]).output()?.status.success());
    let different = "0123456789abcdee".repeat(4);
    assert_eq!(cmd().args(["eq", &handle, &different]).output()?.status.code(), Some(1));
    let path = success(cmd().args(["run", "--exec", "--", "pwd"]).output()?)?;
    assert_eq!(path.trim(), "$REPO");
    let original = success(f.cli("a").args(["run", "--", "printf", "%s", &sha]).output()?)?;
    assert!(original.contains("|len=64|"));
    Ok(())
}

#[test]
fn outside_git_agent_mode_does_not_send_to_an_unscoped_daemon() -> Result {
    let f = Fixture::new()?;
    fs::create_dir(f.0.path().join("scratch"))?;
    fs::write(f.0.path().join("runtime/broxy.sock"), "not a daemon")?;
    let out = f.cli("scratch").env("BROXY_AGENT", "1").arg("scan")
        .stdin(Stdio::null()).output()?;
    assert!(out.status.success() && out.stdout.is_empty());
    Ok(())
}

#[test]
fn reading_back_a_log_costs_bytes_without_adding_another_pair() -> Result {
    let f = Fixture::new()?;
    let cli = || {
        let mut cmd = f.cli("a");
        cmd.env("BROXY_AGENT","1").env("BROXY_FEEDBACK","1").env("BROXY_CHAT_ID","one");
        cmd
    };
    let source = "build\n".repeat(10000);
    fs::write(f.0.path().join("a/log"),&source)?;
    let out = success(cli().args(["run","--","cat","log"]).output()?)?;
    let start = out.find("{{ref:log_").ok_or("log handle")?;
    let end = out[start..].find("}}").ok_or("log suffix")?;
    let handle = &out[start..start+end+2];
    let read = success(cli().args(["log","slice",handle,"1..2"]).output()?)?;
    assert!(!read.is_empty());
    let report = success(cli().args(["feedback","report"]).output()?)?;
    let json: serde_json::Value = serde_json::from_str(&report)?;
    let impact = &json["last_7_days"]["impact"];
    assert_eq!(impact["pairs"],1);
    assert_eq!(impact["log_read_bytes"],read.len());
    assert_eq!(json["estimate_7d"]["net_bytes"],source.len()-out.len()-read.len());
    Ok(())
}
