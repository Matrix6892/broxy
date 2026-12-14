//! Only typed counters may survive the CLI process.
use std::{
    fs,
    os::unix::fs::{MetadataExt, symlink},
    path::Path,
    process::Command,
};

type Result = std::result::Result<(), Box<dyn std::error::Error>>;

fn cli(root: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.env_clear()
        .env("HOME", root)
        .env("PATH", "/bin:/usr/bin")
        .env("XDG_RUNTIME_DIR", root)
        .current_dir(root);
    cmd
}

#[test]
fn counters_are_private_opt_in_and_never_record_operands() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let state = dir.join(".local/state/broxy/feedback");
    let run = ["run", "--", "sh", "-c", "printf private_fixture; exit 17"];
    assert_eq!(cli(dir).args(run).output()?.status.code(), Some(17));
    assert!(!state.exists());
    for bad in ["private_fixture", "/home/user", "unknown"] {
        let out = cli(dir).args(["feedback", "bug", "--case", bad]).output()?;
        assert_eq!(out.status.code(), Some(2));
        assert!(!String::from_utf8(out.stderr)?.contains(bad));
    }
    assert!(!state.exists());
    assert_eq!(
        cli(dir)
            .args(run)
            .env("BROXY_FEEDBACK", "1")
            .output()?
            .status
            .code(),
        Some(17)
    );
    let mut jobs = Vec::new();
    for _ in 0..8 {
        jobs.push(
            cli(dir)
                .args(["feedback", "bug", "--case", "vint-path-visible"])
                .spawn()?,
        );
    }
    for mut job in jobs {
        assert!(job.wait()?.success());
    }
    assert!(
        cli(dir)
            .args(["feedback", "suggestion", "--case", "excessive-log-output"])
            .output()?
            .status
            .success()
    );
    let report = cli(dir).args(["feedback", "report"]).output()?;
    assert!(report.status.success());
    let json: serde_json::Value = serde_json::from_slice(&report.stdout)?;
    let day = json["days"]
        .as_object()
        .ok_or("days")?
        .values()
        .next()
        .ok_or("day")?;
    assert_eq!(day["bugs"]["vint-path-visible"], 8);
    assert_eq!(json["last_7_days"]["bugs"]["vint-path-visible"], 8);
    assert_eq!(day["suggestions"]["excessive-log-output"], 1);
    assert_eq!(day["usage"]["run"]["calls"], 1);
    assert_eq!(day["usage"]["run"]["errors"], 0);
    assert_eq!(fs::metadata(&state)?.mode() & 0o777, 0o700);
    for item in fs::read_dir(&state)? {
        let file = item?.path();
        assert_eq!(file.metadata()?.mode() & 0o077, 0);
        let content = fs::read_to_string(file)?;
        assert!(
            !content.contains("private_fixture") && !content.contains(dir.to_str().ok_or("dir")?)
        );
    }
    Ok(())
}

#[test]
fn unavailable_feedback_never_changes_command_result_or_follows_links() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let app = dir.join(".local/state/broxy");
    fs::create_dir_all(&app)?;
    fs::set_permissions(&app, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    let other = dir.join("other");
    fs::create_dir(&other)?;
    symlink(&other, app.join("feedback"))?;
    let out = cli(dir)
        .args(["feedback", "bug", "--case", "privacy-miss"])
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    let out = cli(dir)
        .args(["run", "--", "printf", "ok"])
        .env("BROXY_FEEDBACK", "1")
        .output()?;
    assert!(out.status.success() && out.stdout == b"ok" && out.stderr.is_empty());
    assert_eq!(fs::read_dir(other)?.count(), 0);
    Ok(())
}

#[test]
fn report_is_read_only_and_never_displays_untrusted_counter_text() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let report = || cli(dir).args(["feedback", "report"]).output();
    assert!(report()?.status.success());
    assert!(!dir.join(".local").exists());
    assert!(
        cli(dir)
            .args(["feedback", "bug", "--case", "false-block"])
            .output()?
            .status
            .success()
    );
    let root = dir.join(".local/state/broxy/feedback");
    let file = fs::read_dir(&root)?.next().ok_or("file")??.path();
    fs::write(&file, r#"{"42":{"private_fixture":true}}"#)?;
    let result = report()?;
    assert_eq!(result.status.code(), Some(2));
    assert!(
        result.stdout.is_empty() && !String::from_utf8(result.stderr)?.contains("private_fixture")
    );
    Ok(())
}
