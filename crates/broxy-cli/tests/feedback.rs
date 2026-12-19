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

#[test]
fn agent_impact_counts_pairs_and_expansions_without_echoing_old_marks() -> Result {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let source = format!(
        "$REPO /srv/agents/fixture/.t3-vint/projects/demo/lib.rs {}",
        "ab".repeat(32)
    );
    let mut written = 0;
    for input in [&source[..], "/home/abc"] {
        let output = cli(root)
            .env("BROXY_FEEDBACK", "1")
            .env("BROXY_AGENT", "1")
            .args(["run", "--", "printf", "%s", input])
            .output()?;
        assert!(output.status.success());
        written += output.stdout.len() + output.stderr.len();
    }
    let report = cli(root).args(["feedback", "report"]).output()?;
    let json: serde_json::Value = serde_json::from_slice(&report.stdout)?;
    let week = &json["last_7_days"]["impact"];
    assert_eq!(week["pairs"], 2);
    assert_eq!(week["input_bytes"], source.len() + 9);
    assert_eq!(week["output_bytes"], written);
    assert_eq!(week["expanded"], 1);
    assert_eq!(week["privacy_marks"], 2);
    assert_eq!(week["identifier_marks"], 1);
    assert_eq!(json["estimate_7d"]["net_bytes"], source.len() + 9 - written);
    assert!(!String::from_utf8(report.stdout)?.contains("fixture"));
    Ok(())
}

#[test]
fn scan_growth_is_negative_and_failed_or_disabled_samples_are_excluded() -> Result {
    use std::io::Write;
    use std::process::Stdio;
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    for (flag, text) in [
        ("0", &b"ignore"[..]),
        ("1", &b"\xff"[..]),
        ("1", &b"/home/abc"[..]),
    ] {
        let mut child = cli(root)
            .env("BROXY_FEEDBACK", flag)
            .env("BROXY_AGENT", "1")
            .arg("scan")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        child.stdin.take().ok_or("missing stdin")?.write_all(text)?;
        let out = child.wait_with_output()?;
        assert_eq!(out.status.success(), text != b"\xff");
    }
    let report = cli(root).args(["feedback", "report"]).output()?;
    let json: serde_json::Value = serde_json::from_slice(&report.stdout)?;
    assert_eq!(json["last_7_days"]["impact"]["pairs"], 1);
    assert!(
        json["estimate_7d"]["net_bytes"]
            .as_i64()
            .ok_or("signed delta")?
            < 0
    );
    assert!(
        json["estimate_7d"]["input_usd"]
            .as_f64()
            .ok_or("signed estimate")?
            < 0.0
    );
    Ok(())
}

#[test]
fn legacy_report_is_read_only_and_rollover_preserves_active_day() -> Result {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let dir = root.join(".local/state/broxy/feedback");
    fs::create_dir_all(&dir)?;
    fs::set_permissions(
        root.join(".local/state/broxy"),
        fs::Permissions::from_mode(0o700),
    )?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;

    let w4_path = dir.join("0.2.7-w4.json");
    let w4_body = r#"{"1":{"bugs":{},"suggestions":{},"usage":{}}}"#;
    fs::write(&w4_path, w4_body)?;
    fs::set_permissions(&w4_path, fs::Permissions::from_mode(0o600))?;

    let empty_report = cli(root).args(["feedback", "report"]).output()?;
    assert!(empty_report.status.success());
    let today = serde_json::from_slice::<serde_json::Value>(&empty_report.stdout)?["utc_day"]
        .as_u64()
        .ok_or("utc_day")?;

    let mut legacy = serde_json::Map::new();
    for offset in 0..31u64 {
        legacy.insert(
            (today - offset).to_string(),
            serde_json::json!({
                "impact": {
                    "pairs": 2,
                    "input_bytes": 1000,
                    "output_bytes": 200,
                    "log_read_bytes": 50,
                    "expanded": 0,
                    "truncated": 0,
                    "privacy_marks": 1,
                    "identifier_marks": 1
                },
                "bugs": {"pipeline": 1},
                "suggestions": {},
                "usage": {"run": {"calls": 2, "errors": 0, "elapsed_ms": 10}}
            }),
        );
    }
    let legacy_path = dir.join("0.2.7-impact1.json");
    fs::write(&legacy_path, serde_json::Value::Object(legacy).to_string())?;
    fs::set_permissions(&legacy_path, fs::Permissions::from_mode(0o600))?;

    // Read-only report reads legacy JSON without modifying files on disk.
    let before = cli(root).args(["feedback", "report"]).output()?;
    assert!(before.status.success());
    let before_json: serde_json::Value = serde_json::from_slice(&before.stdout)?;
    assert_eq!(before_json["days"].as_object().ok_or("days")?.len(), 30);
    assert_eq!(before_json["estimate_7d"]["net_bytes"], 750 * 7);
    assert!(legacy_path.exists());
    assert!(!dir.join("0.2.7-impact1.archive.json").exists());

    // First write migrates legacy counters into compact hot/cold files and drops expired day.
    let out = cli(root)
        .args(["feedback", "bug", "--case", "false-block"])
        .output()?;
    assert!(out.status.success());
    let current: serde_json::Value = serde_json::from_slice(&fs::read(&legacy_path)?)?;
    assert_eq!(current.as_object().ok_or("active")?.len(), 1);
    assert_eq!(
        current[&today.to_string()],
        serde_json::json!([
        [2,1000,200,50,0,0,1,1],{"pipeline":1,"false-block":1},{},{"run":[2,0,10]}])
    );
    assert!(dir.join("0.2.7-impact1.archive.json").exists());
    assert_eq!(fs::read_to_string(&w4_path)?, w4_body);

    let after = cli(root).args(["feedback", "report"]).output()?;
    assert!(after.status.success());
    let after_json: serde_json::Value = serde_json::from_slice(&after.stdout)?;
    assert_eq!(after_json["days"].as_object().ok_or("days")?.len(), 30);
    assert_eq!(after_json["estimate_7d"]["net_bytes"], 750 * 7);
    assert_eq!(after_json["last_7_days"]["bugs"]["pipeline"], 7);
    assert_eq!(after_json["last_7_days"]["bugs"]["false-block"], 1);
    Ok(())
}

#[test]
fn matching_literals_do_not_mask_real_privacy_or_identifier_redactions() -> Result {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let mut lines = Vec::new();
    for _ in 0..80 {
        lines.push(
            "$HOME_DIR $REPOSITORY $REPORT $USER@$HOSTNAME $HOME {{ref:uuid_1234}}".to_owned(),
        );
    }
    let sha = "ab".repeat(32);
    lines.push(format!(
        "ERROR: /srv/agents/fixture/.t3-vint/projects/demo/lib.rs {sha}"
    ));
    let payload = lines.join("\n") + "\n";
    fs::write(root.join("fixture.log"), &payload)?;

    let out = cli(root)
        .env("BROXY_FEEDBACK", "1")
        .env("BROXY_AGENT", "1")
        .args(["run", "--", "cat", "fixture.log"])
        .output()?;
    assert!(out.status.success());

    let stdout = String::from_utf8(out.stdout)?;
    let visible_repo = stdout.matches("$REPO/lib.rs").count();
    let visible_sha = stdout.matches("{{ref:sha_").count();
    assert!(visible_repo > 0 && visible_sha > 0);

    let report = cli(root).args(["feedback", "report"]).output()?;
    assert!(report.status.success());
    let json: serde_json::Value = serde_json::from_slice(&report.stdout)?;
    let impact = &json["last_7_days"]["impact"];
    assert_eq!(impact["pairs"], 1);
    assert_eq!(impact["privacy_marks"], visible_repo);
    assert_eq!(impact["identifier_marks"], visible_sha);
    Ok(())
}

#[test]
fn corrupt_archive_fails_closed_without_leaking_text_and_never_breaks_run() -> Result {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    assert!(
        cli(root)
            .args(["feedback", "bug", "--case", "pipeline"])
            .output()?
            .status
            .success()
    );
    let dir = root.join(".local/state/broxy/feedback");
    let arc = dir.join("0.2.7-impact1.archive.json");
    fs::write(&arc, "corrupt_secret_payload\n")?;
    fs::set_permissions(&arc, fs::Permissions::from_mode(0o600))?;

    let rep = cli(root).args(["feedback", "report"]).output()?;
    assert_eq!(rep.status.code(), Some(2));
    assert!(rep.stdout.is_empty());
    assert!(!String::from_utf8(rep.stderr)?.contains("corrupt_secret_payload"));

    let run = cli(root)
        .env("BROXY_FEEDBACK", "1")
        .args(["run", "--", "printf", "ok"])
        .output()?;
    assert!(run.status.success() && run.stdout == b"ok");
    Ok(())
}

#[test]
fn a_replayed_day_is_counted_once_and_bad_tuples_are_rejected() -> Result {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let dir = root.join(".local/state/broxy/feedback");
    let submit = || {
        cli(root)
            .args(["feedback", "bug", "--case", "pipeline"])
            .output()
    };
    let report = || cli(root).args(["feedback", "report"]).output();
    assert!(submit()?.status.success());
    let active = dir.join("0.2.7-impact1.json");
    let archive = dir.join("0.2.7-impact1.archive.json");
    let value: serde_json::Value = serde_json::from_slice(&report()?.stdout)?;
    let today = value["utc_day"].as_u64().ok_or("today")?;
    let yesterday = serde_json::json!({(today-1).to_string():value["days"][today.to_string()]});
    fs::write(&active, yesterday.to_string())?;
    // Crash between archive and active replacement. Both contain the same prior day.
    fs::copy(&active, &archive)?;
    assert!(submit()?.status.success());
    let after: serde_json::Value = serde_json::from_slice(&report()?.stdout)?;
    assert_eq!(after["last_7_days"]["bugs"]["pipeline"], 2);
    // Clock skew must not destroy future counters on an attempted update.
    let future =
        serde_json::json!({(today+1).to_string():value["days"][today.to_string()]}).to_string();
    fs::write(&active, &future)?;
    assert!(!submit()?.status.success());
    assert_eq!(fs::read_to_string(&active)?, future);
    let bad = serde_json::json!({today.to_string():[[1,2],{},{},{}]}).to_string();
    fs::write(&active, &bad)?;
    assert!(!report()?.status.success());
    assert!(!submit()?.status.success());
    assert_eq!(fs::read_to_string(active)?, bad);
    Ok(())
}

#[test]
fn check_usage_records_clean_blocked_and_error_counts_without_leaking_operands() -> Result {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let state = root.join(".local/state/broxy/feedback");
    let clean_file = root.join("clean.txt");
    let leaky_file = root.join("leaky.txt");
    let fake_key = concat!("sk-", "proj-FeedbackCheckFixture1234567890");
    fs::write(&clean_file, "hello world\n")?;
    fs::write(&leaky_file, format!("k={fake_key}\n"))?;

    // Opt-in only: without BROXY_FEEDBACK=1, nothing is recorded.
    assert!(cli(root).args(["check"]).arg(&clean_file).output()?.status.success());
    assert!(!state.exists());

    // --hook-snippet is setup output, not a leak check.
    let snippet = cli(root)
        .env("BROXY_FEEDBACK", "1")
        .args(["check", "--hook-snippet"])
        .output()?;
    assert!(snippet.status.success());
    assert!(!state.exists());

    // 1) Clean check -> check.calls = 1, errors = 0, no check-blocked.
    let ok = cli(root)
        .env("BROXY_FEEDBACK", "1")
        .args(["check"])
        .arg(&clean_file)
        .output()?;
    assert_eq!(ok.status.code(), Some(0));

    // 2) Blocked leak -> check.calls = 2, errors = 0, check-blocked.calls = 1.
    let blocked = cli(root)
        .env("BROXY_FEEDBACK", "1")
        .args(["check"])
        .arg(&leaky_file)
        .output()?;
    assert_eq!(blocked.status.code(), Some(1));

    // 3) Tool/input error -> check.calls = 3, errors = 1, check-blocked.calls = 1.
    let err = cli(root)
        .env("BROXY_FEEDBACK", "1")
        .args(["check", "does-not-exist.txt"])
        .output()?;
    assert_eq!(err.status.code(), Some(2));

    let report = cli(root).args(["feedback", "report"]).output()?;
    assert!(report.status.success());
    let json: serde_json::Value = serde_json::from_slice(&report.stdout)?;
    assert_eq!(json["last_7_days"]["usage"]["check"]["calls"], 3);
    assert_eq!(json["last_7_days"]["usage"]["check"]["errors"], 1);
    assert_eq!(json["last_7_days"]["usage"]["check-blocked"]["calls"], 1);
    assert_eq!(json["last_7_days"]["usage"]["check-blocked"]["errors"], 0);
    // broxy check must not skew compression pairs/bytes.
    assert_eq!(json["last_7_days"]["impact"]["pairs"], 0);
    assert!(json["estimate_7d"].is_null());

    // Zero-Trace check on persisted files.
    for item in fs::read_dir(&state)? {
        let content = fs::read_to_string(item?.path())?;
        assert!(!content.contains(fake_key));
        assert!(!content.contains("leaky.txt"));
        assert!(!content.contains("does-not-exist"));
    }
    Ok(())
}
