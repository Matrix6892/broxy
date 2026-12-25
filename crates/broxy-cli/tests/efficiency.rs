//! Exercise the executable against a fresh, private state root for each case.
#[path = "efficiency/duplicate_keys.rs"]
mod duplicate_keys;

use broxy_proxy::{IpcServer, SessionDaemon};
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::{MetadataExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir)
        .env("XDG_RUNTIME_DIR", dir)
        .env("BROXY_AGENT", "1")
        .env("BROXY_FEEDBACK", "1")
        .env("BROXY_EFFICIENCY", "1")
        .current_dir(dir);
    cmd
}

fn state(dir: &Path) -> PathBuf {
    dir.join(concat!(
        ".local/state/broxy/feedback/",
        env!("CARGO_PKG_VERSION"),
        "-efficiency1.json"
    ))
}

fn archive(dir: &Path) -> PathBuf {
    dir.join(concat!(
        ".local/state/broxy/feedback/",
        env!("CARGO_PKG_VERSION"),
        "-efficiency1.archive.json"
    ))
}

fn report(dir: &Path) -> Result<Value> {
    let out = cli(dir).args(["feedback", "efficiency"]).output()?;
    assert!(out.status.success());
    Ok(serde_json::from_slice(&out.stdout)?)
}

#[test]
fn double_opt_in_and_empty_denominators() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let empty = report(dir)?;
    assert!(!state(dir).exists());
    for key in [
        "first_pass_rate",
        "forced_lower",
        "forced_upper",
        "log_call_coverage",
        "log_byte_coverage",
    ] {
        assert_eq!(empty["last_7_days"]["metrics"].get(key), Some(&Value::Null));
    }
    for flag in ["BROXY_EFFICIENCY", "BROXY_FEEDBACK"] {
        let mut cmd = cli(dir);
        cmd.env_remove(flag).args(["run", "--", "printf", "off"]);
        assert_eq!(cmd.output()?.stdout, b"off");
        let step = cli(dir)
            .env(flag, "0")
            .args(["feedback", "step", "--case", "first_pass"])
            .output()?;
        assert_eq!(step.status.code(), Some(2));
        assert!(!state(dir).exists());
    }
    Ok(())
}

#[test]
fn raw_streams_count_before_filter_and_after_final_presentation() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let run = cli(dir)
        .env("BROXY_EFFICIENCY_PURPOSE", "retry")
        .env("BROXY_EFFICIENCY_REASON", "private_fixture")
        .env("BROXY_EFFICIENCY_SWITCH", "to_raw")
        .args([
            "run",
            "--raw",
            "--",
            "sh",
            "-c",
            "printf '\\033[32mhello\\033[0m'; printf 'error\\n' >&2; exit 17",
        ])
        .output()?;
    assert_eq!(run.status.code(), Some(17));
    assert_eq!(run.stdout, b"hello");
    assert_eq!(run.stderr, b"error\n");
    let json = report(dir)?;
    let day = &json["last_7_days"]["counts"];
    assert_eq!(day["child"]["exit_nonzero"], 1);
    assert_eq!(day["stage"]["ok"], 1);
    assert_eq!(day["operations"]["raw"]["complete"], 1);
    assert_eq!(
        day["raw_input"],
        serde_json::json!({"stdout":14,"stderr":6})
    );
    assert_eq!(
        day["raw_output"],
        serde_json::json!({"stdout":5,"stderr":6})
    );
    assert_eq!(day["purpose"]["retry"]["output_bytes"], 11);
    assert_eq!(day["reason"]["unknown"]["calls"], 1);
    assert_eq!(day["mode_switch"]["to_raw"]["calls"], 1);
    let old = cli(dir).args(["feedback", "report"]).output()?;
    let legacy: Value = serde_json::from_slice(&old.stdout)?;
    assert_eq!(legacy["last_7_days"]["impact"]["pairs"], 0);
    assert_eq!(legacy["last_7_days"]["usage"]["raw"]["calls"], 1);
    assert!(legacy["last_7_days"].get("efficiency").is_none());
    assert!(!json.to_string().contains("private_fixture"));
    assert!(!fs::read_to_string(state(dir))?.contains("private_fixture"));
    Ok(())
}

#[test]
fn refusal_after_a_successful_command_records_the_known_boundary() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;
    let broken = serde_json::json!({"token":null}).to_string().replace("null", "NaN");
    fs::write(dir.join("input"), broken)?;
    for live in [false, true] {
        let mut command = cli(dir);
        command.args(["run", "--triage"]);
        if live {
            command.env("BROXY_SESSION_ID", "stage_test").args(["--socket", "live"]);
        }
        let result = command.args(["--", "cat", "input"]).output()?;
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8(result.stderr)?.contains("child status 0"));
    }
    let totals = report(dir)?;
    let counts = &totals["last_7_days"]["counts"];
    assert_eq!(counts["child_zero_and_output_failed"], 2);
    assert_eq!(counts["measurement"]["partial"], 2);
    assert_eq!(counts["stage"]["redaction"], 1);
    assert_eq!(counts["stage"]["ipc"], 1);
    assert!(counts["stage"].get("presentation").is_none());
    assert_eq!(totals["last_7_days"]["metrics"]["pairs"]["complete"], 0);
    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn spawn_failure_is_not_exit_127_or_a_filter_failure() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    for (args, code) in [
        (vec!["run", "--exec", "--", "./missing"], 127),
        (vec!["run", "--", "sh", "-c", "exit 127"], 127),
        (
            vec![
                "run",
                "--",
                "sh",
                "-c",
                "printf x >> marker; printf '\\377'",
            ],
            2,
        ),
        (vec!["run", "--config", "absent", "--", "printf", "x"], 2),
    ] {
        assert_eq!(cli(dir).args(args).output()?.status.code(), Some(code));
    }
    assert_eq!(fs::read(dir.join("marker"))?, b"x");
    let json = report(dir)?;
    let counts = &json["last_7_days"]["counts"];
    for key in ["exit_zero", "exit_nonzero", "not_started", "spawn_failed"] {
        assert_eq!(counts["child"][key], 1);
    }
    assert_eq!(counts["stage"]["invalid_utf8"], 1);
    assert_eq!(counts["failed_before_spawn"], 2);
    assert_eq!(counts["failed_after_spawn"], 1);
    assert_eq!(counts["child_zero_and_output_failed"], 1);
    assert_eq!(counts["operations"]["run"]["complete"], 1);
    Ok(())
}

#[test]
fn steps_are_explicit_and_concurrent() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let bad = cli(dir)
        .args(["feedback", "step", "--case", "private_fixture"])
        .output()?;
    assert_eq!(bad.status.code(), Some(2));
    assert!(!String::from_utf8(bad.stderr)?.contains("private_fixture"));
    assert!(!state(dir).exists());
    let mut jobs = Vec::new();
    for step in [
        "first_pass",
        "recovered",
        "unresolved",
        "abandoned",
        "unknown",
        "first_pass",
    ] {
        jobs.push(
            cli(dir)
                .args(["feedback", "step", "--case", step])
                .stdout(Stdio::null())
                .spawn()?,
        );
    }
    for mut job in jobs {
        assert!(job.wait()?.success());
    }
    let json = report(dir)?;
    for key in ["last_7_days", "last_30_days"] {
        assert_eq!(json[key]["counts"]["steps"]["first_pass"], 2);
        assert_eq!(json[key]["counts"]["steps"]["unknown"], 1);
        assert_eq!(json[key]["metrics"]["first_pass_rate"], 0.5);
        assert_eq!(json[key]["counts"]["operations"], serde_json::json!({}));
    }
    assert_eq!(fs::metadata(state(dir))?.mode() & 0o077, 0);
    Ok(())
}

#[test]
fn a_damaged_counter_does_not_suppress_its_peer_or_replay_a_command() -> Result {
    for damage_impact in [true, false] {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let run = || {
            cli(dir)
                .args(["run", "--", "sh", "-c", "printf x >> marker; printf ok; exit 19"])
                .output()
        };
        let reference = run()?;
        assert_eq!(reference.status.code(), Some(19));
        assert!(reference.stdout.windows(2).any(|part| part == b"ok"));
        let path = if damage_impact {
            state(dir).with_file_name(concat!(env!("CARGO_PKG_VERSION"), "-impact1.json"))
        } else {
            state(dir)
        };
        assert!(path.is_file());
        fs::write(&path, b"unreadable counter")?;
        let out = run()?;
        assert_eq!(out.status.code(), Some(19));
        assert_eq!(out.stdout, reference.stdout);
        assert_eq!(out.stderr, reference.stderr);
        assert_eq!(fs::read(dir.join("marker"))?, b"xx");
        assert_eq!(fs::read(&path)?, b"unreadable counter");
        if damage_impact {
            assert_eq!(report(dir)?["last_30_days"]["metrics"]["pairs"]["calls"], 2);
        } else {
            let out = cli(dir).args(["feedback", "report"]).output()?;
            let legacy: Value = serde_json::from_slice(&out.stdout)?;
            assert_eq!(legacy["last_7_days"]["usage"]["run"]["calls"], 2);
        }
    }
    Ok(())
}

#[test]
fn malformed_state_never_changes_business_result_or_follows_links() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let run = || {
        cli(dir)
            .args(["run", "--", "sh", "-c", "printf x >> marker; exit 19"])
            .output()
    };
    assert_eq!(run()?.status.code(), Some(19));
    let file = state(dir);
    let original = fs::read_to_string(&file)?;
    let corrupt = original.replace("exit_nonzero", "private_fixture");
    assert_ne!(original, corrupt);
    fs::write(&file, &corrupt)?;
    assert_eq!(run()?.status.code(), Some(19));
    assert_eq!(fs::read_to_string(&file)?, corrupt);
    let bad = cli(dir).args(["feedback", "efficiency"]).output()?;
    assert_eq!(bad.status.code(), Some(2));
    assert!(!String::from_utf8(bad.stderr)?.contains("private_fixture"));
    let other = dir.join("other");
    fs::rename(&file, &other)?;
    symlink(&other, &file)?;
    assert_eq!(run()?.status.code(), Some(19));
    assert!(file.is_symlink());
    assert_eq!(fs::read_to_string(other)?, corrupt);
    assert_eq!(fs::read(dir.join("marker"))?, b"xxx");
    Ok(())
}

#[test]
fn identical_log_reads_keep_their_owners_intent_and_do_not_finish_steps() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;
    fs::write(dir.join("input"), "build\n".repeat(10000))?;
    let created = cli(dir)
        .env("BROXY_EFFICIENCY_ACTION", "start")
        .args(["run", "--triage", "--socket", "live", "--", "cat", "input"])
        .output()?;
    assert!(created.status.success());
    let summary: Value = serde_json::from_slice(&created.stdout)?;
    let handle = summary["log_ref"].as_str().ok_or("missing reference")?;
    for action in [
        Some("check"),
        Some("read:missing_detail"),
        Some("repeat:child_failure"),
        None,
    ] {
        let mut read = cli(dir);
        if let Some(signal) = action {
            read.env("BROXY_EFFICIENCY_ACTION", signal);
        }
        let out = read
            .args(["log", "slice", handle, "1..1", "--socket", "live"])
            .output()?;
        assert!(out.status.success());
        assert!(String::from_utf8(out.stdout)?.contains("build"));
    }
    ipc.shutdown();
    daemon.shutdown();
    let json = report(dir)?;
    for window in ["last_7_days", "last_30_days"] {
        let metrics = &json[window]["metrics"];
        let logs = &metrics["attribution"]["logs"];
        assert_eq!(logs["total_calls"], 4);
        assert_eq!(logs["planned_check_calls"], 1);
        assert_eq!(logs["forced_rework_calls"], 1);
        assert_eq!(logs["task_fix_calls"], 1);
        assert_eq!(logs["unknown_purpose_calls"], 1);
        assert_eq!(metrics["steps"]["total"], 0);
        assert_eq!(metrics["retry_bounds"]["lower"], 0.2);
        assert_eq!(metrics["retry_bounds"]["upper"], 0.4);
    }
    Ok(())
}

#[test]
fn log_modes_and_bounds_use_measured_bytes_without_reusing_a_pair() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;
    let source = "build\n".repeat(10000);
    fs::write(dir.join("input"), &source)?;
    let cmd = cli(dir)
        .args(["run", "--socket", "live", "--", "cat", "input"])
        .output()?;
    assert!(cmd.status.success());
    let text = String::from_utf8(cmd.stdout)?;
    let start = text.find("{{ref:log_").ok_or("missing log")?;
    let size = text[start..].find("}}").ok_or("unterminated log")? + 2;
    let handle = &text[start..start + size];
    let mut sizes = Vec::new();
    for (op, args, purpose, reason) in [
        (
            "grep",
            vec!["grep", handle, "build", "--limit", "4"],
            "drill",
            "missing_detail",
        ),
        ("slice", vec!["slice", handle, "2..5"], "verify", "planned"),
        ("log_triage", vec!["triage", handle], "", ""),
        (
            "grep_raw",
            vec!["grep", handle, "build", "--raw", "--limit", "2"],
            "drill",
            "capture_gap",
        ),
        (
            "slice_raw",
            vec!["slice", handle, "1..2", "--raw"],
            "drill",
            "",
        ),
    ] {
        let out = cli(dir)
            .env("BROXY_EFFICIENCY_PURPOSE", purpose)
            .env("BROXY_EFFICIENCY_REASON", reason)
            .arg("log")
            .args(args)
            .args(["--socket", "live"])
            .output()?;
        assert!(out.status.success());
        sizes.push((op, u32::try_from(out.stdout.len() + out.stderr.len())?));
    }
    ipc.shutdown();
    daemon.shutdown();
    let json = report(dir)?;
    let counts = &json["last_7_days"]["counts"];
    let metrics = &json["last_7_days"]["metrics"];
    for &(op, bytes) in &sizes {
        assert_eq!(counts["operations"][op]["output_bytes"], bytes);
    }
    let all: u32 = sizes.iter().map(|row| row.1).sum();
    let forced = sizes[0].1 + sizes[3].1;
    let unknown = sizes[2].1 + sizes[4].1;
    let input = f64::from(u32::try_from(source.len())?);
    assert_eq!(metrics["pairs"]["complete"], 1);
    assert_eq!(metrics["logs"]["output_bytes"], all);
    assert_eq!(metrics["log_call_coverage"], 0.6);
    for (key, expected) in [
        ("forced_lower", f64::from(forced) / input),
        ("forced_upper", f64::from(forced + unknown) / input),
        (
            "log_byte_coverage",
            f64::from(all - unknown) / f64::from(all),
        ),
    ] {
        assert!((metrics[key].as_f64().ok_or("ratio")? - expected).abs() < 1e-12);
    }
    Ok(())
}

#[test]
fn local_computations_have_their_own_denominator_and_no_child() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let previous = br#"[{"node":"node-private","status":"failed"}]"#;
    let current = br#"[{"node":"node-private","status":"healthy"}]"#;
    let handoff = br#"{"host":"node-private","status":"ok"}"#;
    fs::write(dir.join("a"), previous)?;
    fs::write(dir.join("b"), current)?;
    fs::write(dir.join("c"), handoff)?;
    let project = cli(dir)
        .args(["scan", "--project", "--compare", "a"])
        .stdin(fs::File::open(dir.join("b"))?)
        .output()?;
    let send = cli(dir)
        .args(["scan", "--handoff"])
        .stdin(fs::File::open(dir.join("c"))?)
        .output()?;
    let reconcile = |left: &str| {
        cli(dir)
            .args(["reconcile", "--key", "node", left, "b"])
            .output()
    };
    let compared = reconcile("a")?;
    assert!(project.status.success() && send.status.success());
    assert_eq!(compared.status.code(), Some(1));
    assert_eq!(reconcile("missing")?.status.code(), Some(2));
    assert_eq!(reconcile("c")?.status.code(), Some(2));
    let json = report(dir)?;
    let counts = &json["last_7_days"]["counts"];
    let metrics = &json["last_7_days"]["metrics"];
    assert_eq!(counts["child"]["not_applicable"], 5);
    assert_eq!(counts["stage"]["local_input"], 1);
    assert_eq!(counts["stage"]["local_compute"], 1);
    assert_eq!(counts["failed_after_spawn"], 0);
    let both = previous.len() + current.len();
    for (op, input, out) in [
        ("project", both, project),
        ("handoff", handoff.len(), send),
        ("reconcile", both, compared),
    ] {
        let row = &counts["operations"][op];
        assert_eq!(row["input_bytes"], input);
        assert_eq!(row["output_bytes"], out.stdout.len() + out.stderr.len());
        assert_eq!(row["complete"], 1);
    }
    assert_eq!(metrics["local"]["input_bytes"], both * 2 + handoff.len());
    assert_eq!(metrics["local"]["complete"], 3);
    assert_eq!(metrics["pairs"]["input_bytes"], 0);
    assert!(metrics["log_read_share"].is_null());
    assert!(!fs::read_to_string(state(dir))?.contains("node-private"));
    Ok(())
}

#[test]
fn contextual_reads_are_counted_once_with_notices_and_without_queries() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;
    let source = "sample-needle\nanswer\n".repeat(2500);
    fs::write(dir.join("input"), &source)?;
    let captured = cli(dir)
        .args(["run", "--socket", "live", "--", "cat", "input"])
        .output()?;
    assert!(captured.status.success());
    let text = String::from_utf8(captured.stdout)?;
    let start = text.find("{{ref:log_").ok_or("missing log")?;
    let size = text[start..].find("}}").ok_or("unterminated log")? + 2;
    let handle = &text[start..start + size];
    let mut sizes = Vec::new();
    for (op, args, purpose, reason) in [
        (
            "grep_view",
            vec![
                "grep",
                "-C",
                "1",
                "--max-bytes",
                "25",
                handle,
                "sample-needle",
            ],
            "drill",
            "missing_detail",
        ),
        (
            "grep_view_raw",
            vec![
                "grep",
                "--from",
                "3",
                "--raw",
                "--limit",
                "1",
                handle,
                "sample-needle",
            ],
            "verify",
            "planned",
        ),
        (
            "slice_budget",
            vec!["slice", "--max-bytes", "8", handle, "1..3"],
            "",
            "",
        ),
    ] {
        let out = cli(dir)
            .env("BROXY_EFFICIENCY_PURPOSE", purpose)
            .env("BROXY_EFFICIENCY_REASON", reason)
            .arg("log")
            .args(args)
            .args(["--socket", "live"])
            .output()?;
        assert!(out.status.success() && !out.stderr.is_empty());
        sizes.push((op, out.stdout.len() + out.stderr.len()));
    }
    ipc.shutdown();
    daemon.shutdown();
    let json = report(dir)?;
    let counts = &json["last_7_days"]["counts"];
    let metrics = &json["last_7_days"]["metrics"];
    for &(op, size) in &sizes {
        assert_eq!(counts["operations"][op]["output_bytes"], size);
    }
    assert_eq!(metrics["logs"]["calls"], 3);
    let old = cli(dir).args(["feedback", "report"]).output()?;
    let legacy: Value = serde_json::from_slice(&old.stdout)?;
    assert_eq!(
        legacy["last_7_days"]["impact"]["log_read_bytes"],
        metrics["logs"]["output_bytes"]
    );
    assert_eq!(
        metrics["logs"]["output_bytes"],
        sizes.iter().map(|item| item.1).sum::<usize>()
    );
    assert_eq!(counts["log_drill"]["forced"]["output_bytes"], sizes[0].1);
    assert_eq!(counts["log_drill"]["other"]["output_bytes"], sizes[1].1);
    assert_eq!(counts["log_drill"]["unknown"]["output_bytes"], sizes[2].1);
    assert_eq!(metrics["pairs"]["input_bytes"], source.len());
    let bytes = fs::read_to_string(state(dir))?;
    assert!(!bytes.contains("sample-needle") && !bytes.contains(handle));
    Ok(())
}

#[test]
fn identifiers_and_unknown_labels_never_survive_the_call() -> Result {
    let mut snapshots = Vec::new();
    for marker in ["private_first", "private_other"] {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let out = cli(dir)
            .env("BROXY_EFFICIENCY_PURPOSE", marker)
            .env("BROXY_EFFICIENCY_REASON", marker)
            .env("BROXY_EFFICIENCY_SWITCH", marker)
            .args(["run", "--raw", "--exec", "--", "env"])
            .output()?;
        assert!(out.status.success());
        let env = String::from_utf8(out.stdout)?;
        assert!(!env.contains("BROXY_EFFICIENCY") && !env.contains(marker));
        let run = cli(dir).args(["run", "--", "printf", marker]).output()?;
        assert!(run.status.success());
        let bytes = fs::read_to_string(state(dir))?;
        assert!(!bytes.contains(marker) && !bytes.contains("{{ref:"));
        assert!(!bytes.contains(dir.to_str().ok_or("path")?));
        snapshots.push(bytes);
    }
    assert_eq!(snapshots[0], snapshots[1]);
    Ok(())
}

#[test]
fn utc_windows_exclude_future_days_and_retain_only_thirty() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let record = || {
        cli(dir)
            .args(["feedback", "step", "--case", "unknown"])
            .output()
    };
    assert!(record()?.status.success());
    let now = report(dir)?["utc_day"].as_u64().ok_or("day")?;
    let path = state(dir);
    let days: Value = serde_json::from_slice(&fs::read(&path)?)?;
    let sample = &days[now.to_string()];
    let mut history = std::collections::BTreeMap::new();
    for age in [0, 6, 7, 29, 30] {
        history.insert(now - age, sample);
    }
    fs::write(&path, serde_json::to_vec(&history)?)?;
    let json = report(dir)?;
    assert_eq!(json["last_7_days"]["counts"]["steps"]["unknown"], 2);
    assert_eq!(json["last_30_days"]["counts"]["steps"]["unknown"], 4);
    assert!(record()?.status.success());
    let stored: Value = serde_json::from_slice(&fs::read(&path)?)?;
    assert!(stored.get((now - 30).to_string()).is_none());
    history.insert(now + 1, sample);
    let future = serde_json::to_vec(&history)?;
    fs::write(&path, &future)?;
    assert_eq!(report(dir)?["last_7_days"]["counts"]["steps"]["unknown"], 2);
    assert_eq!(record()?.status.code(), Some(2));
    assert_eq!(fs::read(path)?, future);
    Ok(())
}

#[test]
fn streaming_abort_is_distinct_from_child_signal_and_empty_scan() -> Result {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let signal = cli(dir).args(["run", "--", "kill -TERM $$"]).output()?;
    assert_eq!(signal.status.code(), Some(143));
    let scan = cli(dir).arg("scan").stdin(Stdio::null()).output()?;
    assert!(scan.status.success());
    let bytes = dir.join("source");
    fs::write(&bytes, b"plain")?;
    let run = || -> Result<_> {
        Ok(cli(dir)
            .args(["run", "--raw", "--stdin", "--exec", "--", "cat"])
            .stdin(fs::File::open(&bytes)?)
            .output()?)
    };
    assert_eq!(run()?.stdout, b"plain");
    fs::write(
        &bytes,
        format!("{{\"msg\":\"{}\"}}", "a".repeat(1024 * 1024)),
    )?;
    assert_eq!(run()?.status.code(), Some(2));
    let json = report(dir)?;
    let counts = &json["last_7_days"]["counts"];
    assert_eq!(counts["operations"]["scan"]["complete"], 1);
    assert_eq!(counts["operations"]["raw_stdin"]["calls"], 2);
    assert_eq!(counts["operations"]["raw_stdin"]["input_bytes"], 5);
    assert_eq!(counts["raw_output"]["stdout"], 5);
    assert_eq!(counts["stage"]["json_limit"], 1);
    assert_eq!(counts["capture_abort_requested"], 1);
    assert_eq!(counts["failed_after_spawn"], 1);
    assert!(counts["child"]["signal"].as_u64().is_some_and(|n| n >= 1));
    Ok(())
}

#[test]
fn retry_reasons_stay_with_the_reporting_operation_without_any_identifier() -> Result {
    let mut snapshots = Vec::new();
    for (run_reason, compare_reason) in [("planned", "child_failure"), ("child_failure", "planned")]
    {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        fs::write(dir.join("a"), br#"[{"id":"private-row"}]"#)?;
        let compared = cli(dir)
            .env("BROXY_EFFICIENCY_PURPOSE", "retry")
            .env("BROXY_EFFICIENCY_REASON", compare_reason)
            .args(["reconcile", "--key", "id", "a", "a"])
            .output()?;
        assert!(compared.status.success());
        let run = cli(dir)
            .env("BROXY_EFFICIENCY_PURPOSE", "retry")
            .env("BROXY_EFFICIENCY_REASON", run_reason)
            .args(["run", "--", "printf", "done"])
            .output()?;
        assert!(run.status.success());
        for purpose in ["drill", "verify", "initial", "invalid"] {
            let out = cli(dir)
                .env("BROXY_EFFICIENCY_PURPOSE", purpose)
                .env("BROXY_EFFICIENCY_REASON", "private-input")
                .args(["run", "--", "printf", "done"])
                .output()?;
            assert!(out.status.success());
        }
        let mut json = report(dir)?;
        for window in ["last_7_days", "last_30_days"] {
            let counts = &json[window]["counts"];
            assert_eq!(counts["retry_reasons"]["run"][run_reason], 1);
            assert_eq!(counts["retry_reasons"]["reconcile"][compare_reason], 1);
            assert_eq!(
                counts["drill_reasons"],
                serde_json::json!({"run":{"unknown":1}})
            );
        }
        let bytes = fs::read_to_string(state(dir))?;
        assert!(!bytes.contains("private-"));
        snapshots.push(json["last_7_days"]["counts"]["retry_reasons"].take());
        // Old daily rows remain readable, without inventing an attribution.
        let mut old: Value = serde_json::from_str(&bytes)?;
        for day in old.as_object_mut().ok_or("days")?.values_mut() {
            let row = day.as_object_mut().ok_or("day")?;
            row.remove("retry_reasons");
            row.remove("drill_reasons");
        }
        fs::write(state(dir), serde_json::to_vec(&old)?)?;
        let saved = report(dir)?;
        let before = &saved["last_7_days"]["counts"];
        assert_eq!(before["purpose"]["retry"]["calls"], 2);
        assert_eq!(before["retry_reasons"], serde_json::json!({}));
    }
    assert_ne!(snapshots[0], snapshots[1]);
    Ok(())
}

#[test]
fn all_categories_saturate_within_the_store_limit() -> Result {
    use serde_json::json;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let step = || {
        cli(dir)
            .args(["feedback", "step", "--case", "unknown"])
            .output()
    };
    assert!(step()?.status.success());
    let now = report(dir)?["utc_day"].as_u64().ok_or("day")?;
    let n = u64::MAX;
    let mut full = json!({
        "raw_input": {"stdout":n,"stderr":n},
        "raw_output": {"stdout":n,"stderr":n},
        "failed_before_spawn": n, "failed_after_spawn": n, "late_flush_failed":n,
        "child_zero_and_output_failed":n,"capture_abort_requested":n
    });
    for (field, keys) in [
        (
            "operations",
            "run run_triage raw raw_stdin scan grep grep_raw slice slice_raw log_triage grep_view grep_view_raw slice_budget project handoff reconcile",
        ),
        (
            "child",
            "not_started spawn_failed exit_zero exit_nonzero signal unknown not_applicable",
        ),
        (
            "stage",
            "ok policy configuration reference spawn capture invalid_utf8 json_limit redaction ipc presentation wait unknown local_input local_compute",
        ),
        ("delivery", "complete reader_closed write_fault"),
        ("measurement", "complete partial unavailable"),
        ("purpose", "initial verify drill retry unknown"),
        (
            "reason",
            "planned missing_detail capture_gap reference_unavailable filter_failure child_failure wrong_request changed_input other unknown",
        ),
        (
            "mode_switch",
            "unchanged to_raw to_summary to_triage other unknown",
        ),
        ("log_purpose", "initial verify drill retry unknown"),
        ("log_drill", "forced other unknown"),
        ("steps", "first_pass recovered unresolved abandoned unknown"),
    ] {
        for key in keys.split_ascii_whitespace() {
            full[field][key] = match field {
                "operations" => {
                    json!({"calls":n,"complete":n,"input_bytes":n,"output_bytes":n,"expanded_bytes":n})
                }
                "purpose" | "reason" | "mode_switch" | "log_purpose" | "log_drill" => {
                    json!({"calls":n,"output_bytes":n})
                }
                _ => json!(n),
            }
        }
    }
    let reasons: std::collections::BTreeMap<_, _> = full["reason"]
        .as_object()
        .ok_or("reasons")?
        .keys()
        .map(|key| (key, n))
        .collect();
    let pairs = full["operations"]
        .as_object()
        .ok_or("operations")?
        .keys()
        .map(|op| (op, &reasons))
        .collect::<std::collections::BTreeMap<_, _>>();
    let matrix = serde_json::to_value(pairs)?;
    full["retry_reasons"] = matrix.clone();
    full["drill_reasons"] = matrix;
    let days: std::collections::BTreeMap<_, _> = (0..30).map(|age| (now - age, &full)).collect();
    let bytes = serde_json::to_vec(&days)?;
    assert!(bytes.len() <= 560 * 1024, "saturated size {}", bytes.len());
    assert_eq!(
        serde_json::to_string(&full)?
            .matches(&n.to_string())
            .count(),
        500
    );
    fs::write(state(dir), bytes)?;
    assert!(step()?.status.success());
    let json = report(dir)?;
    assert_eq!(json["last_30_days"]["counts"], full);
    assert!(fs::metadata(state(dir))?.len() <= 24 * 1024);
    assert!(fs::metadata(archive(dir))?.len() <= 560 * 1024);
    Ok(())
}

#[test]
fn legacy_single_file_migrates_to_archive_and_same_day_writes_stay_hot() -> Result {
    use std::io::Write;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let run_scan = |payload: &[u8]| -> Result<_> {
        let mut child = cli(dir)
            .env("BROXY_EFFICIENCY_PURPOSE", "initial")
            .env("BROXY_EFFICIENCY_REASON", "planned")
            .env("BROXY_EFFICIENCY_SWITCH", "unchanged")
            .arg("scan")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child
            .stdin
            .take()
            .ok_or("missing stdin")?
            .write_all(payload)?;
        Ok(child.wait_with_output()?)
    };
    let payload = b"ok line\n".repeat(64);
    let seed = run_scan(&payload)?;
    assert!(seed.status.success() && seed.stdout == payload && seed.stderr.is_empty());
    let now = report(dir)?["utc_day"].as_u64().ok_or("utc_day")?;
    let active_file = state(dir);
    let archive_file = archive(dir);
    assert!(!archive_file.exists());
    let active_json: Value = serde_json::from_slice(&fs::read(&active_file)?)?;
    let today_row = &active_json[now.to_string()];
    // Build a richer prior-day row to mirror a mixed 30-day history.
    let prior_row = serde_json::json!({
        "operations": {
            "run": {"calls":20,"complete":20,"input_bytes":1080500,"output_bytes":1640,"expanded_bytes":0},
            "grep_raw": {"calls":20,"complete":20,"input_bytes":0,"output_bytes":280,"expanded_bytes":0},
            "grep_view": {"calls":20,"complete":20,"input_bytes":0,"output_bytes":620,"expanded_bytes":0},
            "slice": {"calls":20,"complete":20,"input_bytes":0,"output_bytes":520,"expanded_bytes":0},
            "slice_budget": {"calls":20,"complete":20,"input_bytes":0,"output_bytes":2300,"expanded_bytes":0},
            "slice_raw": {"calls":20,"complete":16,"input_bytes":0,"output_bytes":400,"expanded_bytes":0}
        },
        "retry_reasons": {"grep_raw": {"wrong_request": 16}},
        "drill_reasons": {"grep_view": {"missing_detail": 16}, "slice_raw": {"capture_gap": 12, "reference_unavailable": 4}},
        "child": {"exit_zero": 20, "not_applicable": 100},
        "stage": {"ipc": 4, "ok": 116},
        "delivery": {"complete": 120},
        "measurement": {"complete": 116, "partial": 4},
        "purpose": {
            "initial": {"calls":20,"output_bytes":1640},
            "verify": {"calls":36,"output_bytes":1260},
            "drill": {"calls":32,"output_bytes":796},
            "retry": {"calls":16,"output_bytes":224},
            "unknown": {"calls":16,"output_bytes":1840}
        },
        "reason": {
            "planned": {"calls":56,"output_bytes":2900},
            "missing_detail": {"calls":16,"output_bytes":496},
            "capture_gap": {"calls":12,"output_bytes":300},
            "reference_unavailable": {"calls":4,"output_bytes":0},
            "wrong_request": {"calls":16,"output_bytes":224},
            "unknown": {"calls":16,"output_bytes":1840}
        },
        "mode_switch": {
            "unchanged": {"calls":60,"output_bytes":3440},
            "to_raw": {"calls":40,"output_bytes":680},
            "unknown": {"calls":20,"output_bytes":1640}
        },
        "log_purpose": {
            "verify": {"calls":36,"output_bytes":1260},
            "drill": {"calls":32,"output_bytes":796},
            "retry": {"calls":16,"output_bytes":224},
            "unknown": {"calls":16,"output_bytes":1840}
        },
        "log_drill": {
            "forced": {"calls":32,"output_bytes":796},
            "other": {"calls":52,"output_bytes":1484},
            "unknown": {"calls":16,"output_bytes":1840}
        },
        "steps": {"first_pass": 4, "recovered": 12, "unresolved": 4},
        "raw_input": {"stdout": 0, "stderr": 0},
        "raw_output": {"stdout": 0, "stderr": 0},
        "failed_before_spawn": 0,
        "failed_after_spawn": 0,
        "child_zero_and_output_failed": 0,
        "capture_abort_requested": 0,
        "late_flush_failed": 0
    });
    let mut legacy = std::collections::BTreeMap::new();
    legacy.insert(now, today_row.clone());
    for age in 1..=30u64 {
        legacy.insert(now - age, prior_row.clone());
    }
    let legacy_bytes = serde_json::to_vec(&legacy)?;
    fs::write(&active_file, &legacy_bytes)?;

    // Read-only report reads legacy single file without creating archive or rewriting disk.
    let before = report(dir)?;
    assert!(!archive_file.exists());
    assert_eq!(fs::read(&active_file)?, legacy_bytes);
    assert_eq!(before["last_7_days"]["counts"]["steps"]["first_pass"], 24);
    assert_eq!(before["last_30_days"]["counts"]["steps"]["first_pass"], 116);
    assert_eq!(
        before["last_30_days"]["counts"]["operations"]["scan"]["complete"],
        1
    );

    // First write migrates closed days to archive, drops now - 30, keeps only today hot.
    let first = run_scan(&payload)?;
    assert!(first.status.success() && first.stdout == payload);
    assert!(archive_file.exists());
    assert_eq!(fs::metadata(&active_file)?.mode() & 0o077, 0);
    assert_eq!(fs::metadata(&archive_file)?.mode() & 0o077, 0);
    let hot_after: Value = serde_json::from_slice(&fs::read(&active_file)?)?;
    let cold_after: Value = serde_json::from_slice(&fs::read(&archive_file)?)?;
    assert_eq!(hot_after.as_object().ok_or("hot")?.len(), 1);
    assert!(hot_after.get(now.to_string()).is_some());
    assert_eq!(cold_after.as_object().ok_or("cold")?.len(), 29);
    assert!(cold_after.get((now - 30).to_string()).is_none());
    assert!(cold_after.get(now.to_string()).is_none());

    // Subsequent same-day writes must leave archive untouched and write >10x fewer bytes.
    let archive_ino = fs::metadata(&archive_file)?.ino();
    let archive_bytes = fs::read(&archive_file)?;
    for _ in 0..5 {
        let out = run_scan(&payload)?;
        assert!(out.status.success() && out.stdout == payload);
    }
    assert_eq!(fs::metadata(&archive_file)?.ino(), archive_ino);
    assert_eq!(fs::read(&archive_file)?, archive_bytes);
    let active_len = fs::metadata(&active_file)?.len();
    let combined_len = active_len + fs::metadata(&archive_file)?.len();
    assert!(
        combined_len > active_len * 10,
        "expected >10x smaller active write: active={active_len}, combined={combined_len}"
    );

    let after = report(dir)?;
    assert_eq!(after["last_7_days"]["counts"]["steps"]["first_pass"], 24);
    assert_eq!(after["last_30_days"]["counts"]["steps"]["first_pass"], 116);
    assert_eq!(
        after["last_30_days"]["counts"]["operations"]["scan"]["complete"],
        7
    );
    assert_eq!(
        after["last_30_days"]["counts"]["operations"]["scan"]["input_bytes"],
        u64::try_from(payload.len())? * 7
    );
    assert!(!fs::read_to_string(&active_file)?.contains("ok line"));
    assert!(!fs::read_to_string(&archive_file)?.contains("ok line"));
    Ok(())
}

#[test]
fn rollover_interruptions_keep_each_day_once_and_prune_expired_archive() -> Result {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let step = |case: &str| cli(dir).args(["feedback", "step", "--case", case]).output();
    assert!(step("first_pass")?.status.success());
    let now = report(dir)?["utc_day"].as_u64().ok_or("utc_day")?;
    let active_file = state(dir);
    let archive_file = archive(dir);
    let one_day =
        serde_json::from_slice::<Value>(&fs::read(&active_file)?)?[now.to_string()].clone();
    let write_private = |path: &Path, value: &Value| -> Result {
        fs::write(path, serde_json::to_vec(value)?)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(())
    };

    // 1) Crash between archive and active replace: duplicate prior day counted once.
    let prev = (now - 1).to_string();
    let older = (now - 2).to_string();
    write_private(&active_file, &serde_json::json!({ &prev: &one_day }))?;
    write_private(
        &archive_file,
        &serde_json::json!({ &older: &one_day, &prev: &one_day }),
    )?;
    let mid = report(dir)?;
    assert_eq!(mid["last_7_days"]["counts"]["steps"]["first_pass"], 2);
    assert!(step("first_pass")?.status.success());
    let after_rollover = report(dir)?;
    assert_eq!(
        after_rollover["last_7_days"]["counts"]["steps"]["first_pass"],
        3
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&active_file)?)?
            .as_object()
            .ok_or("active")?
            .len(),
        1
    );

    // 2) Active supersedes stale duplicate in archive during rollover.
    let mut two_steps = one_day.clone();
    two_steps["steps"]["first_pass"] = serde_json::json!(2);
    write_private(&active_file, &serde_json::json!({ &prev: &two_steps }))?;
    write_private(&archive_file, &serde_json::json!({ &prev: &one_day }))?;
    assert_eq!(
        report(dir)?["last_7_days"]["counts"]["steps"]["first_pass"],
        2
    );
    assert!(step("first_pass")?.status.success());
    assert_eq!(
        report(dir)?["last_7_days"]["counts"]["steps"]["first_pass"],
        3
    );

    // 3) Crash mid-legacy-migration (both files contain prev, active also contains today).
    write_private(
        &active_file,
        &serde_json::json!({ &prev: &one_day, now.to_string(): &one_day }),
    )?;
    write_private(&archive_file, &serde_json::json!({ &prev: &one_day }))?;
    assert_eq!(
        report(dir)?["last_7_days"]["counts"]["steps"]["first_pass"],
        2
    );
    assert!(step("first_pass")?.status.success());
    assert_eq!(
        report(dir)?["last_7_days"]["counts"]["steps"]["first_pass"],
        3
    );

    // 4) Recovery when today exists only in archive and active is absent.
    fs::remove_file(&active_file)?;
    write_private(
        &archive_file,
        &serde_json::json!({ &prev: &one_day, now.to_string(): &one_day }),
    )?;
    assert!(step("first_pass")?.status.success());
    assert_eq!(
        report(dir)?["last_7_days"]["counts"]["steps"]["first_pass"],
        3
    );

    // 5) Expired days in both files purge archive to empty map on rollover.
    write_private(
        &active_file,
        &serde_json::json!({ (now - 31).to_string(): &one_day }),
    )?;
    write_private(
        &archive_file,
        &serde_json::json!({ (now - 30).to_string(): &one_day }),
    )?;
    assert!(step("recovered")?.status.success());
    assert_eq!(fs::read(&archive_file)?, b"{}");
    let purged = report(dir)?;
    assert_eq!(purged["last_30_days"]["counts"]["steps"]["recovered"], 1);
    assert!(
        purged["last_30_days"]["counts"]["steps"]
            .get("first_pass")
            .is_none()
    );

    // 6) Expired-only active with no archive does not create an unnecessary archive file.
    fs::remove_file(&archive_file)?;
    write_private(
        &active_file,
        &serde_json::json!({ (now - 30).to_string(): &one_day }),
    )?;
    assert!(step("abandoned")?.status.success());
    assert!(!archive_file.exists());
    assert_eq!(
        report(dir)?["last_30_days"]["counts"]["steps"]["abandoned"],
        1
    );
    Ok(())
}

#[test]
fn archive_clock_skew_corruption_privacy_and_limits_fail_closed() -> Result {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let step = || {
        cli(dir)
            .args(["feedback", "step", "--case", "unknown"])
            .output()
    };
    let run = || {
        cli(dir)
            .args(["run", "--", "sh", "-c", "printf ok; exit 19"])
            .output()
    };
    assert!(step()?.status.success());
    let now = report(dir)?["utc_day"].as_u64().ok_or("utc_day")?;
    let active_file = state(dir);
    let archive_file = archive(dir);
    let one_day =
        serde_json::from_slice::<Value>(&fs::read(&active_file)?)?[now.to_string()].clone();
    let prev = serde_json::to_vec(&serde_json::json!({ (now - 1).to_string(): &one_day }))?;

    let baseline = cli(dir)
        .env("BROXY_EFFICIENCY", "0")
        .args(["run", "--", "sh", "-c", "printf ok; exit 19"])
        .output()?;
    assert_eq!(baseline.status.code(), Some(19));

    // 1) Future date in archive: report excludes it; rollover refuses without mutating disk.
    let future = serde_json::to_vec(&serde_json::json!({ (now + 1).to_string(): &one_day }))?;
    fs::write(&active_file, &prev)?;
    fs::write(&archive_file, &future)?;
    fs::set_permissions(&archive_file, fs::Permissions::from_mode(0o600))?;
    assert_eq!(report(dir)?["last_7_days"]["counts"]["steps"]["unknown"], 1);
    assert_eq!(step()?.status.code(), Some(2));
    assert_eq!(fs::read(&active_file)?, prev);
    assert_eq!(fs::read(&archive_file)?, future);
    let business = run()?;
    assert_eq!(business.status.code(), Some(19));
    assert_eq!(business.stdout, baseline.stdout);
    assert_eq!(business.stderr, baseline.stderr);
    assert_eq!(fs::read(&active_file)?, prev);
    assert_eq!(fs::read(&archive_file)?, future);

    // 2) Corrupt archive fails closed without leaking payload text.
    let corrupt = b"{\"1\":{\"private_archive_fixture\":true}}";
    fs::write(&archive_file, corrupt)?;
    let bad_report = cli(dir).args(["feedback", "efficiency"]).output()?;
    assert_eq!(bad_report.status.code(), Some(2));
    assert!(bad_report.stdout.is_empty());
    assert!(!String::from_utf8(bad_report.stderr)?.contains("private_archive_fixture"));
    let bad_step = step()?;
    assert_eq!(bad_step.status.code(), Some(2));
    assert!(!String::from_utf8(bad_step.stderr)?.contains("private_archive_fixture"));
    assert_eq!(fs::read(&archive_file)?, corrupt);
    assert_eq!(run()?.status.code(), Some(19));

    // 3) Group/world permissions, hardlink, oversized archive, and symlink all fail closed.
    let valid_archive =
        serde_json::to_vec(&serde_json::json!({ (now - 2).to_string(): &one_day }))?;
    fs::write(&archive_file, &valid_archive)?;
    fs::set_permissions(&archive_file, fs::Permissions::from_mode(0o644))?;
    assert_eq!(
        cli(dir)
            .args(["feedback", "efficiency"])
            .output()?
            .status
            .code(),
        Some(2)
    );
    assert_eq!(step()?.status.code(), Some(2));
    assert_eq!(run()?.status.code(), Some(19));

    fs::set_permissions(&archive_file, fs::Permissions::from_mode(0o600))?;
    let linked = dir.join("hardlink");
    fs::hard_link(&archive_file, &linked)?;
    assert_eq!(
        cli(dir)
            .args(["feedback", "efficiency"])
            .output()?
            .status
            .code(),
        Some(2)
    );
    assert_eq!(step()?.status.code(), Some(2));
    fs::remove_file(&linked)?;

    let oversized = vec![b' '; 560 * 1024 + 1];
    fs::write(&archive_file, &oversized)?;
    assert_eq!(
        cli(dir)
            .args(["feedback", "efficiency"])
            .output()?
            .status
            .code(),
        Some(2)
    );
    assert_eq!(step()?.status.code(), Some(2));
    assert_eq!(fs::read(&archive_file)?.len(), oversized.len());

    let other = dir.join("other-archive");
    fs::rename(&archive_file, &other)?;
    symlink(&other, &archive_file)?;
    assert_eq!(
        cli(dir)
            .args(["feedback", "efficiency"])
            .output()?
            .status
            .code(),
        Some(2)
    );
    assert_eq!(step()?.status.code(), Some(2));
    assert!(archive_file.is_symlink());
    assert_eq!(run()?.status.code(), Some(19));
    fs::remove_file(&archive_file)?;

    // 4) Oversized active file also fails closed without breaking business command.
    fs::write(&active_file, &oversized)?;
    assert_eq!(
        cli(dir)
            .args(["feedback", "efficiency"])
            .output()?
            .status
            .code(),
        Some(2)
    );
    assert_eq!(step()?.status.code(), Some(2));
    assert_eq!(run()?.status.code(), Some(19));

    // 5) Dangling symlink at the feedback directory fails closed on report too.
    let dangling = tempfile::tempdir()?;
    let app = dangling.path().join(".local/state/broxy");
    fs::create_dir_all(&app)?;
    fs::set_permissions(&app, fs::Permissions::from_mode(0o700))?;
    symlink(dangling.path().join("missing-target"), app.join("feedback"))?;
    assert_eq!(
        cli(dangling.path())
            .args(["feedback", "efficiency"])
            .output()?
            .status
            .code(),
        Some(2)
    );
    Ok(())
}
