//! Exercise the executable against a fresh, private state root for each case.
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
    Ok(())
}
