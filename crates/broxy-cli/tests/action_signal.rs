//! End-to-end tests for the single-call `BROXY_EFFICIENCY_ACTION` signal:
//! strict ASCII grammar, legacy precedence (including empty and non-UTF-8 vars),
//! independent `_SWITCH`, double opt-in, zero inference from command/history/exit code,
//! strict legacy disk schema, zero leaks, and non-inheritance across all spawn paths.

use broxy_proxy::{IpcRequest, IpcServer, SessionDaemon, send_ipc_request};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

const ALL_REASONS: [&str; 10] = [
    "planned",
    "missing_detail",
    "capture_gap",
    "reference_unavailable",
    "filter_failure",
    "child_failure",
    "wrong_request",
    "changed_input",
    "other",
    "unknown",
];

/// Strict `0.2.7-efficiency1` on-disk schema: any extra field fails deserialization.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyDay {
    operations: BTreeMap<String, Value>,
    #[serde(default)]
    retry_reasons: BTreeMap<String, BTreeMap<String, u64>>,
    #[serde(default)]
    drill_reasons: BTreeMap<String, BTreeMap<String, u64>>,
    child: BTreeMap<String, u64>,
    stage: BTreeMap<String, u64>,
    delivery: BTreeMap<String, u64>,
    measurement: BTreeMap<String, u64>,
    purpose: BTreeMap<String, Value>,
    reason: BTreeMap<String, Value>,
    mode_switch: BTreeMap<String, Value>,
    log_purpose: BTreeMap<String, Value>,
    log_drill: BTreeMap<String, Value>,
    steps: BTreeMap<String, u64>,
    raw_input: Value,
    raw_output: Value,
    failed_before_spawn: u64,
    failed_after_spawn: u64,
    child_zero_and_output_failed: u64,
    capture_abort_requested: u64,
    late_flush_failed: u64,
}

fn temp_dir() -> Result<tempfile::TempDir> {
    let tmp = tempfile::Builder::new().prefix("a").rand_bytes(3).tempdir()?;
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700))?;
    Ok(tmp)
}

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
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn approx(value: &Value, expected: f64) -> Result {
    let actual = value.as_f64().ok_or("expected f64")?;
    assert!(
        (actual - expected).abs() < 1e-12,
        "actual={actual} expected={expected}"
    );
    Ok(())
}

struct SessionCleanup(PathBuf);

impl Drop for SessionCleanup {
    fn drop(&mut self) {
        let Ok(entries) = fs::read_dir(&self.0) else {
            return;
        };
        let mut sockets = Vec::new();
        for entry in entries.flatten() {
            let sock = entry.path().join("ipc");
            if sock.exists() {
                let _ = send_ipc_request(&sock, &IpcRequest::Shutdown);
                sockets.push(sock);
            }
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        for sock in sockets {
            while sock.exists() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

#[test]
fn valid_action_signals_cover_all_24_forms_and_preserve_legacy_disk_schema() -> Result {
    let tmp = temp_dir()?;
    let dir = tmp.path();
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let ipc = IpcServer::bind(dir.join("live"), daemon.client())?;
    let source = "alpha\nbeta\n".repeat(4000);
    fs::write(dir.join("input"), &source)?;

    // 1. Bare `start` on `run` producing a log handle.
    let initial = cli(dir)
        .env("BROXY_EFFICIENCY_ACTION", "start")
        .env("BROXY_EFFICIENCY_SWITCH", "unchanged")
        .args(["run", "--socket", "live", "--", "cat", "input"])
        .output()?;
    assert!(initial.status.success());
    let text = String::from_utf8(initial.stdout)?;
    let start = text.find("{{ref:log_").ok_or("missing log handle")?;
    let end = text[start..].find("}}").ok_or("unterminated handle")? + 2;
    let handle = &text[start..start + end];

    // 2. Bare `check`, `read`, `repeat` with independent `_SWITCH`.
    for (action, switch) in [
        ("check", "to_summary"),
        ("read", "to_triage"),
        ("repeat", "other"),
    ] {
        let out = cli(dir)
            .env("BROXY_EFFICIENCY_ACTION", action)
            .env("BROXY_EFFICIENCY_SWITCH", switch)
            .args(["run", "--", "printf", "ok"])
            .output()?;
        assert!(out.status.success());
    }

    // 3. All 10 `read:<reason>` on `log slice`.
    for reason in ALL_REASONS {
        let out = cli(dir)
            .env("BROXY_EFFICIENCY_ACTION", format!("read:{reason}"))
            .args(["log", "slice", handle, "1..2", "--socket", "live"])
            .output()?;
        assert!(out.status.success());
    }

    // 4. All 10 `repeat:<reason>` on `run`, with `_SWITCH=to_raw` on `filter_failure`.
    for reason in ALL_REASONS {
        let mut cmd = cli(dir);
        cmd.env("BROXY_EFFICIENCY_ACTION", format!("repeat:{reason}"));
        if reason == "filter_failure" {
            cmd.env("BROXY_EFFICIENCY_SWITCH", "to_raw");
        }
        let out = cmd.args(["run", "--", "printf", "ok"]).output()?;
        assert!(out.status.success());
    }

    ipc.shutdown();
    daemon.shutdown();

    // Strict legacy on-disk format check (zero extra fields).
    let disk_raw = fs::read_to_string(state(dir))?;
    let parsed_legacy: BTreeMap<u64, LegacyDay> = serde_json::from_str(&disk_raw)?;
    assert_eq!(parsed_legacy.len(), 1);

    let rep = report(dir)?;
    let counts = &rep["last_7_days"]["counts"];
    let metrics = &rep["last_7_days"]["metrics"];
    assert_eq!(counts["purpose"]["initial"]["calls"], 1);
    assert_eq!(counts["purpose"]["verify"]["calls"], 1);
    assert_eq!(counts["purpose"]["drill"]["calls"], 11);
    assert_eq!(counts["purpose"]["retry"]["calls"], 11);
    assert!(counts["purpose"].get("unknown").is_none());

    assert_eq!(counts["reason"]["unknown"]["calls"], 5);
    assert_eq!(counts["reason"]["planned"]["calls"], 3);
    for reason in ALL_REASONS {
        if reason != "unknown" && reason != "planned" {
            assert_eq!(counts["reason"][reason]["calls"], 2, "reason={reason}");
        }
        assert_eq!(counts["drill_reasons"]["slice"][reason], 1);
        let expected_retry = if reason == "unknown" { 2 } else { 1 };
        assert_eq!(counts["retry_reasons"]["run"][reason], expected_retry);
    }
    assert_eq!(counts["drill_reasons"]["run"], json!({"unknown": 1}));

    assert_eq!(counts["mode_switch"]["unchanged"]["calls"], 1);
    assert_eq!(counts["mode_switch"]["to_summary"]["calls"], 1);
    assert_eq!(counts["mode_switch"]["to_triage"]["calls"], 1);
    assert_eq!(counts["mode_switch"]["other"]["calls"], 1);
    assert_eq!(counts["mode_switch"]["to_raw"]["calls"], 1);
    assert_eq!(counts["mode_switch"]["unknown"]["calls"], 19);

    assert_eq!(counts["log_purpose"]["drill"]["calls"], 10);
    assert_eq!(counts["log_drill"]["forced"]["calls"], 3);
    assert_eq!(counts["log_drill"]["unknown"]["calls"], 2);
    assert_eq!(counts["log_drill"]["other"]["calls"], 5);

    let attr = &metrics["attribution"];
    assert_eq!(attr["status"], "complete");
    assert_eq!(attr["all"]["total_calls"], 24);
    assert_eq!(attr["all"]["initial_calls"], 1);
    assert_eq!(attr["all"]["verify_calls"], 1);
    assert_eq!(attr["all"]["unknown_purpose_calls"], 0);
    assert_eq!(attr["all"]["forced_rework_calls"], 8);
    assert_eq!(attr["all"]["planned_check_calls"], 3);
    assert_eq!(attr["all"]["task_fix_calls"], 6);
    assert_eq!(attr["all"]["unknown_rework_calls"], 6);
    assert_eq!(attr["all"]["unattributed_rework_calls"], 0);
    assert_eq!(attr["logs"]["total_calls"], 10);
    assert_eq!(attr["logs"]["forced_rework_calls"], 4);
    assert_eq!(attr["logs"]["planned_check_calls"], 1);
    assert_eq!(attr["logs"]["task_fix_calls"], 3);
    assert_eq!(attr["logs"]["unknown_rework_calls"], 2);
    approx(&metrics["call_coverage"], 1.0)?;
    approx(&metrics["forced_rework_bounds"]["lower"], 8.0 / 24.0)?;
    approx(&metrics["forced_rework_bounds"]["upper"], 14.0 / 24.0)?;
    approx(&metrics["log_forced_rework_bounds"]["lower"], 4.0 / 10.0)?;
    approx(&metrics["log_forced_rework_bounds"]["upper"], 6.0 / 10.0)?;
    Ok(())
}

#[test]
fn invalid_missing_ambiguous_non_ascii_and_non_utf8_actions_never_guess_or_leak() -> Result {
    let tmp = temp_dir()?;
    let dir = tmp.path();

    // Missing ACTION.
    let missing = cli(dir).args(["run", "--", "printf", "ok"]).output()?;
    assert!(missing.status.success());

    let oversized = format!("read:{}", "x".repeat(40));
    let invalid_strings = [
        "",
        " ",
        " start",
        "start ",
        "start\n",
        "START",
        "Check",
        "read:PLANNED",
        "start:planned",
        "start:unknown",
        "check:planned",
        "check:unknown",
        "read:",
        "repeat:",
        ":planned",
        "read:bogus",
        "repeat:bogus",
        "read: planned",
        "read :planned",
        "read:missing-detail",
        "read:planned:extra",
        "read::planned",
        "initial",
        "verify",
        "drill",
        "retry",
        "unknown",
        "drill:missing_detail",
        "retry:filter_failure",
        "st\u{0430}rt",
        "read\u{ff1a}planned",
        "private_invalid_secret_marker",
        oversized.as_str(),
    ];

    for bad in invalid_strings {
        let out = cli(dir)
            .env("BROXY_EFFICIENCY_ACTION", bad)
            .args(["run", "--", "printf", "ok"])
            .output()?;
        assert!(out.status.success());
    }

    // Non-UTF-8 ACTION must also map to unknown/unknown while preserving `_SWITCH`.
    let non_utf8 = cli(dir)
        .env(
            "BROXY_EFFICIENCY_ACTION",
            OsStr::from_bytes(b"start\xffprivate_bytes"),
        )
        .env("BROXY_EFFICIENCY_SWITCH", "to_triage")
        .args(["run", "--", "printf", "ok"])
        .output()?;
    assert!(non_utf8.status.success());

    let expected_total = 1 + invalid_strings.len() + 1;
    let rep = report(dir)?;
    let counts = &rep["last_7_days"]["counts"];
    assert_eq!(counts["operations"]["run"]["calls"], expected_total);
    assert_eq!(counts["purpose"], json!({"unknown": {"calls": expected_total, "output_bytes": expected_total * 2}}));
    assert_eq!(counts["reason"], json!({"unknown": {"calls": expected_total, "output_bytes": expected_total * 2}}));
    assert_eq!(counts["retry_reasons"], json!({}));
    assert_eq!(counts["drill_reasons"], json!({}));
    assert_eq!(counts["mode_switch"]["to_triage"]["calls"], 1);
    assert_eq!(counts["mode_switch"]["unknown"]["calls"], expected_total - 1);

    let disk_raw = fs::read_to_string(state(dir))?;
    assert!(!disk_raw.contains("private_"));
    assert!(!rep.to_string().contains("private_"));

    // Non-interference: distinct invalid/private UTF-8 and non-UTF-8 values yield byte-identical disk state.
    let mut snapshots = Vec::new();
    for (utf8_marker, raw_marker) in [
        ("private_alpha_token", b"read:alpha\xffsecret".as_slice()),
        ("private_omega_token", b"repeat:omega\xfeother".as_slice()),
    ] {
        let run_tmp = temp_dir()?;
        let run_dir = run_tmp.path();
        let a = cli(run_dir)
            .env("BROXY_EFFICIENCY_ACTION", utf8_marker)
            .args(["run", "--", "printf", "ok"])
            .output()?;
        assert!(a.status.success());
        let b = cli(run_dir)
            .env("BROXY_EFFICIENCY_ACTION", OsStr::from_bytes(raw_marker))
            .args(["run", "--", "printf", "ok"])
            .output()?;
        assert!(b.status.success());
        let bytes = fs::read_to_string(state(run_dir))?;
        assert!(!bytes.contains("alpha") && !bytes.contains("omega") && !bytes.contains("secret"));
        snapshots.push(bytes);
    }
    assert_eq!(snapshots[0], snapshots[1]);
    Ok(())
}

#[test]
fn legacy_purpose_or_reason_presence_overrides_action_even_when_empty_or_non_utf8() -> Result {
    struct PrecedenceCase {
        purpose: Option<OsString>,
        reason: Option<OsString>,
        action: &'static str,
        switch: Option<&'static str>,
        exp_purpose: &'static str,
        exp_reason: &'static str,
        exp_switch: &'static str,
    }

    let os = |s: &str| Some(OsString::from(s));
    let raw = |b: &[u8]| Some(OsStr::from_bytes(b).to_os_string());
    let oversized = "z".repeat(40);

    let cases = [
        PrecedenceCase {
            purpose: os("initial"),
            reason: None,
            action: "repeat:filter_failure",
            switch: Some("to_raw"),
            exp_purpose: "initial",
            exp_reason: "unknown",
            exp_switch: "to_raw",
        },
        PrecedenceCase {
            purpose: None,
            reason: os("planned"),
            action: "start",
            switch: Some("to_triage"),
            exp_purpose: "unknown",
            exp_reason: "planned",
            exp_switch: "to_triage",
        },
        PrecedenceCase {
            purpose: os(""),
            reason: None,
            action: "check",
            switch: Some("unchanged"),
            exp_purpose: "unknown",
            exp_reason: "unknown",
            exp_switch: "unchanged",
        },
        PrecedenceCase {
            purpose: None,
            reason: os(""),
            action: "read:missing_detail",
            switch: Some("to_summary"),
            exp_purpose: "unknown",
            exp_reason: "unknown",
            exp_switch: "to_summary",
        },
        PrecedenceCase {
            purpose: raw(b"\xffbad_purpose"),
            reason: None,
            action: "check",
            switch: Some("to_raw"),
            exp_purpose: "unknown",
            exp_reason: "unknown",
            exp_switch: "to_raw",
        },
        PrecedenceCase {
            purpose: None,
            reason: raw(b"\x80\xffbad_reason"),
            action: "repeat:filter_failure",
            switch: Some("other"),
            exp_purpose: "unknown",
            exp_reason: "unknown",
            exp_switch: "other",
        },
        PrecedenceCase {
            purpose: os(&oversized),
            reason: None,
            action: "check",
            switch: None,
            exp_purpose: "unknown",
            exp_reason: "unknown",
            exp_switch: "unknown",
        },
        PrecedenceCase {
            purpose: os("drill"),
            reason: raw(b"\x80\xffbad_reason"),
            action: "repeat:planned",
            switch: None,
            exp_purpose: "drill",
            exp_reason: "unknown",
            exp_switch: "unknown",
        },
        PrecedenceCase {
            purpose: raw(b"\xffbad_purpose"),
            reason: os("child_failure"),
            action: "start",
            switch: Some("unchanged"),
            exp_purpose: "unknown",
            exp_reason: "child_failure",
            exp_switch: "unchanged",
        },
    ];

    for (idx, case) in cases.iter().enumerate() {
        let tmp = temp_dir()?;
        let dir = tmp.path();
        let mut cmd = cli(dir);
        cmd.env("BROXY_EFFICIENCY_ACTION", case.action);
        if let Some(p) = &case.purpose {
            cmd.env("BROXY_EFFICIENCY_PURPOSE", p);
        }
        if let Some(r) = &case.reason {
            cmd.env("BROXY_EFFICIENCY_REASON", r);
        }
        if let Some(s) = case.switch {
            cmd.env("BROXY_EFFICIENCY_SWITCH", s);
        }
        let out = cmd.args(["run", "--", "printf", "ok"]).output()?;
        assert!(out.status.success(), "case {idx}");

        let rep = report(dir)?;
        let counts = &rep["last_7_days"]["counts"];
        assert_eq!(counts["purpose"][case.exp_purpose]["calls"], 1, "case {idx}");
        assert_eq!(
            counts["purpose"].as_object().map(serde_json::Map::len),
            Some(1),
            "case {idx}"
        );
        assert_eq!(counts["reason"][case.exp_reason]["calls"], 1, "case {idx}");
        assert_eq!(
            counts["reason"].as_object().map(serde_json::Map::len),
            Some(1),
            "case {idx}"
        );
        assert_eq!(
            counts["mode_switch"][case.exp_switch]["calls"], 1,
            "case {idx}"
        );
        assert_eq!(counts["retry_reasons"], json!({}), "case {idx}");
        if case.exp_purpose == "drill" {
            assert_eq!(
                counts["drill_reasons"],
                json!({"run": {case.exp_reason: 1}}),
                "case {idx}"
            );
        } else {
            assert_eq!(counts["drill_reasons"], json!({}), "case {idx}");
        }
    }
    Ok(())
}

#[test]
fn double_opt_in_and_no_command_history_or_exit_code_inference() -> Result {
    // 1. Double opt-in required: BROXY_EFFICIENCY_ACTION alone or with only one flag writes nothing.
    for (fb, eff) in [
        (None, None),
        (Some("1"), None),
        (None, Some("1")),
        (Some("0"), Some("1")),
        (Some("1"), Some("0")),
    ] {
        let tmp = temp_dir()?;
        let dir = tmp.path();
        let mut cmd = cli(dir);
        cmd.env_remove("BROXY_FEEDBACK")
            .env_remove("BROXY_EFFICIENCY")
            .env("BROXY_EFFICIENCY_ACTION", "check");
        if let Some(v) = fb {
            cmd.env("BROXY_FEEDBACK", v);
        }
        if let Some(v) = eff {
            cmd.env("BROXY_EFFICIENCY", v);
        }
        let out = cmd.args(["run", "--", "printf", "off"]).output()?;
        assert!(out.status.success());
        assert_eq!(out.stdout, b"off");
        assert!(!state(dir).exists());
    }

    // 2. Command behavior (stdout, stderr, exit code) is identical with or without ACTION.
    let tmp = temp_dir()?;
    let dir = tmp.path();
    let plain = cli(dir)
        .args(["run", "--raw", "--", "sh", "-c", "printf out; printf err >&2; exit 17"])
        .output()?;
    let tagged = cli(dir)
        .env("BROXY_EFFICIENCY_ACTION", "check")
        .args(["run", "--raw", "--", "sh", "-c", "printf out; printf err >&2; exit 17"])
        .output()?;
    assert_eq!(plain.status.code(), Some(17));
    assert_eq!(tagged.status.code(), Some(17));
    assert_eq!(plain.stdout, tagged.stdout);
    assert_eq!(plain.stderr, tagged.stderr);

    // 3. No guessing from previous command, repeated command, exit code, or command type.
    let seq_tmp = temp_dir()?;
    let seq_dir = seq_tmp.path();
    fs::write(seq_dir.join("row.json"), br#"[{"id":"1","v":"a"}]"#)?;

    let c1 = cli(seq_dir)
        .env("BROXY_EFFICIENCY_ACTION", "start")
        .args(["run", "--", "printf", "same"])
        .output()?;
    assert!(c1.status.success());
    let c2 = cli(seq_dir)
        .args(["run", "--", "sh", "-c", "exit 17"])
        .output()?;
    assert_eq!(c2.status.code(), Some(17));
    let c3 = cli(seq_dir)
        .args(["run", "--", "printf", "same"])
        .output()?;
    assert!(c3.status.success());
    let c4 = cli(seq_dir)
        .env("BROXY_EFFICIENCY_ACTION", "check")
        .args(["run", "--", "sh", "-c", "exit 17"])
        .output()?;
    assert_eq!(c4.status.code(), Some(17));
    let c5 = cli(seq_dir)
        .args(["reconcile", "--key", "id", "row.json", "row.json"])
        .output()?;
    assert!(c5.status.success());

    let rep = report(seq_dir)?;
    let counts = &rep["last_7_days"]["counts"];
    assert_eq!(counts["purpose"]["initial"]["calls"], 1);
    assert_eq!(counts["purpose"]["verify"]["calls"], 1);
    assert_eq!(counts["purpose"]["unknown"]["calls"], 3);
    assert!(counts["purpose"].get("retry").is_none());
    assert!(counts["purpose"].get("drill").is_none());
    assert_eq!(counts["reason"]["planned"]["calls"], 1);
    assert_eq!(counts["reason"]["unknown"]["calls"], 4);
    assert_eq!(counts["retry_reasons"], json!({}));
    assert_eq!(counts["drill_reasons"], json!({}));
    Ok(())
}

#[test]
fn action_signal_is_single_call_and_never_inherited_by_children_daemon_or_helpers() -> Result {
    // A. Direct child processes (argv --exec and sh -c, opt-in ON and OFF, valid and non-UTF-8).
    let tmp = temp_dir()?;
    let dir = tmp.path();
    for (opt_in, mode_args, raw_action) in [
        (true, vec!["run", "--raw", "--exec", "--", "env"], b"start".as_slice()),
        (false, vec!["run", "--raw", "--exec", "--", "env"], b"repeat:filter_failure".as_slice()),
        (true, vec!["run", "--", "sh", "-c", "env"], b"check\xff".as_slice()),
    ] {
        let mut cmd = cli(dir);
        if !opt_in {
            cmd.env_remove("BROXY_FEEDBACK").env_remove("BROXY_EFFICIENCY");
        }
        let out = cmd
            .env("BROXY_EFFICIENCY_ACTION", OsStr::from_bytes(raw_action))
            .env("BROXY_EFFICIENCY_SWITCH", "to_raw")
            .args(mode_args)
            .output()?;
        assert!(out.status.success());
        let env_text = String::from_utf8(out.stdout)?;
        assert!(!env_text.contains("BROXY_EFFICIENCY"));
        assert!(!env_text.contains("BROXY_FEEDBACK"));
    }

    // B. Nested CLI invocation: outer ACTION=start must NOT inherit into inner `broxy run`.
    let nested_tmp = temp_dir()?;
    let nested_dir = nested_tmp.path();
    let nested = cli(nested_dir)
        .env("BROXY_EFFICIENCY_ACTION", "start")
        .env("BROXY_EFFICIENCY_SWITCH", "to_raw")
        .args([
            "run",
            "--",
            "env",
            "BROXY_FEEDBACK=1",
            "BROXY_EFFICIENCY=1",
            env!("CARGO_BIN_EXE_broxy"),
            "run",
            "--",
            "printf",
            "nested",
        ])
        .output()?;
    assert!(nested.status.success());
    let nested_rep = report(nested_dir)?;
    let nested_counts = &nested_rep["last_7_days"]["counts"];
    assert_eq!(nested_counts["operations"]["run"]["calls"], 2);
    assert_eq!(nested_counts["purpose"]["initial"]["calls"], 1);
    assert_eq!(nested_counts["purpose"]["unknown"]["calls"], 1);
    assert_eq!(nested_counts["mode_switch"]["to_raw"]["calls"], 1);
    assert_eq!(nested_counts["mode_switch"]["unknown"]["calls"], 1);

    // C. Auto-daemon (`broxy session`): must NOT inherit `BROXY_EFFICIENCY_ACTION` or any efficiency env.
    let daemon_tmp = temp_dir()?;
    let daemon_dir = daemon_tmp.path();
    let _cleanup = SessionCleanup(daemon_dir.to_path_buf());
    let repo = daemon_dir.join("r");
    fs::create_dir_all(repo.join(".git"))?;
    let autostart = cli(daemon_dir)
        .current_dir(&repo)
        .env("BROXY_EFFICIENCY_ACTION", "start")
        .env("BROXY_EFFICIENCY_PURPOSE", "retry")
        .env("BROXY_EFFICIENCY_REASON", "planned")
        .env("BROXY_EFFICIENCY_SWITCH", "to_raw")
        .args(["run", "--", "printf", "daemon_ok"])
        .output()?;
    assert!(autostart.status.success());
    let has_socket = fs::read_dir(daemon_dir)?
        .flatten()
        .any(|entry| entry.path().join("ipc").exists());
    assert!(has_socket, "expected automatic workspace session inside tempdir");

    #[cfg(target_os = "linux")]
    {
        let marker = format!("XDG_RUNTIME_DIR={}", daemon_dir.display()).into_bytes();
        let mut found_daemon = false;
        for entry in fs::read_dir("/proc")?.flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(environ) = fs::read(entry.path().join("environ")) else {
                continue;
            };
            if !environ.split(|&b| b == 0).any(|kv| kv == marker.as_slice()) {
                continue;
            }
            let Ok(cmdline) = fs::read(entry.path().join("cmdline")) else {
                continue;
            };
            if cmdline.split(|&b| b == 0).any(|arg| arg == b"session") {
                found_daemon = true;
                for kv in environ.split(|&b| b == 0) {
                    assert!(
                        !kv.starts_with(b"BROXY_EFFICIENCY") && !kv.starts_with(b"BROXY_FEEDBACK="),
                        "auto-daemon inherited forbidden env var"
                    );
                }
            }
        }
        assert!(found_daemon, "expected live broxy session daemon in /proc");
    }

    // D. Helper subprocesses in `broxy check` (`git`) and `broxy doctor` (`nft`, `git`).
    let probe_tmp = temp_dir()?;
    let probe_dir = probe_tmp.path();
    let bin_dir = probe_dir.join("bin");
    fs::create_dir_all(&bin_dir)?;
    let ran_log = probe_dir.join("ran.log");
    let leak_log = probe_dir.join("leak.log");
    fs::write(&ran_log, "")?;
    fs::write(&leak_log, "")?;
    let probe_body = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$0\" >> '{}'\nenv | grep -E '^BROXY_(EFFICIENCY|FEEDBACK)' >> '{}' || true\nexit 1\n",
        ran_log.display(),
        leak_log.display()
    );
    for tool in ["git", "nft"] {
        let path = bin_dir.join(tool);
        fs::write(&path, &probe_body)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    }
    let probe_path = format!("{}:/usr/bin:/bin", bin_dir.display());
    for args in [vec!["check", "--staged"], vec!["doctor"]] {
        let _ = cli(probe_dir)
            .env("PATH", &probe_path)
            .env("BROXY_EFFICIENCY_ACTION", "check")
            .env("BROXY_EFFICIENCY_PURPOSE", "initial")
            .env("BROXY_EFFICIENCY_REASON", "planned")
            .env("BROXY_EFFICIENCY_SWITCH", "to_raw")
            .args(args)
            .output()?;
    }
    let ran = fs::read_to_string(&ran_log)?;
    assert!(ran.contains("/git\n"), "expected git probe to execute: {ran}");
    #[cfg(target_os = "linux")]
    assert!(ran.contains("/nft\n"), "expected nft probe to execute: {ran}");
    let leaked = fs::read_to_string(&leak_log)?;
    assert!(leaked.is_empty(), "helper subprocess inherited env: {leaked}");
    Ok(())
}
