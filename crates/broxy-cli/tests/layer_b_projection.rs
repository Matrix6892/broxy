use std::io::Write;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

fn broxy(dir: &TempDir) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join("cfg"))
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env("XDG_RUNTIME_DIR", dir.path().join("run"))
        .env("BROXY_AGENT", "1")
        .env("BROXY_FEEDBACK", "0")
        .env("BROXY_SESSION_MODE", "manual")
        .current_dir(dir.path());
    cmd
}

fn run_stdin(dir: &TempDir, args: &[&str], input: &[u8]) -> Output {
    let mut child = broxy(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    child.stdin.as_mut().expect("stdin").write_all(input).expect("write");
    child.wait_with_output().expect("wait")
}

#[test]
fn scan_and_raw_seal_jsonl_and_mixed_info_with_ansi_and_long_labels() {
    let dir = TempDir::new().expect("tmp");
    let long_label = "L".repeat(20_000);
    let cases = [
        "{\"clientSecret\":\"xJ8\",\"status\":503}\n{\"token\":\"mX7\",\"status\":200}\n".to_owned(),
        "INFO startup\n{\"clientSecret\":\"xJ8\",\"status\":503}\n{\"token\":\"mX7\",\"status\":200}\n".to_owned(),
        "INFO startup {\"clientSecret\":\"xJ8\",\"status\":503}\nWARN ok {\"token\":\"mX7\",\"status\":200}\n".to_owned(),
        "\x1b[31mINFO\x1b[0m startup\n\x1b[32m{\"client\x1b[0mSecret\":\"xJ8\",\"status\":503}\n{\"token\":\"mX7\",\"status\":200}\n".to_owned(),
        format!("INFO pad {}\n{{\"label\":\"{long_label}\",\"status\":\"reachable\",\"clientSecret\":\"xJ8\",\"http\":503}}\n{{\"token\":\"mX7\",\"status\":200}}\n", ".".repeat(16_384)),
    ];
    for (idx, payload) in cases.iter().enumerate() {
        for args in [
            &["scan"][..],
            &["run", "--raw", "--stdin", "--exec", "--", "cat"][..],
        ] {
            let out = run_stdin(&dir, args, payload.as_bytes());
            assert!(out.status.success(), "case {idx} args {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
            let vis = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            assert!(!vis.contains("xJ8") && !vis.contains("mX7"), "leaked secret in case {idx} {args:?}: {vis}");
            assert!(!vis.contains(&long_label), "leaked long label in case {idx}");
            assert!(vis.contains("503") && vis.contains("200"), "lost status in case {idx}");
            if payload.contains("INFO") {
                assert!(vis.contains("INFO"), "lost INFO line in case {idx}");
            }
        }
    }
    // Verify stderr mixed JSONL on run --raw too.
    let stderr_out = broxy(&dir)
        .args(["run", "--raw", "--shell", "--", "printf 'INFO boot\\n{\"clientSecret\":\"xJ8\",\"status\":503}\\n' >&2"])
        .output()
        .expect("stderr raw");
    assert!(stderr_out.status.success() && stderr_out.stdout.is_empty());
    let err_txt = String::from_utf8_lossy(&stderr_out.stderr);
    assert!(!err_txt.contains("xJ8") && err_txt.contains("INFO boot") && err_txt.contains("503"));
}

#[test]
fn project_and_compare_enforce_positive_proof_and_multi_group_completeness() {
    let dir = TempDir::new().expect("tmp");
    let before_path = dir.path().join("before.json");
    std::fs::write(&before_path, r#"[{"node":"host-a","status":"failed"}]"#).expect("write");
    let cmp_args = ["scan", "--project", "--compare", before_path.to_str().expect("utf8")];

    let check = |doc: &str| -> (serde_json::Value, serde_json::Value) {
        let s = run_stdin(&dir, &["scan", "--project"], doc.as_bytes());
        assert!(s.status.success(), "summary failed: {}", String::from_utf8_lossy(&s.stderr));
        let c = run_stdin(&dir, &cmp_args, doc.as_bytes());
        assert!(c.status.success(), "compare failed: {}", String::from_utf8_lossy(&c.stderr));
        (serde_json::from_slice(&s.stdout).expect("s json"), serde_json::from_slice(&c.stdout).expect("c json"))
    };

    // 1. Actual recovery -> HEALTHY
    let (s, c) = check(r#"[{"node":"host-a","status":"healthy"}]"#);
    assert_eq!(s["healthy"], 1);
    assert_eq!(c["verdict"], "HEALTHY");
    assert_eq!(c["resolved_nodes"], 1);

    // 2. Unrecognized failure (CRASHLOOPBACKOFF + DISK_FULL) -> failing, never HEALTHY, never echo DISK_FULL
    let (s, c) = check(r#"[{"node":"host-a","status":"CRASHLOOPBACKOFF","error":"DISK_FULL"}]"#);
    assert_eq!(s["healthy"], 0);
    assert_eq!(s["failing"], 1);
    assert!(!s.to_string().contains("DISK_FULL"));
    assert_ne!(c["verdict"], "HEALTHY");
    assert_eq!(c["resolved_nodes"], 0);

    for fields in [
        r#""status":"healthy","state":"failed""#, r#""state":"ok","status":"down""#,
        r#""http":200,"status_code":503"#, r#""exit_code":0,"exitCode":1"#,
    ] {
        let (s, c) = check(&format!(r#"[{{"node":"host-a",{fields}}}]"#));
        assert_eq!(s["failing"], 1);
        assert_ne!(c["verdict"], "HEALTHY");
        assert_eq!(c["resolved_nodes"], 0);
    }

    // 3. Absent status -> unknown, UNCERTAIN
    let (s, c) = check(r#"[{"node":"host-a"}]"#);
    assert_eq!(s["healthy"], 0);
    assert_eq!(s["unknown"], 1);
    assert_eq!(c["verdict"], "UNCERTAIN");
    assert_eq!(c["resolved_nodes"], 0);

    for row in [r#"[{"node":"host-a","status":null}]"#, r#"[{"node":"host-a","status":"ok","state":null}]"#] {
        let (s, c) = check(row);
        assert_eq!(s["unknown"], 1);
        assert_eq!(c["verdict"], "UNCERTAIN");
        assert_eq!(c["resolved_nodes"], 0);
    }

    // 4. Missing failing node -> INCOMPLETE, missing_failing_nodes=1
    let (_, c) = check(r#"[{"node":"host-b","status":"ok"}]"#);
    assert_eq!(c["verdict"], "INCOMPLETE");
    assert_eq!(c["missing_failing_nodes"], 1);
    assert_eq!(c["resolved_nodes"], 0);

    // 5. Two groups (healthy nodes + failed services) & nested groups -> both counted, never HEALTHY
    let (s, c) = check(r#"{"nodes":[{"node":"host-a","status":"healthy"}],"services":[{"node":"host-b","status":"failed"}]}"#);
    assert_eq!(s["total"], 2);
    assert_eq!(s["healthy"], 1);
    assert_eq!(s["failing"], 1);
    assert_eq!(c["verdict"], "REGRESSED");

    // 6. Duplicate contradictory records on same node -> failing & conflicting, never resolved
    let (s, c) = check(r#"[{"node":"host-a","status":"healthy"},{"node":"host-a","status":"failed"}]"#);
    assert_eq!(s["failing_nodes"], 1);
    assert_eq!(s["conflicting_nodes"], 1);
    assert_ne!(c["verdict"], "HEALTHY");
    assert_eq!(c["resolved_nodes"], 0);

    // 7. High-cardinality ports stay O(1) bounded while preserving distinct_ports
    let rows: Vec<serde_json::Value> = (0..2000).map(|i| serde_json::json!({
        "node": format!("prod-{i:04}.acme.net"), "status": if i % 20 == 0 { "unreachable" } else { "reachable" },
        "http": if i % 20 == 0 { 503 } else { 200 }, "port": 5000 + i
    })).collect();
    let big = serde_json::json!({"environments": rows}).to_string();
    let out = run_stdin(&dir, &["scan", "--project"], big.as_bytes());
    assert!(out.status.success() && out.stdout.len() < 1000, "summary too large: {}", out.stdout.len());
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("big json");
    assert_eq!(doc["distinct_ports"], 2000);
    assert_eq!(doc["by_port_omitted"], 2000);
    assert_eq!(doc["failing_nodes"], 100);
}

#[test]
fn validate_hides_directory_read_path_and_triage_scrubs_prose() {
    let dir = TempDir::new().expect("tmp");
    let priv_dir = dir.path().join("secret_tenant_helvetia");
    std::fs::create_dir(&priv_dir).expect("mkdir");
    let out = broxy(&dir).args(["validate", "json", priv_dir.to_str().expect("utf8")]).output().expect("validate");
    assert!(!out.status.success() && !String::from_utf8_lossy(&out.stderr).contains("secret_tenant_helvetia"));

    let triage = broxy(&dir)
        .args(["run", "--triage", "--", "sh", "-c", "echo 'FATAL custom check drift_7 for tenant=helvetia_bank token=tok_synth_1234567890'; exit 1"])
        .output()
        .expect("triage");
    assert_eq!(triage.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&triage.stdout);
    assert!(!stdout.contains("helvetia_bank") && !stdout.contains("tok_synth_1234567890"), "leaked in {stdout}");
    assert!(stdout.contains("drift_7") && stdout.contains("\"drill_needed\":false"), "lost cause in {stdout}");
}

#[test]
fn agent_only_shortens_complete_actionable_failures_and_keeps_escape_hatches() {
    let dir = TempDir::new().expect("fixture");
    let mut log = "INFO heartbeat for tenant HiddenTeam\n".repeat(90);
    log.push_str("src/main.rs:92:5: error[E0308]: mismatched types for tenant HiddenTeam\n");
    log.push_str("FATAL balance_drift for customer 'Hidden Team'\n");
    std::fs::write(dir.path().join("case"), &log).expect("write");
    for (agent, args, code, shorten) in [
        ("1", vec!["run"], 7, true), ("1", vec!["run"], 0, false),
        ("0", vec!["run"], 7, false), ("1", vec!["run", "--raw"], 7, false),
    ] {
        let result = broxy(&dir).env("BROXY_AGENT", agent).args(args)
            .args(["--", "sh", "-c", &format!("cat case; exit {code}")]).output().expect("run");
        assert_eq!(result.status.code(), Some(code));
        let out = String::from_utf8(result.stdout).expect("UTF-8");
        assert!(out.contains("E0308") && out.contains("balance_drift"));
        assert_eq!(out.contains("heartbeat"), !shorten);
        if shorten {
            assert!(out.contains("FAILED (exit code 7)") && out.contains("src/main.rs:92:5"));
            assert!(!out.contains("Hidden") && !out.contains("Team"));
            assert!(out.len() < 256);
        }
    }
}

#[test]
fn ambiguous_records_and_missing_evidence_never_prove_recovery() {
    let dir = TempDir::new().expect("tmp");
    for input in [
        r#"{"status":"failed","st\u0061tus":"ok"}"#,
        r#"{"status":"ok","error":true}"#,
        r#"{"status":"ok","status_code":503,"http":200}"#,
        r#"{"status":"ok","http":302}"#,
        r#"{"status":"ok","state":false}"#,
        r#"[{"status":"ok"},null]"#,
        "{\"status\":\"ok\"}\n{\"other\":true}",
    ] {
        let out = run_stdin(&dir, &["scan", "--project"], input.as_bytes());
        assert!(!String::from_utf8_lossy(&out.stdout).contains("HEALTHY"), "{input}");
    }
    std::fs::write(dir.path().join("before"), r#"[{"node":"a","status":"down"},{"status":"down"}]"#).expect("write");
    let out = run_stdin(&dir, &["scan","--project","--compare","before"], br#"[{"node":"a","status":"up"}]"#);
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("verdict");
    assert_eq!(doc["verdict"], "UNCERTAIN");
}

#[test]
fn warnings_remediation_and_unclassified_failures_keep_the_standard_view() {
    let dir = TempDir::new().expect("tmp");
    for extra in ["WARN retry later", "help: fix the lock", "Caused by: mount removed", "FATAL"] {
        let log = format!("{}ERROR HTTP 503\n{extra}\n", "INFO starting\n".repeat(80));
        std::fs::write(dir.path().join("case"), log).expect("fixture");
        let out = broxy(&dir).args(["run","--","sh","-c","cat case; exit 1"]).output().expect("run");
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stdout).contains(extra));
    }
}

#[test]
fn a_single_event_is_protected_even_without_log_folding() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let text = concat!(
        "FATAL stalled retry=5 account = \"Quartz Unit\"\n",
        "FATAL lag user:Quartz\nFATAL delayed peer=Quartz:8443\n",
        "FATAL reject email Quartz@example.invalid\n",
    );
    std::fs::write(dir.path().join("event"), text)?;
    for args in [
        &["scan"][..], &["run", "--", "cat", "event"], &["run", "--raw", "--", "cat", "event"],
        &["run", "--triage", "--", "cat", "event"],
    ] {
        let out = if args[0] == "scan" { run_stdin(&dir, args, text.as_bytes()) }
            else { broxy(&dir).args(args).output()? };
        assert!(out.status.success());
        let visible = String::from_utf8([out.stdout, out.stderr].concat())?;
        assert!(!visible.contains("Quartz") && !visible.contains("Unit"), "{args:?}");
        for fact in ["retry=5", "lag", "delayed", "reject"] { assert!(visible.contains(fact)); }
        if !args.contains(&"--triage") { assert!(visible.contains(":8443")); }
    }
    Ok(())
}
