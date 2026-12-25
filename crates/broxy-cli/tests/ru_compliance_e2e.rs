//! End-to-end CLI tests for `[compliance.ru_152fz]` defaults (1B sovereign, 3A StrictDrop),
//! explicit liability gate (3B), and `broxy doctor` Gate-2 readiness & egress diagnostics.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::Command;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn broxy_cmd(tmp: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.current_dir(tmp)
        .env("BROXY_SESSION_MODE", "manual")
        .env("XDG_CONFIG_HOME", tmp)
        .env("HOME", tmp)
        .env_remove("BROXY_POLICY_PATH");
    cmd
}

#[test]
fn doctor_reports_sovereign_strict_drop_and_gate2_onboarding_when_not_installed() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("broxy.toml");
    fs::write(
        &cfg_path,
        "profile = \"strict\"\n[proxy]\nupstream = \"http://127.0.0.1:8000\"\n[compliance.ru_152fz]\nenabled = true\n",
    )?;

    let out = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_path)
        .output()?;
    assert!(
        out.status.success(),
        "doctor failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("RU-152FZ contour: active | egress=ru_sovereign | free_text=strict_drop"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Gate 2 local verifier: NOT INSTALLED"),
        "{stdout}"
    );
    assert!(stdout.contains("Check gate2_socket: DISABLED"), "{stdout}");
    assert!(
        stdout.contains("Check egress_route (Egress policy & upstream route): ALLOWED"),
        "{stdout}"
    );
    assert!(
        stdout.contains("003-gate2-slm-second-opinion.md"),
        "{stdout}"
    );
    Ok(())
}

#[test]
fn doctor_detects_ready_gate2_socket_and_rejects_world_readable_socket() -> TestResult {
    use std::io::{BufRead, BufReader, Write};
    let tmp = tempfile::tempdir()?;
    let sock = tmp.path().join("gate2.sock");
    let listener = UnixListener::bind(&sock)?;
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600))?;
    let responder = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept()
            && let Ok(cloned) = stream.try_clone()
        {
            let mut line = String::new();
            let _ = BufReader::new(cloned).read_line(&mut line);
            let Ok(req) = serde_json::from_str::<serde_json::Value>(line.trim()) else {
                return;
            };
            let req_id = req["request_id"].as_str().unwrap_or("");
            let reply = serde_json::json!({
                "protocol": "broxy.gate2.v1",
                "request_id": req_id,
                "verdict": "safe",
                "spans": []
            })
            .to_string();
            let _ = stream.write_all(reply.as_bytes());
        }
    });

    let cfg_path = tmp.path().join("broxy.toml");
    fs::write(
        &cfg_path,
        format!(
            "profile = \"strict\"\n[proxy]\nupstream = \"http://127.0.0.1:8000\"\n[compliance.ru_152fz]\nenabled = true\ngate2_socket = \"{}\"\n",
            sock.display()
        ),
    )?;

    let ready_out = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_path)
        .output()?;
    assert!(
        ready_out.status.success(),
        "ready doctor failed: stderr={}",
        String::from_utf8_lossy(&ready_out.stderr)
    );
    let ready_stdout = String::from_utf8_lossy(&ready_out.stdout);
    assert!(
        ready_stdout.contains(&format!(
            "Gate 2 local verifier: READY (broxy.gate2.v1 verified on {})",
            sock.display()
        )),
        "{ready_stdout}"
    );
    assert!(
        ready_stdout.contains("Check gate2_socket: READY"),
        "{ready_stdout}"
    );
    assert!(
        ready_stdout.contains("Check egress_route (Egress policy & upstream route): ALLOWED"),
        "{ready_stdout}"
    );
    let _ = responder.join();

    // Loosening socket permissions to 0644 MUST be rejected fail-closed by doctor.
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o644))?;
    let bad_out = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_path)
        .output()?;
    assert_eq!(bad_out.status.code(), Some(2));
    let bad_stdout = String::from_utf8_lossy(&bad_out.stdout);
    assert!(
        bad_stdout.contains("Gate 2 local verifier: UNSAFE_PERMISSIONS"),
        "{bad_stdout}"
    );
    assert!(
        bad_stdout.contains("Check gate2_socket: UNSAFE_PERMISSIONS"),
        "{bad_stdout}"
    );
    assert!(
        bad_stdout.contains("Check egress_route (Egress policy & upstream route): ALLOWED"),
        "{bad_stdout}"
    );
    Ok(())
}

#[test]
fn doctor_rejects_unacknowledged_3b_and_warns_on_acknowledged_3b_without_gate2() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let bad_cfg = tmp.path().join("bad.toml");
    fs::write(
        &bad_cfg,
        "profile = \"strict\"\n[proxy]\nupstream = \"http://127.0.0.1:8000\"\n[compliance.ru_152fz]\nenabled = true\nfree_text = \"allow_after_gate1\"\n",
    )?;

    let rejected = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&bad_cfg)
        .output()?;
    assert_eq!(rejected.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&rejected.stderr);
    assert!(
        stderr.contains("acknowledge_free_text_leak_liability = true"),
        "{stderr}"
    );
    assert!(stderr.contains("Gate 2"), "{stderr}");

    let ack_cfg = tmp.path().join("ack.toml");
    fs::write(
        &ack_cfg,
        "profile = \"strict\"\n[proxy]\nupstream = \"http://127.0.0.1:8000\"\n[compliance.ru_152fz]\nenabled = true\nfree_text = \"allow_after_gate1\"\nacknowledge_free_text_leak_liability = true\n",
    )?;
    let warned = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&ack_cfg)
        .output()?;
    assert!(
        warned.status.success(),
        "warned doctor failed: stderr={}",
        String::from_utf8_lossy(&warned.stderr)
    );
    let stdout = String::from_utf8_lossy(&warned.stdout);
    assert!(
        stdout.contains("WARNING [152-ФЗ]: free_text=allow_after_gate1 active WITHOUT live Gate 2"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Check egress_route (Egress policy & upstream route): ALLOWED"),
        "{stdout}"
    );
    Ok(())
}

#[test]
fn contour_cli_help_and_upstream_validation_work() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let help = broxy_cmd(tmp.path())
        .args(["contour", "serve", "--help"])
        .output()?;
    assert!(help.status.success());
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(stdout.contains("broxy contour serve"), "{stdout}");
    assert!(stdout.contains("--upstream URL"), "{stdout}");
    assert!(stdout.contains("--mode draft-only|read-only"), "{stdout}");

    let missing = broxy_cmd(tmp.path()).args(["contour", "serve"]).output()?;
    assert_eq!(missing.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(stderr.contains("--upstream URL"), "{stderr}");
    Ok(())
}
