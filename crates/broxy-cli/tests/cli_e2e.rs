use std::fs;
use std::path::Path;
use std::process::Command;

fn broxy_bin() -> &'static str {
    env!("CARGO_BIN_EXE_broxy")
}

fn broxy_cmd() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.env_remove("BROXY_SESSION_ID")
        .env_remove("BROXY_SESSION_TOKEN")
        .env_remove("BROXY_SESSION_TOKEN_FILE");
    cmd
}

#[test]
fn skill_md_is_strictly_at_most_25_lines() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let skill_path = manifest_dir.join("../../SKILL.md");
    let text = fs::read_to_string(&skill_path).expect("read SKILL.md");
    let lines = text.lines().count();
    assert!(lines <= 25, "SKILL.md has {lines} lines (must be <= 25)");
    assert!(text.contains("broxy eq"));
    assert!(text.contains("broxy diff"));
    assert!(text.contains("broxy log slice"));
    assert!(text.contains("broxy rollback"));
}

#[test]
fn armored_lock_rejects_disabling_flags() {
    for flag in ["--no-ast", "--disable-scanner", "--no-redact", "--unsafe", "--bypass"] {
        let out = broxy_cmd()
            .args(["run", flag, "echo", "hi"])
            .output()
            .expect("spawn");
        assert_eq!(out.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("armored lock"), "missing armored lock message: {stderr}");
    }
}

#[test]
fn cli_ast_eq_validate_and_run_work_end_to_end() {
    // AST block vs allow
    let blocked = broxy_cmd()
        .args(["ast", "check", "r\"m\" -rf /"])
        .output()
        .expect("ast block");
    assert_eq!(blocked.status.code(), Some(2));

    let allowed = broxy_cmd()
        .args(["ast", "check", "echo \"rm -rf / is dangerous\""])
        .output()
        .expect("ast allow");
    assert!(allowed.status.success());

    // Eq catches 1-bit flip
    let h1 = "d7b90123456789abcdef0123456789abcdef0123456789abcdef01234567e22b";
    let h2 = "d7b90123456789abcdef0123456789abcdef0123456789abcdef01234567e22a";
    let eq_ok = broxy_cmd().args(["eq", h1, h1]).output().expect("eq ok");
    assert!(eq_ok.status.success());
    let eq_diff = broxy_cmd().args(["eq", h1, h2]).output().expect("eq diff");
    assert_eq!(eq_diff.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&eq_diff.stdout).contains("DIFFERENT"));

    // Validate broxy.toml itself
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let toml_path = manifest_dir.join("../../broxy.toml");
    let val = broxy_cmd()
        .args(["validate", "toml", toml_path.to_str().expect("utf8 path")])
        .output()
        .expect("validate toml");
    assert!(val.status.success(), "broxy.toml failed validation");

    // Guarded `broxy run` blocks destructive command AND redacts secrets from benign output
    let run_block = broxy_cmd()
        .args(["run", "--", "rm", "-rf", "/"])
        .output()
        .expect("run block");
    assert_eq!(run_block.status.code(), Some(2));

    // Keep this offline case independent of a developer's active worktree session.
    let isolated = tempfile::tempdir().expect("private command directory");
    let run_redact = broxy_cmd()
        .current_dir(isolated.path())
        .env("XDG_RUNTIME_DIR", isolated.path())
        .args(["run", "--", "printf 'tok=sk-proj-CliOutputSecret1234567890ABCD\\n'"])
        .output()
        .expect("run redact");
    assert!(run_redact.status.success());
    let stdout = String::from_utf8_lossy(&run_redact.stdout);
    assert!(!stdout.contains("CliOutputSecret"), "CLI leaked secret: {stdout}");
    assert!(stdout.contains("{{ref:sec_"), "CLI did not redact secret: {stdout}");
}

#[test]
fn p0_run_passes_clean_ref_as_literal_env_data_never_shell_code() {
    use broxy_ops::AntiSpinConfig;
    use broxy_proxy::{IpcServer, SessionDaemon};
    use broxy_scanner::ScanPolicy;
    use broxy_vault::{RefKind, VaultConfig};

    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .expect("daemon");
    let pid = std::process::id();
    let sock = std::env::temp_dir().join(format!("broxy_cli_p0_{pid}.sock"));
    let pwn_marker = std::env::temp_dir().join(format!("broxy_cli_pwn_{pid}"));
    let _ = fs::remove_file(&pwn_marker);
    let ipc = IpcServer::bind(sock.clone(), daemon.client()).expect("ipc");

    // Store a clean `env` ref containing hostile shell metacharacters + newline!
    let hostile_literal = format!("$(touch {}); echo INJECTED\nsecond_line", pwn_marker.display());
    let handle = daemon
        .client()
        .vault_put(RefKind::Env, hostile_literal.as_bytes())
        .expect("put clean env");

    let out = broxy_cmd()
        .args([
            "run",
            "--socket",
            sock.to_str().expect("sock"),
            "--",
            &format!("printf '%s' {}", handle.as_str()),
        ])
        .output()
        .expect("broxy run");
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    assert!(
        !pwn_marker.exists(),
        "P0 SHELL INJECTION! Clean ref executed $(touch ...)!"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("second_line"),
        "literal multiline payload did not arrive: {stdout}"
    );

    // P1 Argument Boundary Regression 1: quote inside a `# comment` MUST NOT break quoting on next line,
    // and whitespace + globs + newline MUST arrive as exactly ONE literal argument (`argc=1`).
    let tricky_val = "alpha * 'beta' \"gamma\"\nline2";
    let h_tricky = daemon
        .client()
        .vault_put(RefKind::Env, tricky_val.as_bytes())
        .expect("put tricky");
    let capture_file = std::env::temp_dir().join(format!("broxy_cli_argv_{pid}.txt"));

    let script_after_comment = format!(
        "# comment with unmatched ' and \" quotes\nset -- {}; printf 'argc=%d|val=%s' \"$#\" \"$1\" > '{}'",
        h_tricky.as_str(),
        capture_file.display()
    );
    let out_comment = broxy_cmd()
        .args(["run", "--socket", sock.to_str().expect("sock"), "--", &script_after_comment])
        .output()
        .expect("run after comment");
    assert!(out_comment.status.success(), "stderr={}", String::from_utf8_lossy(&out_comment.stderr));
    assert_eq!(
        fs::read_to_string(&capture_file).expect("read capture1"),
        format!("argc=1|val={tricky_val}")
    );

    // P1 Argument Boundary Regression 2: nested `$(...)` inside outer double quotes MUST still quote
    // an unquoted handle inside `$(...)` as one literal argument.
    let nested_script = format!(
        "printf '%s' \"outer:$(set -- {}; printf 'argc=%d|%s' \"$#\" \"$1\")\" > '{}'",
        h_tricky.as_str(),
        capture_file.display()
    );
    let out_nested = broxy_cmd()
        .args(["run", "--socket", sock.to_str().expect("sock"), "--", &nested_script])
        .output()
        .expect("run nested");
    assert!(out_nested.status.success(), "stderr={}", String::from_utf8_lossy(&out_nested.stderr));
    assert_eq!(
        fs::read_to_string(&capture_file).expect("read capture2"),
        format!("outer:argc=1|{tricky_val}")
    );

    // P1 Argument Boundary Regression 3: double-quoted & single-quoted contexts preserve single arg.
    let quoted_script = format!(
        "set -- \"D:{h}\" 'S:{h}'; printf 'argc=%d|1=%s|2=%s' \"$#\" \"$1\" \"$2\" > '{out}'",
        h = h_tricky.as_str(),
        out = capture_file.display()
    );
    let out_quoted = broxy_cmd()
        .args(["run", "--socket", sock.to_str().expect("sock"), "--", &quoted_script])
        .output()
        .expect("run quoted");
    assert!(out_quoted.status.success(), "stderr={}", String::from_utf8_lossy(&out_quoted.stderr));
    assert_eq!(
        fs::read_to_string(&capture_file).expect("read capture3"),
        format!("argc=2|1=D:{tricky_val}|2=S:{tricky_val}")
    );

    // Handle inside a `# comment` is untouched (even tainted handle in comment does not error)
    let comment_only = format!("# ignore {{{{ref:sec_deadbeef}}}}\nprintf 'ok' > '{}'", capture_file.display());
    let out_cmt_handle = broxy_cmd()
        .args(["run", "--socket", sock.to_str().expect("sock"), "--", &comment_only])
        .output()
        .expect("run comment handle");
    assert!(out_cmt_handle.status.success(), "stderr={}", String::from_utf8_lossy(&out_cmt_handle.stderr));
    assert_eq!(fs::read_to_string(&capture_file).expect("read capture4"), "ok");

    // Unsupported positions (command_name, backticks, $'...', backslash escapes, redirects) MUST fail closed!
    for bad in [
        format!("{} arg1", h_tricky.as_str()),
        format!("echo `printf '%s' {}`", h_tricky.as_str()),
        format!("printf '%s' $'prefix {}'", h_tricky.as_str()),
        format!("printf '%s' \\{}", h_tricky.as_str()),
        format!("printf '%s' \"\\{}\"", h_tricky.as_str()),
        format!("echo hi > {}", h_tricky.as_str()),
    ] {
        let res = broxy_cmd()
            .args(["run", "--socket", sock.to_str().expect("sock"), "--", &bad])
            .output()
            .expect("run unsupported");
        assert_eq!(res.status.code(), Some(2), "unsupported context was allowed: {bad}");
    }

    let _ = fs::remove_file(&capture_file);

    ipc.shutdown();
    daemon.shutdown();
}

#[test]
fn p1_policy_owner_baseline_cannot_be_downgraded_by_caller_config_and_offline_logzoom_has_no_dead_ref() {
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("broxy_policy_test_{pid}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");

    let baseline_path = dir.join("owner_policy.toml");
    let weak_path = dir.join("weak_caller.toml");
    fs::write(&baseline_path, "profile = \"strict\"\n[modules]\nast_guard = true\n").expect("w1");
    fs::write(&weak_path, "profile = \"minimal\"\n[modules]\nast_guard = false\n").expect("w2");

    // Caller tries to pass weak_caller.toml with ast_guard=false -> baseline MUST still block rm -rf /!
    let out = broxy_cmd()
        .env("BROXY_POLICY_PATH", &baseline_path)
        .args([
            "run",
            "--config",
            weak_path.to_str().expect("weak"),
            "--",
            "rm -rf /",
        ])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(2), "caller weakened policy-owner ast_guard!");

    // Offline `broxy run` with >20 lines MUST NOT emit a dead `{{ref:log_...}}` handle
    let offline_sock = dir.join("nonexistent.sock");
    let big = broxy_cmd()
        .args([
            "run",
            "--socket",
            offline_sock.to_str().expect("s"),
            "--",
            "i=1; while [ $i -le 200 ]; do echo repeated_build_message; i=$((i+1)); done",
        ])
        .output()
        .expect("offline run");
    assert!(big.status.success());
    let stdout = String::from_utf8_lossy(&big.stdout);
    assert!(stdout.contains("[offline log digest"), "missing offline header: {stdout}");
    assert!(!stdout.contains("{{ref:log_"), "emitted dead offline log handle: {stdout}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ca_path_and_info_are_read_only() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let ca = tmp.path().join("ca");
    let invoke = |action| {
        broxy_cmd()
            .args(["ca", action, "--dir"])
            .arg(&ca)
            .output()
    };
    assert!(invoke("path")?.status.success());
    assert!(!invoke("info")?.status.success());
    assert!(!ca.exists());
    let first = invoke("init")?;
    assert!(first.status.success());
    assert_eq!(first.stdout, invoke("info")?.stdout);
    Ok(())
}

type TestOutcome = Result<(), Box<dyn std::error::Error>>;

fn staged(root: &Path, action: &str, flags: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
    let out = broxy_cmd()
        .arg(action)
        .args(flags)
        .arg("--root")
        .arg(root)
        .output()?;
    if !out.status.success() {
        return Err(String::from_utf8(out.stderr)?.into());
    }
    Ok(String::from_utf8(out.stdout)?)
}
#[test]
fn user_install_preserves_existing_policy_and_round_trips() -> TestOutcome {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let dir = root.join("home/broxy/.config/broxy");
    let text = "profile = 'dev'\n[proxy]\nlisten='127.0.0.1:19191'\n";
    let preview = staged(root, "install", &["--dry-run"])?;
    assert!(preview.contains("export HTTPS_PROXY"));
    assert!(!dir.exists());
    fs::create_dir_all(&dir)?;
    fs::write(dir.join("broxy.toml"), text)?;
    staged(root, "install", &[])?;
    assert_eq!(fs::read_to_string(dir.join("broxy.toml"))?, text);
    assert!(fs::read_to_string(dir.join("env.sh"))?.contains("127.0.0.1:19191"));
    assert!(dir.join("ca/root.pem").is_file());
    staged(root, "install", &[])?;
    staged(root, "uninstall", &[])?;
    assert_eq!(fs::read_to_string(dir.join("broxy.toml"))?, text);
    assert!(!dir.join("env.sh").exists() && !dir.join("ca").exists());
    Ok(())
}
#[test]
fn hardened_stage_is_reversible_and_preserves_edits() -> TestOutcome {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    let etc = root.join("etc");
    fs::create_dir(&etc)?;
    fs::write(etc.join("os-release"), "ID=debian\n")?;
    let preview = staged(root, "install", &["--hardened", "--dry-run"])?;
    assert!(preview.contains("udp dport 443 reject") && !etc.join("broxy").exists());
    staged(root, "install", &["--hardened"])?;
    let anchor = root.join("usr/local/share/ca-certificates/broxy-root-ca.crt");
    assert_eq!(fs::read(&anchor)?, fs::read(etc.join("broxy/ca/root.pem"))?);
    let binary = root.join("usr/local/bin/broxy");
    assert_eq!(fs::metadata(&binary)?.permissions().mode() & 0o777, 0o755);
    let policy = etc.join("broxy/broxy.toml");
    let original = fs::read(&policy)?;
    fs::write(&policy, b"local edits")?;
    assert!(staged(root, "uninstall", &["--hardened"]).is_err());
    assert!(anchor.exists());
    fs::write(&policy, original)?;
    staged(root, "uninstall", &["--hardened"])?;
    assert!(!anchor.exists() && !binary.exists() && !policy.exists());
    Ok(())
}
#[test]
fn stage_rejects_symlinks_and_parent_components() -> TestOutcome {
    let tmp = tempfile::tempdir()?;
    let outside = tempfile::tempdir()?;
    std::os::unix::fs::symlink(outside.path(), tmp.path().join("etc"))?;
    assert!(staged(tmp.path(), "install", &["--hardened"]).is_err());
    assert!(outside.path().read_dir()?.next().is_none());
    assert!(staged(tmp.path(), "install", &["--ca-dir", "/../escape"]).is_err());
    Ok(())
}
#[test]
fn demo_and_doctor_report_observed_results() -> TestOutcome {
    let tmp = tempfile::tempdir()?;
    let demo = broxy_cmd().arg("demo").output()?;
    assert!(
        demo.status.success(),
        "{}",
        String::from_utf8_lossy(&demo.stderr)
    );
    let out = String::from_utf8(demo.stdout)?;
    for label in [
        "HTTPS CONNECT",
        "SSE firewall",
        "LogZoom",
        "SHA-256",
        "Rollback",
    ] {
        assert!(out.contains(label));
    }
    assert_eq!(out.contains("Persona |"), cfg!(feature = "exp-persona"));
    assert_eq!(out.contains("Voice |"), cfg!(feature = "exp-voice"));
    let doctor = broxy_cmd()
        .env("XDG_CONFIG_HOME", tmp.path())
        .args(["doctor", "--socket"])
        .arg(tmp.path().join("missing.sock"))
        .output()?;
    assert!(doctor.status.success());
    let out = String::from_utf8(doctor.stdout)?;
    assert!(out.contains("Level 1") && out.contains("stats=false"));
    Ok(())
}

#[test]
fn live_proxy_and_doctor_observe_owner_policy() -> TestOutcome {
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Stdio};
    struct Fixture(Child);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _killed=self.0.kill();
            let _joined=self.0.wait();
        }
    }

    let tmp=tempfile::tempdir()?;
    let baseline=tmp.path().join("baseline.toml");
    let overlay=tmp.path().join("overlay.toml");
    let socket=tmp.path().join("ipc");
    let ca=tmp.path().join("ca");
    fs::write(&baseline,format!("[proxy.mitm]\nca_dir='{}'\n",ca.display()))?;
    fs::write(&overlay,"[modules]\nmitm_proxy=false\ntool_guard=false\n")?;
    let cli=|| {
        let mut command=broxy_cmd();
        command.current_dir(tmp.path()).env("XDG_CONFIG_HOME",tmp.path()).env("BROXY_POLICY_PATH",&baseline);
        command
    };
    let mut proxy=Fixture(cli().args(["proxy","--listen","127.0.0.1:0","--config"]).arg(&overlay)
        .arg("--socket").arg(&socket).stdout(Stdio::piped()).spawn()?);
    let stdout=proxy.0.stdout.take().ok_or("missing stdout")?;
    let mut line=String::new();
    BufReader::new(stdout).read_line(&mut line)?;
    assert!(line.contains("mitm=true") && line.contains("tool_guard=true"),"{line}");
    let listen=line.split_whitespace().find_map(|w|w.strip_prefix("listening=")).ok_or("missing listen address")?;
    fs::write(&overlay,format!("[proxy]\nlisten='{listen}'\n"))?;
    let out=cli().args(["doctor","--config"]).arg(&overlay).arg("--socket").arg(&socket).output()?;
    assert!(out.status.success());
    let report=String::from_utf8(out.stdout)?;
    assert!(report.contains("stats=true") && report.contains("CONNECT_enabled=true"),"{report}");
    Ok(())
}

#[test]
fn dogfooding_run_preserves_multi_arg_quotes_and_avoids_short_output_digest_bloat() -> TestOutcome {
    use broxy_ops::AntiSpinConfig;
    use broxy_proxy::{IpcServer, SessionDaemon, ToolGuardPolicy};
    use broxy_scanner::ScanPolicy;
    use broxy_vault::VaultConfig;

    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let tmp = tempfile::tempdir()?;
    let sock = tmp.path().join("ipc.sock");
    let ipc = IpcServer::bind(sock.clone(), daemon.client())?;

    // Multi-arg `broxy run -- printf '%s\n' "alpha beta"` MUST preserve literal quoting AND
    // short output through live IPC MUST NOT be wrapped in a verbose LogZoom digest.
    let short_out = broxy_cmd()
        .args([
            "run",
            "--socket",
            sock.to_str().ok_or("utf8 sock")?,
            "--",
            "printf",
            "%s|%s\n",
            "alpha beta",
            "it's ok",
        ])
        .output()?;
    assert!(
        short_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&short_out.stderr)
    );
    let stdout = String::from_utf8(short_out.stdout)?;
    assert_eq!(stdout, "alpha beta|it's ok\n");

    // Compressible output through live IPC must yield a smaller rendering with a real `{{ref:log_...}}` handle.
    let long_out = broxy_cmd()
        .args([
            "run",
            "--socket",
            sock.to_str().ok_or("utf8 sock")?,
            "--",
            "i=1; while [ $i -le 200 ]; do echo repeated_build_message; i=$((i+1)); done",
        ])
        .output()?;
    assert!(long_out.status.success());
    let long_stdout = String::from_utf8(long_out.stdout)?;
    assert!(
        long_stdout.contains("{{ref:log_"),
        "expected LogZoom handle on compressible live output: {long_stdout}"
    );

    // Explicit owner `ToolGuardPolicy { enabled: false }` leaves JSON unmodified.
    let disabled = ToolGuardPolicy {
        enabled: false,
        ..ToolGuardPolicy::default()
    };
    let raw = br#"{"choices":[{"message":{"tool_calls":[{"type":"function","function":{"name":"bash","arguments":"{\"command\":\"rm -rf /\"}"}}]}}]}"#.to_vec();
    assert_eq!(disabled.filter_json(raw.clone())?, raw);

    ipc.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn level2_install_dry_run_accepts_parenthesized_download_filename()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let downloaded = dir.path().join("broxy (1)");
    fs::copy(broxy_bin(), &downloaded)?;
    let stage = dir.path().join("stage");
    fs::create_dir_all(&stage)?;
    let out = Command::new(&downloaded)
        .env_remove("BROXY_SESSION_ID")
        .env_remove("BROXY_SESSION_TOKEN")
        .env_remove("BROXY_SESSION_TOKEN_FILE")
        .args(["install", "--dry-run", "--root", stage.to_str().ok_or("utf8")?])
        .output()?;
    assert!(
        out.status.success(),
        "expected exit 0 for `broxy (1)`, got {:?}, stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}
