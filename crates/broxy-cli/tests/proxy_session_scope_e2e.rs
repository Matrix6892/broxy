//! End-to-end multi-chat E8 isolation and CLI/config contract tests for
//! `broxy proxy --session-scope <NAME>` and `[proxy].session_scope`.

#[path = "../src/domain"]
pub mod domain {
    pub mod args;
    pub mod config;
    pub mod counter_map;
    pub mod efficiency;
    pub mod feedback;
    pub mod handoff;
    pub mod impact;
    pub mod invocation;
    pub mod project;
    pub mod reconcile;
}

use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use broxy_ops::AntiSpinConfig;
use broxy_proxy::{
    IpcRequest, IpcResponse, ProxyConfig, ProxyRuntimeOptions, ProxyServer, SessionClient,
    SessionDaemon, SessionId, SessionScope,
};
use broxy_scanner::RehydratePolicy;
use broxy_vault::VaultConfig;
use domain::args::{Command as CliCommand, ProxyArgs, parse as parse_cli_args};
use domain::config::{BroxyConfig, scope_label};
use serde_json::json;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const RU_E8_TOML: &str = "\
profile = \"strict\"
[modules]
mitm_proxy = false
tool_guard = false
[compliance.ru_152fz]
enabled = true
egress = \"ru_sovereign\"
free_text = \"allow_after_gate1\"
acknowledge_free_text_leak_liability = true
";

struct MockUpstream {
    addr: SocketAddr,
    received: Arc<AtomicUsize>,
    worker: Option<JoinHandle<std::io::Result<()>>>,
}

impl MockUpstream {
    fn start() -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let received = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&received);
        let worker = thread::spawn(move || serve_upstream(listener, &counter));
        Ok(Self {
            addr,
            received,
            worker: Some(worker),
        })
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn count(&self) -> usize {
        self.received.load(Ordering::SeqCst)
    }
}

impl Drop for MockUpstream {
    fn drop(&mut self) {
        drop(TcpStream::connect(self.addr));
        if let Some(worker) = self.worker.take() {
            let _joined = worker.join();
        }
    }
}

fn serve_upstream(listener: TcpListener, received: &AtomicUsize) -> std::io::Result<()> {
    for stream in listener.incoming() {
        let mut stream = stream?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut reader = BufReader::new(&stream);
        let mut content_len = None;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 {
                return Ok(());
            }
            if line == "\r\n" {
                break;
            }
            if let Some((key, val)) = line.split_once(':')
                && key.eq_ignore_ascii_case("content-length")
            {
                content_len = val.trim().parse::<usize>().ok();
            }
        }
        let n = content_len.ok_or(std::io::ErrorKind::InvalidData)?;
        let mut body = vec![0u8; n];
        reader.read_exact(&mut body)?;
        received.fetch_add(1, Ordering::SeqCst);
        stream.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )?;
    }
    Ok(())
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _killed = self.0.kill();
        let _waited = self.0.wait();
    }
}

fn broxy_cmd(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broxy"));
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir.join("xdg_cfg"))
        .env("XDG_RUNTIME_DIR", dir)
        .env("BROXY_SESSION_MODE", "manual")
        .current_dir(dir);
    cmd
}

fn parse_proxy_cli(argv: &[&str]) -> Result<ProxyArgs, String> {
    let cmd = parse_cli_args(argv.iter().map(OsString::from))?;
    match cmd {
        CliCommand::Proxy(args) => Ok(args),
        other => Err(format!("expected Command::Proxy, got {other:?}")),
    }
}

fn bind_listener_from_cli(
    daemon: &SessionDaemon,
    cfg: &BroxyConfig,
    args: ProxyArgs,
) -> TestResult<(ProxyServer, SessionClient, SessionScope)> {
    let scope = cfg.proxy.resolve_session_scope(args.session_scope);
    let listen = args.listen.as_deref().unwrap_or(&cfg.proxy.listen);
    let upstream = args.upstream.as_deref().unwrap_or(&cfg.proxy.upstream);
    let scoped = daemon.client().with_scope(scope.clone());
    let options = ProxyRuntimeOptions {
        ru_egress: cfg.compliance.ru_152fz.to_proxy_egress(),
        wire_micro_tokens: cfg.compliance.ru_152fz.to_wire_micro_tokens(),
        ru_guard: cfg.compliance.ru_152fz.to_ru_guard_config(),
        vault_cfg: VaultConfig {
            ttl_ms: cfg.vault.ttl_seconds.saturating_mul(1000),
            max_entries: cfg.vault.max_entries,
            ..VaultConfig::default()
        },
        ..ProxyRuntimeOptions::default()
    };
    let proxy = ProxyServer::bind_with_options(
        ProxyConfig {
            listen_addr: listen.into(),
            upstream_url: upstream.into(),
            max_body_bytes: cfg.proxy.max_body_bytes,
            response_rehydrate: RehydratePolicy::CleanOnly,
            scan_policy: cfg.modules.to_scan_policy(),
        },
        options,
        scoped.clone(),
    )?;
    Ok((proxy, scoped, scope))
}

fn post_chat_turn(addr: SocketAddr, text: &str) -> TestResult<bool> {
    let payload = json!({
        "messages": [{"role": "user", "content": text}]
    })
    .to_string();
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    write!(
        stream,
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    )?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply)?;
    let (head, body) = reply
        .split_once("\r\n\r\n")
        .ok_or("incomplete HTTP response")?;
    match head.lines().next() {
        Some("HTTP/1.1 200 OK") => Ok(false),
        Some("HTTP/1.1 403 Forbidden") if body == "[BLOCKED_SESSION_RISK]" => Ok(true),
        status => Err(format!("unexpected HTTP response: status={status:?} body={body:?}").into()),
    }
}

fn spawn_live_proxy(
    dir: &Path,
    cfg_path: &Path,
    sock: &Path,
    upstream_url: &str,
    extra_args: &[&str],
) -> TestResult<(ChildGuard, SocketAddr, String)> {
    let mut cmd = broxy_cmd(dir);
    cmd.args([
        "proxy",
        "--listen",
        "127.0.0.1:0",
        "--upstream",
        upstream_url,
        "--config",
    ])
    .arg(cfg_path)
    .arg("--socket")
    .arg(sock)
    .args(extra_args)
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = ChildGuard(cmd.spawn()?);
    let stdout = child.0.stdout.take().ok_or("missing proxy stdout")?;
    let mut banner = String::new();
    let read = BufReader::new(stdout).read_line(&mut banner)?;
    if read == 0 {
        let mut stderr = String::new();
        if let Some(mut err_pipe) = child.0.stderr.take() {
            let _n = err_pipe.read_to_string(&mut stderr);
        }
        return Err(format!("broxy proxy exited before banner: {stderr}").into());
    }
    let listen = banner
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("listening="))
        .ok_or_else(|| format!("missing listening= in banner: {banner}"))?
        .parse::<SocketAddr>()?;
    Ok((child, listen, banner))
}

#[test]
fn two_chat_interleaved_e8_isolation_on_shared_daemon_via_cli_args_and_config() -> TestResult {
    let upstream = MockUpstream::start()?;
    let cfg = BroxyConfig::parse_toml(RU_E8_TOML)?;
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        cfg.modules.to_scan_policy(),
        AntiSpinConfig::default(),
    )?;

    let alpha_args = parse_proxy_cli(&[
        "proxy",
        "--listen",
        "127.0.0.1:0",
        "--upstream",
        &upstream.url(),
        "--session-scope",
        "chat-alpha",
    ])?;
    let beta_args = parse_proxy_cli(&[
        "proxy",
        "--listen",
        "127.0.0.1:0",
        "--upstream",
        &upstream.url(),
        "--session-scope",
        "chat-beta",
    ])?;

    let (alpha_proxy, alpha_client, alpha_scope) =
        bind_listener_from_cli(&daemon, &cfg, alpha_args)?;
    let (beta_proxy, beta_client, beta_scope) = bind_listener_from_cli(&daemon, &cfg, beta_args)?;
    assert_eq!(scope_label(&alpha_scope), "scoped");
    assert_eq!(scope_label(&beta_scope), "scoped");
    assert_ne!(alpha_scope, beta_scope);

    // Phase 1: Interleave half of the E8 composition chain across chat-alpha and chat-beta.
    // Neither chat crosses the threshold -> 0 false cross-chat blocks.
    assert!(!post_chat_turn(alpha_proxy.local_addr(), "фельдшер")?);
    assert!(!post_chat_turn(beta_proxy.local_addr(), "миастения")?);
    assert!(!post_chat_turn(alpha_proxy.local_addr(), "Москва")?);
    assert!(!post_chat_turn(beta_proxy.local_addr(), "Москва")?);
    assert_eq!(upstream.count(), 4);

    let alpha_mid = alpha_client
        .session_risk_summary()?
        .ok_or("missing chat-alpha summary")?;
    let beta_mid = beta_client
        .session_risk_summary()?
        .ok_or("missing chat-beta summary")?;
    assert_eq!(alpha_mid.cumulative_bits, 15);
    assert_eq!(beta_mid.cumulative_bits, 16);

    // Phase 2: Continuing the E8 chain on chat-alpha alone accumulates and blocks fail-closed,
    // while chat-beta continues succeeding cleanly.
    assert!(post_chat_turn(alpha_proxy.local_addr(), "миастения")?);
    assert_eq!(upstream.count(), 4);
    assert!(!post_chat_turn(
        beta_proxy.local_addr(),
        "Уточните график приёма."
    )?);
    assert_eq!(upstream.count(), 5);
    assert!(post_chat_turn(
        alpha_proxy.local_addr(),
        "Уточните график приёма."
    )?);
    assert_eq!(upstream.count(), 5);
    assert!(!post_chat_turn(beta_proxy.local_addr(), "Москва")?);
    assert_eq!(upstream.count(), 6);

    // Phase 3: Burning chat-alpha clears only chat-alpha; chat-beta keeps its own E8 state.
    let beta_before_burn = beta_client
        .session_risk_summary()?
        .ok_or("missing chat-beta pre-burn summary")?;
    assert_eq!(
        (beta_before_burn.cumulative_bits, beta_before_burn.unique_turns),
        (16, 3)
    );
    assert!(matches!(
        alpha_client.handle_ipc(IpcRequest::Burn)?,
        IpcResponse::Burned { .. }
    ));
    assert_eq!(alpha_client.session_risk_summary()?, None);
    assert_eq!(beta_client.session_risk_summary()?, Some(beta_before_burn));

    assert!(!post_chat_turn(alpha_proxy.local_addr(), "миастения")?);
    assert_eq!(upstream.count(), 7);
    assert!(post_chat_turn(beta_proxy.local_addr(), "фельдшер")?);
    assert_eq!(upstream.count(), 7);
    assert!(!post_chat_turn(
        alpha_proxy.local_addr(),
        "Уточните график приёма."
    )?);
    assert_eq!(upstream.count(), 8);

    alpha_proxy.shutdown();
    beta_proxy.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn default_unset_scope_preserves_legacy_shared_behavior_on_shared_daemon() -> TestResult {
    let upstream = MockUpstream::start()?;
    let cfg = BroxyConfig::parse_toml(RU_E8_TOML)?;
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        cfg.modules.to_scan_policy(),
        AntiSpinConfig::default(),
    )?;

    let args_one = parse_proxy_cli(&[
        "proxy",
        "--listen",
        "127.0.0.1:0",
        "--upstream",
        &upstream.url(),
    ])?;
    let args_two = parse_proxy_cli(&[
        "proxy",
        "--listen",
        "127.0.0.1:0",
        "--upstream",
        &upstream.url(),
    ])?;
    let (proxy_one, _, scope_one) = bind_listener_from_cli(&daemon, &cfg, args_one)?;
    let (proxy_two, _, scope_two) = bind_listener_from_cli(&daemon, &cfg, args_two)?;
    assert_eq!(scope_one, SessionScope::DefaultLegacy);
    assert_eq!(scope_two, SessionScope::DefaultLegacy);
    assert_eq!(scope_label(&scope_one), "default");

    assert!(!post_chat_turn(proxy_one.local_addr(), "фельдшер")?);
    assert!(!post_chat_turn(proxy_one.local_addr(), "Москва")?);
    assert_eq!(upstream.count(), 2);
    // Without explicit session_scope, both listeners share DefaultLegacy as before.
    assert!(post_chat_turn(proxy_two.local_addr(), "миастения")?);
    assert_eq!(upstream.count(), 2);

    proxy_one.shutdown();
    proxy_two.shutdown();
    daemon.shutdown();
    Ok(())
}

#[test]
fn cli_override_precedence_boundaries_and_config_round_trip() -> TestResult {
    let default_cfg = BroxyConfig::parse_toml("[proxy]\nlisten = \"127.0.0.1:8787\"\n")?;
    assert_eq!(default_cfg.proxy.session_scope, SessionScope::DefaultLegacy);
    assert_eq!(scope_label(&default_cfg.proxy.session_scope), "default");
    let default_toml = toml::to_string(&default_cfg)?;
    assert!(!default_toml.contains("session_scope"));
    assert_eq!(BroxyConfig::parse_toml(&default_toml)?, default_cfg);

    let scoped_cfg = BroxyConfig::parse_toml("[proxy]\nsession_scope = \"chat-from-cfg\"\n")?;
    let cfg_id = SessionId::parse("chat-from-cfg")?;
    assert_eq!(
        scoped_cfg.proxy.session_scope,
        SessionScope::Scoped(cfg_id.clone())
    );
    assert_eq!(scope_label(&scoped_cfg.proxy.session_scope), "scoped");
    let round_tripped_toml: BroxyConfig = toml::from_str(&toml::to_string(&scoped_cfg)?)?;
    let round_tripped_json: BroxyConfig =
        serde_json::from_value(serde_json::to_value(&scoped_cfg)?)?;
    assert_eq!(round_tripped_toml, scoped_cfg);
    assert_eq!(round_tripped_json, scoped_cfg);

    // Precedence: CLI --session-scope overrides config [proxy].session_scope.
    let cli_id = SessionId::parse("chat-from-cli")?;
    assert_eq!(
        default_cfg.proxy.resolve_session_scope(None),
        SessionScope::DefaultLegacy
    );
    assert_eq!(
        scoped_cfg.proxy.resolve_session_scope(None),
        SessionScope::Scoped(cfg_id.clone())
    );
    assert_eq!(
        default_cfg
            .proxy
            .resolve_session_scope(Some(cli_id.clone())),
        SessionScope::Scoped(cli_id.clone())
    );
    assert_eq!(
        scoped_cfg.proxy.resolve_session_scope(Some(cli_id.clone())),
        SessionScope::Scoped(cli_id)
    );

    // Overlay without session_scope preserves baseline owner session_scope; explicit overlay overrides it.
    let merged_inherit = scoped_cfg.merge_overlay_tightening(&default_cfg);
    assert_eq!(
        merged_inherit.proxy.session_scope,
        SessionScope::Scoped(cfg_id)
    );
    let other_cfg = BroxyConfig::parse_toml("[proxy]\nsession_scope = \"chat_overlay_01\"\n")?;
    let merged_override = scoped_cfg.merge_overlay_tightening(&other_cfg);
    assert_eq!(
        merged_override.proxy.session_scope,
        SessionScope::Scoped(SessionId::parse("chat_overlay_01")?)
    );

    // Exact boundary lengths (1 and 128 valid ASCII identifier bytes) are accepted.
    let max_scope = "a".repeat(128);
    for boundary in ["a", max_scope.as_str()] {
        let cfg_b = BroxyConfig::parse_toml(&format!("[proxy]\nsession_scope = \"{boundary}\"\n"))?;
        assert_eq!(
            cfg_b.proxy.session_scope,
            SessionScope::Scoped(SessionId::parse(boundary)?)
        );
        let parsed = parse_proxy_cli(&["proxy", "--session-scope", boundary])?;
        assert_eq!(parsed.session_scope, Some(SessionId::parse(boundary)?));
    }
    Ok(())
}

#[test]
fn invalid_session_scope_rejected_fail_closed_in_cli_and_config() -> TestResult {
    let overlong = "a".repeat(129);
    let invalid_values: Vec<&str> = vec![
        "",
        " ",
        "   ",
        "chat alpha",
        "chat\talpha",
        "chat\nalpha",
        "chat\ralpha",
        "chat\x1b[31m",
        "../escape",
        "chat/alpha",
        "chat\\alpha",
        "chat.alpha",
        "чат-альфа",
        "sk-proj-LeakedSecret!@#",
        overlong.as_str(),
    ];

    // 1. Domain parser rejects every invalid scope, including NUL bytes, without echoing input.
    assert!(parse_proxy_cli(&["proxy", "--session-scope", "chat\0alpha"]).is_err());
    assert!(BroxyConfig::parse_toml("[proxy]\nsession_scope = \"chat\\u0000alpha\"\n").is_err());
    assert!(parse_proxy_cli(&["proxy", "--session-scope"]).is_err());
    assert!(parse_proxy_cli(&["proxy", "--session-scope", "--listen", "127.0.0.1:0"]).is_err());
    assert!(
        parse_proxy_cli(&["proxy", "--session-scope", "chat-a", "--session-scope", "chat-b"])
            .is_err()
    );

    let tmp = tempfile::Builder::new()
        .prefix("bx-sc-")
        .tempdir_in(std::env::temp_dir())?;
    for raw in &invalid_values {
        let cli_err = parse_proxy_cli(&["proxy", "--session-scope", raw])
            .expect_err("CLI parser must reject invalid --session-scope");
        assert!(
            !cli_err.contains("LeakedSecret"),
            "CLI error leaked raw value: {cli_err}"
        );

        let toml_text = format!(
            "[proxy]\nsession_scope = {}\n",
            serde_json::to_string(raw)?
        );
        let cfg_err = BroxyConfig::parse_toml(&toml_text)
            .expect_err("TOML parser must reject invalid proxy.session_scope")
            .to_string();
        assert!(
            !cfg_err.contains("LeakedSecret"),
            "config error leaked raw value: {cfg_err}"
        );

        // Process boundary CLI rejection creates zero files and never echoes secret-like input.
        let run_dir = tmp.path().join("cli_clean");
        fs::create_dir_all(&run_dir)?;
        let out = broxy_cmd(&run_dir)
            .args(["proxy", "--session-scope", raw])
            .output()?;
        assert_eq!(out.status.code(), Some(2), "CLI accepted invalid scope {raw:?}");
        let stderr = String::from_utf8(out.stderr)?;
        assert!(
            !stderr.contains("LeakedSecret"),
            "binary stderr leaked raw scope: {stderr}"
        );
        assert!(
            run_dir.read_dir()?.next().is_none(),
            "failed CLI startup created side effects for {raw:?}"
        );
    }

    // Config file rejection at process boundary (even if a valid CLI flag is also supplied).
    let bad_cfg = tmp.path().join("bad_scope.toml");
    fs::write(
        &bad_cfg,
        "[proxy]\nsession_scope = \"sk-proj-LeakedSecret!@#\"\n",
    )?;
    let out = broxy_cmd(tmp.path())
        .args(["proxy", "--config"])
        .arg(&bad_cfg)
        .args(["--session-scope", "chat-valid"])
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr)?;
    assert!(
        stderr.contains("invalid proxy.session_scope") && !stderr.contains("LeakedSecret"),
        "unexpected stderr: {stderr}"
    );

    // HIGH #1 regression: unterminated TOML string with secret canary fails closed
    // without echoing raw source lines or token values in error or stderr.
    let unterminated = "[proxy]\nsession_scope = \"secret_canary_9911";
    let toml_err = BroxyConfig::parse_toml(unterminated)
        .expect_err("unterminated TOML must fail closed")
        .to_string();
    assert!(
        toml_err.contains("invalid TOML config") && !toml_err.contains("secret_canary_9911"),
        "TOML parse error leaked canary: {toml_err}"
    );
    let unterminated_cfg = tmp.path().join("unterminated.toml");
    fs::write(&unterminated_cfg, unterminated)?;
    let unterminated_out = broxy_cmd(tmp.path())
        .args(["proxy", "--config"])
        .arg(&unterminated_cfg)
        .output()?;
    assert_eq!(unterminated_out.status.code(), Some(2));
    let unterminated_stderr = String::from_utf8(unterminated_out.stderr)?;
    assert!(
        unterminated_stderr.contains("invalid TOML config")
            && !unterminated_stderr.contains("secret_canary_9911"),
        "binary stderr leaked unterminated canary: {unterminated_stderr}"
    );

    // HIGH #2 regression: explicit JSON null and misspelled/unknown [proxy] keys fail closed.
    let omitted_ok: BroxyConfig = serde_json::from_value(json!({"proxy": {}}))?;
    assert_eq!(omitted_ok.proxy.session_scope, SessionScope::DefaultLegacy);
    assert!(
        serde_json::from_value::<BroxyConfig>(json!({"proxy": {"session_scope": null}})).is_err(),
        "explicit JSON null session_scope must fail closed"
    );
    assert!(
        serde_json::from_str::<BroxyConfig>(r#"{"proxy":{"session_scope":null}}"#).is_err(),
        "explicit JSON null session_scope string must fail closed"
    );
    // Numeric/non-string JSON canaries fail closed without echoing the rejected value.
    for (bad_json, canary) in [
        (r#"{"proxy":{"session_scope":99112233}}"#, "99112233"),
        (r#"{"proxy":{"session_scope":-99112233}}"#, "99112233"),
        (r#"{"proxy":{"session_scope":991122.33}}"#, "991122"),
        (r#"{"proxy":{"session_scope":["99112233"]}}"#, "99112233"),
        (r#"{"proxy":{"session_scope":{"k":99112233}}}"#, "99112233"),
    ] {
        let str_err = serde_json::from_str::<BroxyConfig>(bad_json)
            .expect_err("non-string JSON session_scope must fail closed")
            .to_string();
        assert!(
            !str_err.contains(canary),
            "JSON from_str error leaked canary {canary}: {str_err}"
        );
        let val_err = serde_json::from_value::<BroxyConfig>(serde_json::from_str(bad_json)?)
            .expect_err("non-string JSON value session_scope must fail closed")
            .to_string();
        assert!(
            !val_err.contains(canary),
            "JSON from_value error leaked canary {canary}: {val_err}"
        );
    }
    let toml_num_err = BroxyConfig::parse_toml("[proxy]\nsession_scope = 99112233\n")
        .expect_err("numeric TOML session_scope must fail closed")
        .to_string();
    assert!(
        !toml_num_err.contains("99112233"),
        "TOML numeric error leaked canary: {toml_num_err}"
    );
    assert!(
        serde_json::from_value::<BroxyConfig>(json!({"proxy": {"session_scpe": "chat-a"}}))
            .is_err(),
        "unknown JSON [proxy] key must fail closed"
    );
    for typo_toml in [
        "[proxy]\nsession_scpe = \"chat-a\"\n",
        "[proxy]\nsessionScope = \"chat-a\"\n",
        "[proxy]\nsession_scpe = \"secret_canary_9911\"\n",
    ] {
        let err = BroxyConfig::parse_toml(typo_toml)
            .expect_err("misspelled [proxy] key must fail closed")
            .to_string();
        assert!(
            !err.contains("secret_canary_9911"),
            "unknown-key error leaked canary: {err}"
        );
    }
    let typo_cfg = tmp.path().join("typo_scope.toml");
    fs::write(&typo_cfg, "[proxy]\nsession_scpe = \"secret_canary_9911\"\n")?;
    let typo_out = broxy_cmd(tmp.path())
        .args(["proxy", "--config"])
        .arg(&typo_cfg)
        .output()?;
    assert_eq!(typo_out.status.code(), Some(2));
    let typo_stderr = String::from_utf8(typo_out.stderr)?;
    assert!(
        !typo_stderr.contains("secret_canary_9911"),
        "binary stderr leaked canary on unknown [proxy] key: {typo_stderr}"
    );
    Ok(())
}

#[test]
fn live_broxy_proxy_binary_override_banner_and_scoped_ipc_burn() -> TestResult {
    let tmp = tempfile::Builder::new()
        .prefix("bx-sc-")
        .tempdir_in(std::env::temp_dir())?;
    let upstream = MockUpstream::start()?;
    let upstream_url = upstream.url();

    // Verify help advertises --session-scope NAME.
    let help = broxy_cmd(tmp.path()).args(["proxy", "--help"]).output()?;
    assert!(help.status.success());
    let help_text = String::from_utf8(help.stdout)?;
    assert!(help_text.contains("--session-scope NAME"), "{help_text}");

    // Case A: Default unset scope -> banner shows scope=default; unscoped burn clears E8 latch.
    let default_cfg = tmp.path().join("default.toml");
    let default_sock = tmp.path().join("default.sock");
    fs::write(&default_cfg, RU_E8_TOML)?;
    let (default_proc, default_addr, default_banner) =
        spawn_live_proxy(tmp.path(), &default_cfg, &default_sock, &upstream_url, &[])?;
    assert!(default_banner.contains("scope=default"), "{default_banner}");
    assert!(!post_chat_turn(default_addr, "фельдшер")?);
    assert!(!post_chat_turn(default_addr, "Москва")?);
    assert!(post_chat_turn(default_addr, "миастения")?);
    let burn_default = broxy_cmd(tmp.path())
        .args(["burn", "--socket"])
        .arg(&default_sock)
        .output()?;
    assert!(burn_default.status.success());
    assert!(!post_chat_turn(default_addr, "миастения")?);
    drop(default_proc);

    // Case B: CLI --session-scope overrides [proxy].session_scope; banner prints scope=scoped
    // without echoing either scope token; only burning the CLI scope resets E8 state.
    let override_cfg = tmp.path().join("override.toml");
    let override_sock = tmp.path().join("override.sock");
    fs::write(
        &override_cfg,
        format!("{RU_E8_TOML}[proxy]\nsession_scope = \"cfg-scope-token-1\"\n"),
    )?;
    let (override_proc, override_addr, override_banner) = spawn_live_proxy(
        tmp.path(),
        &override_cfg,
        &override_sock,
        &upstream_url,
        &["--session-scope", "cli-scope-token-2"],
    )?;
    assert!(
        override_banner.contains("scope=scoped"),
        "{override_banner}"
    );
    assert!(
        !override_banner.contains("cfg-scope-token-1")
            && !override_banner.contains("cli-scope-token-2"),
        "startup banner leaked scope token: {override_banner}"
    );
    assert!(!post_chat_turn(override_addr, "фельдшер")?);
    assert!(!post_chat_turn(override_addr, "Москва")?);
    assert!(post_chat_turn(override_addr, "миастения")?);

    // Burning the overridden config scope OR legacy default scope must NOT clear the active CLI scope.
    for env_scope in [None, Some("cfg-scope-token-1")] {
        let mut burn = broxy_cmd(tmp.path());
        if let Some(id) = env_scope {
            burn.env("BROXY_SESSION_ID", id);
        }
        let out = burn.args(["burn", "--socket"]).arg(&override_sock).output()?;
        assert!(out.status.success());
        assert!(
            post_chat_turn(override_addr, "Уточните график приёма.")?,
            "burning {env_scope:?} unexpectedly cleared cli-scope-token-2"
        );
    }
    // Burning the active CLI scope clears the latch cleanly.
    let burn_cli = broxy_cmd(tmp.path())
        .env("BROXY_SESSION_ID", "cli-scope-token-2")
        .args(["burn", "--socket"])
        .arg(&override_sock)
        .output()?;
    assert!(burn_cli.status.success());
    assert!(!post_chat_turn(override_addr, "миастения")?);
    drop(override_proc);

    // Case C: Config-only [proxy].session_scope activates scoped isolation when CLI flag is omitted.
    let cfg_only_sock = tmp.path().join("cfg_only.sock");
    let (cfg_proc, cfg_addr, cfg_banner) =
        spawn_live_proxy(tmp.path(), &override_cfg, &cfg_only_sock, &upstream_url, &[])?;
    assert!(cfg_banner.contains("scope=scoped"), "{cfg_banner}");
    assert!(
        !cfg_banner.contains("cfg-scope-token-1"),
        "startup banner leaked config scope token: {cfg_banner}"
    );
    assert!(!post_chat_turn(cfg_addr, "фельдшер")?);
    assert!(!post_chat_turn(cfg_addr, "Москва")?);
    assert!(post_chat_turn(cfg_addr, "миастения")?);
    // Unscoped burn does NOT clear cfg-scope-token-1; scoped burn DOES.
    let burn_legacy = broxy_cmd(tmp.path())
        .args(["burn", "--socket"])
        .arg(&cfg_only_sock)
        .output()?;
    assert!(burn_legacy.status.success());
    assert!(post_chat_turn(cfg_addr, "Уточните график приёма.")?);
    let burn_cfg = broxy_cmd(tmp.path())
        .env("BROXY_SESSION_ID", "cfg-scope-token-1")
        .args(["burn", "--socket"])
        .arg(&cfg_only_sock)
        .output()?;
    assert!(burn_cfg.status.success());
    assert!(!post_chat_turn(cfg_addr, "миастения")?);
    drop(cfg_proc);

    Ok(())
}
