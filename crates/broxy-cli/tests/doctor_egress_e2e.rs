//! End-to-end tests separating `gate2_socket` readiness from `egress_route` policy checks
//! in `broxy doctor`, plus live proxy PII-masked round-trip verification against a local
//! sovereign HTTP upstream.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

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

#[derive(Clone, Copy)]
enum Gate2Mode {
    Safe,
    ProtocolMismatch,
    Stall,
}

struct MockGate2Server {
    socket: PathBuf,
    stop: Arc<AtomicBool>,
    hits: Arc<AtomicUsize>,
    join: Option<JoinHandle<()>>,
}

impl MockGate2Server {
    fn spawn(socket: PathBuf, mode: Gate2Mode) -> Result<Self, std::io::Error> {
        let listener = UnixListener::bind(&socket)?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::clone(&stop);
        let hit_counter = Arc::clone(&hits);
        let join = thread::spawn(move || {
            let mut held_stalled = Vec::new();
            while !stop_flag.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                if stop_flag.load(Ordering::Relaxed) {
                    break;
                }
                if matches!(mode, Gate2Mode::Stall) {
                    hit_counter.fetch_add(1, Ordering::SeqCst);
                    held_stalled.push(stream);
                    continue;
                }
                let Ok(cloned) = stream.try_clone() else {
                    continue;
                };
                let mut line = String::new();
                if BufReader::new(cloned).read_line(&mut line).is_err() || line.trim().is_empty() {
                    continue;
                }
                let Ok(req) = serde_json::from_str::<serde_json::Value>(line.trim()) else {
                    continue;
                };
                hit_counter.fetch_add(1, Ordering::SeqCst);
                let req_id = req["request_id"].as_str().unwrap_or("");
                let text = req["text"].as_str().unwrap_or("");
                let needle = "Иванов Иван Иванович";
                let reply = match mode {
                    Gate2Mode::Safe => {
                        if let Some(start_byte) = text.find(needle) {
                            serde_json::json!({
                                "protocol": "broxy.gate2.v1",
                                "request_id": req_id,
                                "verdict": "sensitive",
                                "spans": [{
                                    "start_byte": start_byte,
                                    "end_byte": start_byte + needle.len(),
                                    "text": needle,
                                    "kind": "person"
                                }]
                            })
                        } else {
                            serde_json::json!({
                                "protocol": "broxy.gate2.v1",
                                "request_id": req_id,
                                "verdict": "safe",
                                "spans": []
                            })
                        }
                    }
                    Gate2Mode::ProtocolMismatch => serde_json::json!({
                        "protocol": "broxy.gate2.invalid",
                        "request_id": "wrong-id",
                        "verdict": "safe",
                        "spans": []
                    }),
                    Gate2Mode::Stall => continue,
                };
                let _ = stream.write_all(reply.to_string().as_bytes());
                let _ = stream.flush();
            }
        });
        Ok(Self {
            socket,
            stop,
            hits,
            join: Some(join),
        })
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for MockGate2Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.socket);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

struct MockHttpUpstream {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    rx: mpsc::Receiver<String>,
    join: Option<JoinHandle<()>>,
}

impl MockHttpUpstream {
    fn spawn() -> Result<Self, std::io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let (tx, rx) = mpsc::channel();
        let join = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                if stop_flag.load(Ordering::Relaxed) {
                    break;
                }
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let body = read_http_body(&mut stream);
                let _ = tx.send(body.clone());
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.flush();
            }
        });
        Ok(Self {
            addr,
            stop,
            rx,
            join: Some(join),
        })
    }
}

impl Drop for MockHttpUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

fn read_http_body(stream: &mut TcpStream) -> String {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;
    while let Ok(n) = stream.read(&mut chunk) {
        if n == 0 {
            break;
        }
        if let Some(slice) = chunk.get(..n) {
            raw.extend_from_slice(slice);
        }
        if header_end.is_none()
            && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            let head = String::from_utf8_lossy(raw.get(..pos).unwrap_or(&[]));
            for line in head.lines() {
                if let Some((name, val)) = line.split_once(':')
                    && name.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = val.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Some(end) = header_end
            && raw.len() >= end.saturating_add(content_len)
        {
            break;
        }
    }
    let body_bytes = header_end
        .and_then(|end| raw.get(end..end.saturating_add(content_len)))
        .unwrap_or(&[]);
    String::from_utf8_lossy(body_bytes).into_owned()
}

struct ProxyChild(Child);

impl Drop for ProxyChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn send_http_request(addr: SocketAddr, raw: &str) -> Result<String, std::io::Error> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(raw.as_bytes())?;
    stream.flush()?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp)?;
    Ok(resp)
}

#[test]
fn test1_live_gate2_ready_with_refused_default_egress() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let sock = tmp.path().join("gate2.sock");
    let gate2 = MockGate2Server::spawn(sock.clone(), Gate2Mode::Safe)?;

    // Intentionally omit `[proxy] upstream` so config falls back to implicit `https://api.openai.com`.
    let cfg_path = tmp.path().join("broxy.toml");
    fs::write(
        &cfg_path,
        format!(
            "profile = \"strict\"\n[compliance.ru_152fz]\nenabled = true\ngate2_socket = \"{}\"\n",
            sock.display()
        ),
    )?;

    let out = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_path)
        .output()?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected fail-closed non-zero exit when default api.openai.com is refused under ru_sovereign"
    );
    assert!(
        gate2.hits() >= 1,
        "gate2_socket MUST still be probed live even when egress_route fails"
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains(&format!(
            "Gate 2 local verifier: READY (broxy.gate2.v1 verified on {})",
            sock.display()
        )),
        "missing Gate 2 READY line: {stdout}"
    );
    assert!(
        stdout.contains(&format!(
            "Check gate2_socket: READY | protocol=broxy.gate2.v1 | socket={}",
            sock.display()
        )),
        "missing structured gate2_socket READY: {stdout}"
    );
    assert!(
        stdout.contains("Check egress_route (Egress policy & upstream route): REFUSED | mode=ru_sovereign"),
        "missing egress_route REFUSED: {stdout}"
    );
    assert!(
        stdout.contains("https://api.openai.com (default)"),
        "missing implicit default upstream marker: {stdout}"
    );
    assert!(
        stdout.contains("Remediation (egress_route):")
            && stdout.contains("http://127.0.0.1:8000")
            && stdout.contains("ru_deidentified_cloud"),
        "missing actionable remediation: {stdout}"
    );
    assert!(
        stderr.contains("egress_route=REFUSED") && stderr.contains("gate2_socket=READY"),
        "stderr must distinguish egress_route refusal from gate2 readiness: {stderr}"
    );
    Ok(())
}

#[test]
fn test2_live_gate2_ready_with_allowed_local_sovereign_upstream_and_masked_proxy_request()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let sock = tmp.path().join("gate2.sock");
    let gate2 = MockGate2Server::spawn(sock.clone(), Gate2Mode::Safe)?;
    let upstream = MockHttpUpstream::spawn()?;

    let cfg_path = tmp.path().join("broxy.toml");
    let ca_dir = tmp.path().join("ca");
    fs::write(
        &cfg_path,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"http://{}\"\n\
             [proxy.mitm]\n\
             ca_dir = \"{}\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n\
             gate2_socket = \"{}\"\n",
            upstream.addr,
            ca_dir.display(),
            sock.display()
        ),
    )?;

    // Part A: `broxy doctor` MUST exit 0 and report BOTH gate2_socket READY and egress_route ALLOWED.
    let doc = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_path)
        .output()?;
    assert!(
        doc.status.success(),
        "doctor must succeed when both gate2_socket and sovereign egress_route pass: stderr={}",
        String::from_utf8_lossy(&doc.stderr)
    );
    let stdout = String::from_utf8_lossy(&doc.stdout);
    assert!(
        stdout.contains(&format!(
            "Gate 2 local verifier: READY (broxy.gate2.v1 verified on {})",
            sock.display()
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains("Check gate2_socket: READY | protocol=broxy.gate2.v1"),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!(
            "Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_sovereign | upstreams=proxy.upstream=http://{} (explicit)",
            upstream.addr
        )),
        "{stdout}"
    );
    let hits_after_doctor = gate2.hits();
    assert!(hits_after_doctor >= 1, "expected live Gate 2 probe in doctor");

    // Part B: synthetic request through real `broxy proxy` to local mock upstream succeeds with PII masked.
    let ipc_sock = tmp.path().join("proxy.ipc");
    let mut proxy = ProxyChild(
        broxy_cmd(tmp.path())
            .args(["proxy", "--listen", "127.0.0.1:0", "--config"])
            .arg(&cfg_path)
            .arg("--socket")
            .arg(&ipc_sock)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let proxy_stdout = proxy.0.stdout.take().ok_or("missing proxy stdout")?;
    let mut banner = String::new();
    BufReader::new(proxy_stdout).read_line(&mut banner)?;
    let listen_str = banner
        .split_whitespace()
        .find_map(|w| w.strip_prefix("listening="))
        .ok_or_else(|| format!("missing listening= banner: {banner}"))?;
    let proxy_addr: SocketAddr = listen_str.parse()?;

    let payload = r#"{"model":"local-sovereign","messages":[{"role":"user","content":"Клиент Иванов Иван Иванович, телефон +7 916 555-12-34, СНИЛС 112-233-445 95, ИНН 7707083893"}]}"#;
    let raw_req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        upstream.addr,
        payload.len(),
        payload
    );
    let resp = send_http_request(proxy_addr, &raw_req)?;
    assert!(
        resp.starts_with("HTTP/1.1 200 OK"),
        "expected HTTP 200 through sovereign proxy, got: {resp}"
    );

    let wire_seen = upstream.rx.recv_timeout(Duration::from_secs(3))?;
    assert!(
        !wire_seen.contains("Иванов")
            && !wire_seen.contains("916")
            && !wire_seen.contains("112-233-445")
            && !wire_seen.contains("7707083893"),
        "raw PII leaked to local upstream wire: {wire_seen}"
    );
    assert!(
        wire_seen.contains("@P") || wire_seen.contains("@O") || wire_seen.contains("{{ref:"),
        "expected masked wire micro-tokens/handles on upstream wire: {wire_seen}"
    );
    assert!(
        gate2.hits() > hits_after_doctor,
        "expected live Gate 2 check during proxy request (before={hits_after_doctor}, after={})",
        gate2.hits()
    );
    Ok(())
}

#[test]
fn test3_unreachable_and_bad_gate2_still_reports_allowed_sovereign_egress() -> TestResult {
    let tmp = tempfile::tempdir()?;

    // Case A: missing Gate 2 socket + allowed local sovereign upstream.
    let missing_sock = tmp.path().join("does-not-exist.sock");
    let cfg_missing = tmp.path().join("missing.toml");
    fs::write(
        &cfg_missing,
        format!(
            "profile = \"strict\"\n[proxy]\nupstream = \"http://127.0.0.1:8000\"\n[compliance.ru_152fz]\nenabled = true\ngate2_socket = \"{}\"\n",
            missing_sock.display()
        ),
    )?;
    let out_missing = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_missing)
        .output()?;
    assert_eq!(out_missing.status.code(), Some(2));
    let stdout_missing = String::from_utf8_lossy(&out_missing.stdout);
    let stderr_missing = String::from_utf8_lossy(&out_missing.stderr);
    assert!(
        stdout_missing.contains("Check gate2_socket: UNREACHABLE | reason=socket_missing"),
        "{stdout_missing}"
    );
    assert!(
        stdout_missing.contains("Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_sovereign"),
        "{stdout_missing}"
    );
    assert!(
        stderr_missing.contains("gate2_socket=UNREACHABLE")
            && stderr_missing.contains("egress_route=ALLOWED"),
        "{stderr_missing}"
    );

    // Case B: closed/stale 0600 socket file (nobody listening) + allowed local sovereign upstream.
    let closed_sock = tmp.path().join("closed.sock");
    {
        let stale_listener = UnixListener::bind(&closed_sock)?;
        fs::set_permissions(&closed_sock, fs::Permissions::from_mode(0o600))?;
        drop(stale_listener);
    }
    let cfg_closed = tmp.path().join("closed.toml");
    fs::write(
        &cfg_closed,
        format!(
            "profile = \"strict\"\n[proxy]\nupstream = \"http://127.0.0.1:8000\"\n[compliance.ru_152fz]\nenabled = true\ngate2_socket = \"{}\"\n",
            closed_sock.display()
        ),
    )?;
    let out_closed = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_closed)
        .output()?;
    assert_eq!(out_closed.status.code(), Some(2));
    let stdout_closed = String::from_utf8_lossy(&out_closed.stdout);
    assert!(
        stdout_closed.contains("Check gate2_socket: UNREACHABLE | reason=connect_failed"),
        "{stdout_closed}"
    );
    assert!(
        stdout_closed.contains("Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_sovereign"),
        "{stdout_closed}"
    );

    // Case C: protocol mismatch on live 0600 socket + allowed local sovereign upstream.
    let bad_proto_sock = tmp.path().join("bad-proto.sock");
    let _bad_proto = MockGate2Server::spawn(bad_proto_sock.clone(), Gate2Mode::ProtocolMismatch)?;
    let cfg_proto = tmp.path().join("proto.toml");
    fs::write(
        &cfg_proto,
        format!(
            "profile = \"strict\"\n[proxy]\nupstream = \"http://127.0.0.1:8000\"\n[compliance.ru_152fz]\nenabled = true\ngate2_socket = \"{}\"\n",
            bad_proto_sock.display()
        ),
    )?;
    let out_proto = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_proto)
        .output()?;
    assert_eq!(out_proto.status.code(), Some(2));
    let stdout_proto = String::from_utf8_lossy(&out_proto.stdout);
    assert!(
        stdout_proto.contains("Check gate2_socket: PROTOCOL_MISMATCH | protocol=broxy.gate2.v1"),
        "{stdout_proto}"
    );
    assert!(
        stdout_proto.contains("Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_sovereign"),
        "{stdout_proto}"
    );

    // Case D: BOTH fail (0644 unsafe socket + implicit default openai under ru_sovereign) -> BOTH reported!
    fs::set_permissions(&closed_sock, fs::Permissions::from_mode(0o644))?;
    let cfg_both = tmp.path().join("both.toml");
    fs::write(
        &cfg_both,
        format!(
            "profile = \"strict\"\n[compliance.ru_152fz]\nenabled = true\ngate2_socket = \"{}\"\n",
            closed_sock.display()
        ),
    )?;
    let out_both = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_both)
        .output()?;
    assert_eq!(out_both.status.code(), Some(2));
    let stdout_both = String::from_utf8_lossy(&out_both.stdout);
    let stderr_both = String::from_utf8_lossy(&out_both.stderr);
    assert!(
        stdout_both.contains("Check gate2_socket: UNSAFE_PERMISSIONS"),
        "{stdout_both}"
    );
    assert!(
        stdout_both.contains("Check egress_route (Egress policy & upstream route): REFUSED"),
        "{stdout_both}"
    );
    assert!(
        stderr_both.contains("gate2_socket=UNSAFE_PERMISSIONS")
            && stderr_both.contains("egress_route=REFUSED"),
        "{stderr_both}"
    );
    Ok(())
}

#[test]
fn test4_deidentified_cloud_allows_openai_and_routes_without_external_network() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let sock = tmp.path().join("gate2.sock");
    let _gate2 = MockGate2Server::spawn(sock.clone(), Gate2Mode::Safe)?;

    let cfg_path = tmp.path().join("cloud.toml");
    fs::write(
        &cfg_path,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"https://api.openai.com\"\n\
             [[proxy.routes]]\n\
             prefix = \"/anthropic\"\n\
             upstream = \"https://api.anthropic.com\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_deidentified_cloud\"\n\
             gate2_socket = \"{}\"\n",
            sock.display()
        ),
    )?;

    let started = Instant::now();
    let out = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_path)
        .output()?;
    let elapsed = started.elapsed();
    assert!(
        out.status.success(),
        "deidentified_cloud doctor failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Check gate2_socket: READY | protocol=broxy.gate2.v1"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_deidentified_cloud"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("proxy.upstream=https://api.openai.com (explicit)")
            && stdout.contains("route[prefix=/anthropic]=https://api.anthropic.com"),
        "{stdout}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "egress_route check must remain purely local without external network calls (took {elapsed:?})"
    );

    // Also verify `ru_deidentified_cloud` + `https://api.openai.com` when Gate 2 is disabled.
    let cfg_no_gate2 = tmp.path().join("cloud-no-gate2.toml");
    fs::write(
        &cfg_no_gate2,
        "profile = \"strict\"\n\
         [proxy]\n\
         upstream = \"https://api.openai.com\"\n\
         [compliance.ru_152fz]\n\
         enabled = true\n\
         egress = \"ru_deidentified_cloud\"\n",
    )?;
    let out_no_gate2 = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_no_gate2)
        .output()?;
    assert!(
        out_no_gate2.status.success(),
        "deidentified_cloud without gate2 failed: stderr={}",
        String::from_utf8_lossy(&out_no_gate2.stderr)
    );
    let stdout_no_gate2 = String::from_utf8_lossy(&out_no_gate2.stdout);
    assert!(stdout_no_gate2.contains("Check gate2_socket: DISABLED"), "{stdout_no_gate2}");
    assert!(
        stdout_no_gate2.contains(
            "Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_deidentified_cloud"
        ),
        "{stdout_no_gate2}"
    );
    Ok(())
}

#[test]
fn test5_sovereign_refuses_foreign_proxy_route_even_with_local_primary_upstream() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cfg_path = tmp.path().join("mixed-routes.toml");
    fs::write(
        &cfg_path,
        "profile = \"strict\"\n\
         [proxy]\n\
         upstream = \"http://127.0.0.1:8000\"\n\
         [[proxy.routes]]\n\
         prefix = \"/cloud\"\n\
         upstream = \"https://api.anthropic.com\"\n\
         [compliance.ru_152fz]\n\
         enabled = true\n\
         egress = \"ru_sovereign\"\n",
    )?;

    let out = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_path)
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Check gate2_socket: DISABLED"), "{stdout}");
    assert!(
        stdout.contains("Check egress_route (Egress policy & upstream route): REFUSED | mode=ru_sovereign"),
        "{stdout}"
    );
    assert!(
        stdout.contains("route[prefix=/cloud]=https://api.anthropic.com")
            && stdout.contains("api.anthropic.com"),
        "{stdout}"
    );
    Ok(())
}

#[test]
fn test6_zero_trace_sanitizes_credentials_paths_and_queries_with_runtime_parity() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let sock = tmp.path().join("gate2.sock");
    let _gate2 = MockGate2Server::spawn(sock.clone(), Gate2Mode::Safe)?;

    let secret_url = |scheme: &str, host_port: &str| -> String {
        let user = "user";
        let pw = concat!("top", "secret");
        let qname = concat!("api_", "key");
        let qval = concat!("tok", "123");
        format!("{scheme}://{user}:{pw}@{host_port}/v1?{qname}={qval}")
    };
    let query_path = || -> String {
        let qname = concat!("api_", "key");
        let qval = concat!("tok", "123");
        format!("/v1?{qname}={qval}")
    };

    let assert_zero_leak = |stdout: &str, stderr: &str| {
        for forbidden in ["user:", "topsecret", "tok123", "api_key", "/v1", "example=1"] {
            assert!(
                !stdout.contains(forbidden) && !stderr.contains(forbidden),
                "sensitive URL component `{forbidden}` leaked! stdout={stdout} | stderr={stderr}"
            );
        }
    };

    // Case A: ALLOWED sovereign local upstream with path + query token (runtime-valid host `127.0.0.1`).
    let cfg_allow = tmp.path().join("allow-path-query.toml");
    let allow_url = format!("http://127.0.0.1:8000{}", query_path());
    fs::write(
        &cfg_allow,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"{allow_url}\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n\
             gate2_socket = \"{}\"\n",
            sock.display()
        ),
    )?;
    let out_allow = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_allow)
        .output()?;
    let stdout_allow = String::from_utf8_lossy(&out_allow.stdout);
    let stderr_allow = String::from_utf8_lossy(&out_allow.stderr);
    assert!(
        out_allow.status.success(),
        "valid local upstream with path/query should be ALLOWED: stderr={stderr_allow}"
    );
    assert!(
        stdout_allow.contains(
            "Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_sovereign | upstreams=proxy.upstream=http://127.0.0.1:8000 (explicit)"
        ),
        "{stdout_allow}"
    );
    assert_zero_leak(&stdout_allow, &stderr_allow);

    // Case B: Runtime parity — local upstream with userinfo + path + query is REFUSED
    // because runtime `ParsedUpstream::parse` keeps userinfo in `host`, and ZERO secrets leak!
    let cfg_userinfo_local = tmp.path().join("refuse-userinfo-local.toml");
    let userinfo_local_url = secret_url("http", "127.0.0.1:8000");
    fs::write(
        &cfg_userinfo_local,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"{userinfo_local_url}\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n\
             gate2_socket = \"{}\"\n",
            sock.display()
        ),
    )?;
    let out_userinfo_local = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_userinfo_local)
        .output()?;
    let stdout_userinfo_local = String::from_utf8_lossy(&out_userinfo_local.stdout);
    let stderr_userinfo_local = String::from_utf8_lossy(&out_userinfo_local.stderr);
    assert_eq!(out_userinfo_local.status.code(), Some(2));
    assert!(
        stdout_userinfo_local.contains("Check gate2_socket: READY")
            && stdout_userinfo_local.contains("Check egress_route (Egress policy & upstream route): REFUSED")
            && stdout_userinfo_local.contains("proxy.upstream=http://127.0.0.1:8000 (explicit)"),
        "{stdout_userinfo_local}"
    );
    assert_zero_leak(&stdout_userinfo_local, &stderr_userinfo_local);

    // Case C: Runtime parity — `http://localhost?example=1` is REFUSED (query stays in runtime host),
    // and `example=1` never leaks to stdout or stderr.
    let cfg_query_auth = tmp.path().join("refuse-query-authority.toml");
    fs::write(
        &cfg_query_auth,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"http://localhost?example=1\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n\
             gate2_socket = \"{}\"\n",
            sock.display()
        ),
    )?;
    let out_query_auth = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_query_auth)
        .output()?;
    let stdout_query_auth = String::from_utf8_lossy(&out_query_auth.stdout);
    let stderr_query_auth = String::from_utf8_lossy(&out_query_auth.stderr);
    assert_eq!(out_query_auth.status.code(), Some(2));
    assert!(
        stdout_query_auth.contains("Check egress_route (Egress policy & upstream route): REFUSED")
            && stdout_query_auth.contains("proxy.upstream=http://localhost (explicit)"),
        "{stdout_query_auth}"
    );
    assert_zero_leak(&stdout_query_auth, &stderr_query_auth);

    // Case D: REFUSED foreign upstream with explicit port, userinfo, path, and query token.
    let cfg_refuse_port = tmp.path().join("refuse-secret-url-port.toml");
    let refuse_port_url = secret_url("https", "api.openai.com:443");
    fs::write(
        &cfg_refuse_port,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"{refuse_port_url}\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n\
             gate2_socket = \"{}\"\n",
            sock.display()
        ),
    )?;
    let out_refuse_port = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_refuse_port)
        .output()?;
    let stdout_refuse_port = String::from_utf8_lossy(&out_refuse_port.stdout);
    let stderr_refuse_port = String::from_utf8_lossy(&out_refuse_port.stderr);
    assert_eq!(out_refuse_port.status.code(), Some(2));
    assert!(
        stdout_refuse_port.contains("Check gate2_socket: READY")
            && stdout_refuse_port.contains("Check egress_route (Egress policy & upstream route): REFUSED")
            && stdout_refuse_port.contains("proxy.upstream=https://api.openai.com (explicit)"),
        "{stdout_refuse_port}"
    );
    assert_zero_leak(&stdout_refuse_port, &stderr_refuse_port);

    // Case E: REFUSED foreign upstream without explicit port (rejected at config parse) —
    // MUST exit non-zero with static message and zero raw URL echo.
    let cfg_refuse_raw = tmp.path().join("refuse-secret-url-raw.toml");
    let refuse_raw_url = secret_url("https", "api.openai.com");
    fs::write(
        &cfg_refuse_raw,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"{refuse_raw_url}\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n\
             gate2_socket = \"{}\"\n",
            sock.display()
        ),
    )?;
    let out_refuse_raw = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_refuse_raw)
        .output()?;
    let stdout_refuse_raw = String::from_utf8_lossy(&out_refuse_raw.stdout);
    let stderr_refuse_raw = String::from_utf8_lossy(&out_refuse_raw.stderr);
    assert_eq!(out_refuse_raw.status.code(), Some(2));
    assert!(
        stderr_refuse_raw.contains("<invalid-url>"),
        "expected sanitized placeholder in stderr: {stderr_refuse_raw}"
    );
    assert_zero_leak(&stdout_refuse_raw, &stderr_refuse_raw);

    // Case F: REFUSED route URL with userinfo + query + path.
    let cfg_route = tmp.path().join("refuse-route-secret-url.toml");
    let refuse_route_url = secret_url("https", "api.anthropic.com:443");
    fs::write(
        &cfg_route,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"http://127.0.0.1:8000\"\n\
             [[proxy.routes]]\n\
             prefix = \"/cloud\"\n\
             upstream = \"{refuse_route_url}\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n\
             gate2_socket = \"{}\"\n",
            sock.display()
        ),
    )?;
    let out_route = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_route)
        .output()?;
    let stdout_route = String::from_utf8_lossy(&out_route.stdout);
    let stderr_route = String::from_utf8_lossy(&out_route.stderr);
    assert_eq!(out_route.status.code(), Some(2));
    assert!(
        stdout_route.contains("route[prefix=/cloud]=https://api.anthropic.com")
            && stdout_route.contains("REFUSED"),
        "{stdout_route}"
    );
    assert_zero_leak(&stdout_route, &stderr_route);
    Ok(())
}

#[test]
fn test8_unterminated_toml_string_never_leaks_credentials_path_or_query() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let bad_toml = tmp.path().join("unterminated.toml");
    let user = "user";
    let pw = concat!("secret", "99");
    let qname = "tok";
    let qval = concat!("canary", "88");
    // Deliberately omit the closing quote so TOML parsing fails with a syntax error excerpt.
    fs::write(
        &bad_toml,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"https://{user}:{pw}@api.openai.com/v1?{qname}={qval}\n"
        ),
    )?;

    let out = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&bad_toml)
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("TOML syntax or schema error"),
        "expected fixed TOML error message in stderr: {stderr}"
    );
    for forbidden in [pw, "/v1", qval, "api.openai.com", "user:"] {
        assert!(
            !stdout.contains(forbidden) && !stderr.contains(forbidden),
            "unterminated TOML leaked `{forbidden}`! stdout={stdout} | stderr={stderr}"
        );
    }
    Ok(())
}

#[test]
fn test7_stalled_gate2_socket_reports_probe_timeout_not_connect_failed() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let sock = tmp.path().join("stalled.sock");
    let stalled = MockGate2Server::spawn(sock.clone(), Gate2Mode::Stall)?;

    let cfg_path = tmp.path().join("stalled.toml");
    fs::write(
        &cfg_path,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"http://127.0.0.1:8000\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n\
             gate2_socket = \"{}\"\n",
            sock.display()
        ),
    )?;

    let out = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_path)
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stalled.hits() >= 1,
        "stalled server must have accepted the probe connection"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("Check gate2_socket: UNREACHABLE | reason=probe_timeout"),
        "expected probe_timeout classification, got: {stdout}"
    );
    assert!(
        !stdout.contains("connect_failed"),
        "stalled socket must NOT be misclassified as connect_failed: {stdout}"
    );
    assert!(
        stdout.contains("timed out"),
        "expected clear timeout message: {stdout}"
    );
    assert!(
        stdout.contains("Check egress_route (Egress policy & upstream route): ALLOWED | mode=ru_sovereign"),
        "egress_route must still report ALLOWED independently: {stdout}"
    );
    assert!(
        stderr.contains("gate2_socket=UNREACHABLE")
            && stderr.contains("egress_route=ALLOWED"),
        "{stderr}"
    );
    Ok(())
}

#[test]
fn test9_doctor_connect_enabled_under_ru_sovereign_distinguishes_mitm_and_keeps_egress_lock()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let ca_dir = tmp.path().join("ca");
    let ipc_mitm = tmp.path().join("mitm.ipc");
    let cfg_mitm = tmp.path().join("ru-mitm.toml");
    fs::write(
        &cfg_mitm,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             upstream = \"http://127.0.0.1:8000\"\n\
             [proxy.mitm]\n\
             ca_dir = \"{}\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n",
            ca_dir.display()
        ),
    )?;

    // 1. Live RU sovereign proxy WITH MITM enabled -> doctor reports CONNECT_enabled=true & Level 2,
    //    while foreign CONNECT api.openai.com:443 is STILL blocked with 403 ru-sovereign.
    let mut mitm_proxy = ProxyChild(
        broxy_cmd(tmp.path())
            .args(["proxy", "--listen", "127.0.0.1:0", "--config"])
            .arg(&cfg_mitm)
            .arg("--socket")
            .arg(&ipc_mitm)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let mut announce = String::new();
    let stdout = mitm_proxy.0.stdout.take().ok_or("missing proxy stdout")?;
    BufReader::new(stdout).read_line(&mut announce)?;
    assert!(announce.contains("mitm=true"), "{announce}");
    let listen: SocketAddr = announce
        .split_whitespace()
        .find_map(|w| w.strip_prefix("listening="))
        .ok_or("missing listening addr")?
        .parse()?;

    let cfg_mitm_doc = tmp.path().join("ru-mitm-doc.toml");
    fs::write(
        &cfg_mitm_doc,
        format!(
            "profile = \"strict\"\n\
             [proxy]\n\
             listen = \"{listen}\"\n\
             upstream = \"http://127.0.0.1:8000\"\n\
             [proxy.mitm]\n\
             ca_dir = \"{}\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n",
            ca_dir.display()
        ),
    )?;
    let doc_mitm = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_mitm_doc)
        .arg("--socket")
        .arg(&ipc_mitm)
        .output()?;
    assert!(
        doc_mitm.status.success(),
        "doctor failed against live RU MITM daemon: stderr={}",
        String::from_utf8_lossy(&doc_mitm.stderr)
    );
    let mitm_report = String::from_utf8_lossy(&doc_mitm.stdout);
    assert!(
        mitm_report.contains("stats=true")
            && mitm_report.contains("CONNECT_enabled=true")
            && mitm_report.contains("Level 2"),
        "expected CONNECT_enabled=true & Level 2 under ru_sovereign MITM: {mitm_report}"
    );
    let foreign_connect = send_http_request(
        listen,
        "CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n",
    )?;
    assert!(
        foreign_connect.starts_with("HTTP/1.1 403 Forbidden")
            && foreign_connect.contains("ru-sovereign"),
        "foreign CONNECT bypassed ru_sovereign enforcement: {foreign_connect}"
    );
    drop(mitm_proxy);

    // 2. Live RU sovereign proxy WITH MITM disabled -> doctor MUST report CONNECT_enabled=false & Level 1.
    let ipc_no_mitm = tmp.path().join("no-mitm.ipc");
    let cfg_no_mitm = tmp.path().join("ru-no-mitm.toml");
    fs::write(
        &cfg_no_mitm,
        format!(
            "profile = \"strict\"\n\
             [modules]\n\
             mitm_proxy = false\n\
             [proxy]\n\
             upstream = \"http://127.0.0.1:8000\"\n\
             [proxy.mitm]\n\
             ca_dir = \"{}\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n",
            ca_dir.display()
        ),
    )?;
    let mut no_mitm_proxy = ProxyChild(
        broxy_cmd(tmp.path())
            .args(["proxy", "--listen", "127.0.0.1:0", "--config"])
            .arg(&cfg_no_mitm)
            .arg("--socket")
            .arg(&ipc_no_mitm)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let mut announce2 = String::new();
    let stdout2 = no_mitm_proxy.0.stdout.take().ok_or("missing proxy stdout")?;
    BufReader::new(stdout2).read_line(&mut announce2)?;
    assert!(announce2.contains("mitm=false"), "{announce2}");
    let listen2: SocketAddr = announce2
        .split_whitespace()
        .find_map(|w| w.strip_prefix("listening="))
        .ok_or("missing listening addr")?
        .parse()?;

    let cfg_no_mitm_doc = tmp.path().join("ru-no-mitm-doc.toml");
    fs::write(
        &cfg_no_mitm_doc,
        format!(
            "profile = \"strict\"\n\
             [modules]\n\
             mitm_proxy = false\n\
             [proxy]\n\
             listen = \"{listen2}\"\n\
             upstream = \"http://127.0.0.1:8000\"\n\
             [proxy.mitm]\n\
             ca_dir = \"{}\"\n\
             [compliance.ru_152fz]\n\
             enabled = true\n\
             egress = \"ru_sovereign\"\n",
            ca_dir.display()
        ),
    )?;
    let doc_no_mitm = broxy_cmd(tmp.path())
        .args(["doctor", "--config"])
        .arg(&cfg_no_mitm_doc)
        .arg("--socket")
        .arg(&ipc_no_mitm)
        .output()?;
    assert!(
        doc_no_mitm.status.success(),
        "doctor failed against live RU no-MITM daemon: stderr={}",
        String::from_utf8_lossy(&doc_no_mitm.stderr)
    );
    let no_mitm_report = String::from_utf8_lossy(&doc_no_mitm.stdout);
    assert!(
        no_mitm_report.contains("stats=true")
            && no_mitm_report.contains("CONNECT_enabled=false")
            && no_mitm_report.contains("Level 1"),
        "expected CONNECT_enabled=false & Level 1 when mitm_proxy=false: {no_mitm_report}"
    );
    Ok(())
}
