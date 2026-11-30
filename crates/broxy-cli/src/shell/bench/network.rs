use super::{Terminal, build_8kb_payload, print_stats};
use broxy_ops::AntiSpinConfig;
use broxy_proxy::{ProxyConfig, ProxyServer, SessionDaemon};
use broxy_scanner::{RehydratePolicy, ScanPolicy};
use broxy_vault::{RefKind, VaultConfig};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

// Read the whole forwarded request before closing the upstream socket.
fn consume_request(socket: &TcpStream) -> std::io::Result<()> {
    use std::io::{BufRead, BufReader, Error, ErrorKind};
    let mut input = BufReader::new(socket);
    let mut length = None;
    let mut line = String::new();
    loop {
        line.clear();
        if input.read_line(&mut line)? == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        if line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("Content-Length")
        {
            length = Some(value.trim().parse::<u64>().map_err(Error::other)?);
        }
    }
    let len = length.ok_or_else(|| Error::other("no length"))?;
    let read = std::io::copy(&mut input.take(len), &mut std::io::sink())?;
    if read != len {
        return Err(ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

pub(super) fn bench_http_proxy_8kb(terminal: &mut dyn Terminal) -> Result<(), String> {
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .map_err(|e| e.to_string())?;

    let upstream = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let upstream_addr = upstream.local_addr().map_err(|e| e.to_string())?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let bg = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match upstream.accept() {
                Ok((mut sock, _)) => {
                    if stop_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    let _nd = sock.set_nodelay(true);
                    if consume_request(&sock).is_err() {
                        continue;
                    }
                    let body = r#"{"ok":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    if sock.write_all(resp.as_bytes()).is_err() {
                        continue;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            upstream_url: format!("http://{upstream_addr}"),
            max_body_bytes: 1024 * 1024,
            response_rehydrate: RehydratePolicy::CleanOnly,
            scan_policy: ScanPolicy::default(),
        },
        daemon.client(),
    )
    .map_err(|e| e.to_string())?;

    let payload_text = build_8kb_payload();
    let json_body = serde_json::json!({
        "model": "gpt-bench",
        "messages": [{"role": "user", "content": payload_text}]
    })
    .to_string();
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
        json_body.len()
    );

    // Warmup all worker threads
    for _ in 0..24 {
        send_once(proxy.local_addr(), req.as_bytes(), r#"{"ok":true}"#)?;
    }
    let mut samples = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = Instant::now();
        send_once(proxy.local_addr(), req.as_bytes(), r#"{"ok":true}"#)?;
        samples.push(t0.elapsed());
    }
    print_stats(terminal, "http_proxy_e2e_8kb", &mut samples);

    stop.store(true, Ordering::SeqCst);
    if let Ok(sock) = TcpStream::connect(upstream_addr) {
        drop(sock);
    }
    proxy.shutdown();
    daemon.shutdown();
    if bg.join().is_err() {
        return Err("mock upstream thread panicked".to_string());
    }
    Ok(())
}

pub(super) fn bench_sse_proxy_e2e(terminal: &mut dyn Terminal) -> Result<(), String> {
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )
    .map_err(|e| e.to_string())?;
    let sha = "d7b90123456789abcdef0123456789abcdef0123456789abcdef01234567e22b";
    let handle = daemon
        .client()
        .vault_put(RefKind::Sha256, sha.as_bytes())
        .map_err(|e| e.to_string())?
        .as_str()
        .to_string();
    let (first, rest) = handle
        .split_at_checked(10)
        .ok_or("invalid benchmark handle split")?;
    let sse_wire = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n\
         data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{}\"}}}}]}}\n\n\
         data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{}\"}}}}]}}\n\n\
         data: [DONE]\n\n",
        first, rest
    );

    let upstream = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let upstream_addr = upstream.local_addr().map_err(|e| e.to_string())?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let bg = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            if let Ok((mut sock, _)) = upstream.accept() {
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                let _nd = sock.set_nodelay(true);
                if consume_request(&sock).is_ok() {
                    let _w = sock.write_all(sse_wire.as_bytes());
                }
            }
        }
    });

    let proxy = ProxyServer::bind(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            upstream_url: format!("http://{upstream_addr}"),
            max_body_bytes: 1024 * 1024,
            response_rehydrate: RehydratePolicy::CleanOnly,
            scan_policy: ScanPolicy::default(),
        },
        daemon.client(),
    )
    .map_err(|e| e.to_string())?;

    let req = b"POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    for _ in 0..24 {
        send_once(proxy.local_addr(), req, sha)?;
    }
    let mut samples = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = Instant::now();
        send_once(proxy.local_addr(), req, sha)?;
        samples.push(t0.elapsed());
    }
    print_stats(terminal, "sse_proxy_e2e_stream", &mut samples);

    stop.store(true, Ordering::SeqCst);
    if let Ok(sock) = TcpStream::connect(upstream_addr) {
        drop(sock);
    }
    proxy.shutdown();
    daemon.shutdown();
    if bg.join().is_err() {
        return Err("mock sse upstream panicked".to_string());
    }
    Ok(())
}

fn send_once(addr: std::net::SocketAddr, req: &[u8], expected: &str) -> Result<(), String> {
    let mut sock = TcpStream::connect(addr).map_err(|e| e.to_string())?;
    let _nd = sock.set_nodelay(true);
    sock.write_all(req).map_err(|e| e.to_string())?;
    let mut body = String::new();
    sock.set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    sock.take(65536)
        .read_to_string(&mut body)
        .map_err(|e| e.to_string())?;
    if !body.starts_with("HTTP/1.1 200") || !body.contains(expected) {
        return Err("incomplete benchmark proxy response".into());
    }
    Ok(())
}
