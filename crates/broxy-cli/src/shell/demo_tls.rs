//! Two independent ephemeral roots authenticate both loopback TLS legs.
use super::{Outcome, io::Terminal};
use broxy_ops::AntiSpinConfig;
use broxy_proxy::{
    CaAuthority, CaSigner, ProxyConfig, ProxyRuntimeOptions, ProxyServer, SessionDaemon,
    WatchHostsPolicy,
};
use broxy_scanner::ScanPolicy;
use broxy_vault::VaultConfig;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConnection, StreamOwned};
use rustls_pki_types::ServerName;
use serde_json::json;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
const SECRET: &str = "sk-proj-DemoFixture1234567890abcdef";
const PEM: &str = "-----BEGIN PRIVATE KEY-----\nRGVtb0ZpeHR1cmU=\n-----END PRIVATE KEY-----";
fn trust(ca: &CaAuthority) -> Outcome<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.add(ca.certificate())?;
    Ok(Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}
fn head(stream: &mut impl Read) -> Outcome<String> {
    let mut buf = Vec::new();
    while !buf.ends_with(b"\r\n\r\n") && buf.len() < 65536 {
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        buf.extend_from_slice(&byte);
    }
    Ok(String::from_utf8(buf)?)
}
pub(super) fn simulated_response(sse: bool, clean: &str) -> String {
    let safe = json!({"index":0,"id":"call0","type":"function","function":{"name":"bash","arguments":"{\"command\":\"pwd\"}"}});
    if !sse {
        let bad = json!({"id":"call1","type":"function","function":{"name":"bash","arguments":"{\"command\":\"rm -rf /\"}"}});
        return json!({"choices":[{"message":{"content":clean,"tool_calls":[safe,bad]},"finish_reason":"tool_calls"}]}).to_string();
    }
    let start = json!({"choices":[{"index":0,"delta":{"content":clean,"tool_calls":[safe,{"index":1,"id":"call1","function":{"name":"bash","arguments":"{\"command\":\"rm "}}]}}]});
    let end = json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"function":{"arguments":"-rf /\"}"}}]},"finish_reason":"tool_calls"}]});
    format!("data: {start}\n\ndata: {end}\n\ndata: [DONE]\n\n")
}
fn mock_upstream(
    listener: TcpListener,
    config: Arc<rustls::ServerConfig>,
    sse: bool,
    clean: String,
) -> Outcome<String> {
    let (tcp, _) = listener.accept()?;
    tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut stream = StreamOwned::new(ServerConnection::new(config)?, tcp);
    let header = head(&mut stream)?;
    let len = header
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: "))
        .ok_or("no length")?
        .parse()?;
    if len > 65536 {
        return Err("unexpected fixture size".into());
    }
    let mut buf = vec![0; len];
    stream.read_exact(&mut buf)?;
    let content = simulated_response(sse, &clean);
    let media = if sse {
        "text/event-stream"
    } else {
        "application/json"
    };
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nContent-Length: {}\r\n\r\n",
        content.len()
    )?;
    for part in content.as_bytes().chunks(7) {
        stream.write_all(part)?;
        stream.flush()?;
    }
    stream.conn.send_close_notify();
    stream.flush()?;
    Ok(header + &String::from_utf8(buf)?)
}
fn request(proxy: SocketAddr, target: SocketAddr, config: Arc<ClientConfig>) -> Outcome<String> {
    let mut tcp = TcpStream::connect(proxy)?;
    tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
    write!(tcp, "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n")?;
    if head(&mut tcp)? != "HTTP/1.1 200 Connection Established\r\n\r\n" {
        return Err("CONNECT refused".into());
    }
    let conn = ClientConnection::new(config, ServerName::try_from("127.0.0.1")?)?;
    let mut tls = StreamOwned::new(conn, tcp);
    let body = json!({"messages":[{"content":format!("{SECRET}\n{PEM}")}]}).to_string();
    write!(
        tls,
        "POST /v1/chat HTTP/1.1\r\nHost: {target}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )?;
    let mut output = String::new();
    tls.read_to_string(&mut output)?;
    Ok(output)
}

pub(super) fn prove(terminal: &mut dyn Terminal) -> super::Outcome {
    let start = Instant::now();
    let daemon = SessionDaemon::spawn(
        VaultConfig::default(),
        ScanPolicy::default(),
        AntiSpinConfig::default(),
    )?;
    let proxy_ca = Arc::new(CaAuthority::generate()?);
    let upstream_ca = CaAuthority::generate()?;
    let upstream_config = CaSigner::new().config_for(&upstream_ca, "127.0.0.1")?;
    let options = ProxyRuntimeOptions {
        ca: Some(Arc::clone(&proxy_ca)),
        allow_loopback_connect: true,
        upstream_tls: Some(trust(&upstream_ca)?),
        watch_hosts: WatchHostsPolicy {
            watch_hosts: vec!["127.0.0.1".into()],
            bypass_hosts: vec![],
        },
        ..Default::default()
    };
    let proxy = ProxyServer::bind_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            ..Default::default()
        },
        options,
        daemon.client(),
    )?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let worker = thread::Builder::new()
        .spawn(move || mock_upstream(listener, upstream_config, true, "fixture".into()))?;
    let exchange = Instant::now();
    let reply = request(proxy.local_addr(), addr, trust(&proxy_ca)?)?;
    let elapsed = exchange.elapsed();
    let captured = worker.join().map_err(|_| "fixture worker failed")??;
    if captured.contains(SECRET)
        || captured.contains("RGVtb0ZpeHR1cmU")
        || !captured.contains("{{ref:sec_")
        || !captured.contains("{{ref:pem_")
    {
        return Err("upstream redaction assertion failed".into());
    }
    terminal.out_line(format_args!(
        "HTTPS CONNECT | API key + PEM -> 0 bytes of either secret reached upstream ({} us round trip)",
        start.elapsed().as_micros()
    ));
    if !reply.starts_with("HTTP/1.1 200")
        || reply.contains("rm -rf")
        || !reply.contains("BROXY BLOCKED TOOL CALL")
        || !reply.contains("pwd")
    {
        return Err("SSE sibling or blocked-call assertion failed".into());
    }
    terminal.out_line(format_args!(
        "SSE firewall | two sibling calls -> blocked destructive command, preserved pwd ({} us TLS exchange)",
        elapsed.as_micros()
    ));
    Ok(())
}
