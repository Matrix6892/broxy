use super::{SharedProxyCtx, forward, read_http_request};
use crate::domain::{
    http::{error_response_wire, header_value},
    mitm::{connect_authority, invalid, permitted},
};
use crate::{CaSigner, HttpRequest, ParsedUpstream, ProxyError, Scheme};
use rustls::{ServerConnection, StreamOwned};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

fn io_error(e: io::Error) -> ProxyError {
    ProxyError::Io(e.to_string())
}
fn dial(host: &str, port: u16, ctx: &SharedProxyCtx) -> Result<TcpStream, ProxyError> {
    let addresses: Vec<SocketAddr> = (host, port).to_socket_addrs().map_err(io_error)?.collect();
    if addresses.is_empty()
        || !addresses
            .iter()
            .all(|addr| permitted(*addr, ctx.local_addr, ctx.options.allow_loopback_connect))
    {
        return Err(invalid());
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut socket = None;
    for (i, addr) in addresses.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let attempts = u32::try_from(addresses.len() - i).map_err(|_| invalid())?;
        let timeout = remaining / attempts;
        if timeout.is_zero() {
            break;
        }
        if let Ok(tcp) = TcpStream::connect_timeout(addr, timeout) {
            socket = Some(tcp);
            break;
        }
    }
    let tcp = socket.ok_or_else(invalid)?;
    tcp.set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(io_error)?;
    tcp.set_write_timeout(Some(Duration::from_secs(30)))
        .map_err(io_error)?;
    Ok(tcp)
}
pub(super) fn serve(
    mut client: TcpStream,
    req: HttpRequest,
    ctx: &SharedProxyCtx,
    signer: &mut CaSigner,
) -> Result<(), ProxyError> {
    let (host, port) = connect_authority(&req.path)?;
    if let Err(denial) = ctx.options.ru_egress.check_egress_host(&host) {
        return client
            .write_all(&error_response_wire(403, "Forbidden", &denial.to_string()))
            .map_err(io_error);
    }
    let Some(ca) = ctx.options.ca.as_ref() else {
        return client
            .write_all(&error_response_wire(403, "Forbidden", "CONNECT disabled"))
            .map_err(io_error);
    };
    // P0-05 structural lock: under 152-FZ RU compliance, uninspected raw TCP passthrough is
    // strictly forbidden before dialing. Every approved CONNECT host MUST be MITM-inspected.
    if ctx.options.ru_egress.is_ru_compliance_active()
        && (!ctx.options.watch_hosts.watches(&host) || ctx.ru_guard.is_none())
    {
        return client
            .write_all(&error_response_wire(
                403,
                "Forbidden",
                "uninspected HTTPS CONNECT passthrough forbidden under 152-FZ compliance",
            ))
            .map_err(io_error);
    }
    let remote = match dial(&host, port, ctx) {
        Ok(socket) => socket,
        Err(_) => {
            return client
                .write_all(&error_response_wire(
                    403,
                    "Forbidden",
                    "CONNECT destination unavailable",
                ))
                .map_err(io_error);
        }
    };
    // The initial read may end exactly at the terminator while more plaintext is queued.
    client.set_nonblocking(true).map_err(io_error)?;
    let pending = client.peek(&mut [0; 1]);
    client.set_nonblocking(false).map_err(io_error)?;
    match pending {
        Ok(0) => return Ok(()),
        Ok(_) => {
            return client
                .write_all(&error_response_wire(
                    400,
                    "Bad Request",
                    "unexpected CONNECT body",
                ))
                .map_err(io_error);
        }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
        Err(e) => return Err(io_error(e)),
    }
    let established = b"HTTP/1.1 200 Connection Established\r\n\r\n";
    if !ctx.options.watch_hosts.watches(&host) {
        client.write_all(established).map_err(io_error)?;
        return passthrough(client, remote);
    }
    let config = signer.config_for(ca, &host)?;
    let conn = ServerConnection::new(config).map_err(|_| invalid())?;
    client.write_all(established).map_err(io_error)?;
    let mut tls = StreamOwned::new(conn, client);
    let inner = read_http_request(&mut tls, ctx.max_body_bytes)?;
    let target = ParsedUpstream {
        scheme: Scheme::Https,
        host,
        port,
        base_path: String::new(),
    };
    let host_header = header_value(&inner.headers, "host").ok_or_else(invalid)?;
    let num_hosts = inner
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .count();
    if num_hosts != 1
        || !(target.host_header().eq_ignore_ascii_case(host_header)
            || req.path.eq_ignore_ascii_case(host_header))
        || tls
            .conn
            .server_name()
            .is_some_and(|n| !n.eq_ignore_ascii_case(&target.host))
        || inner.method == "CONNECT"
        || !inner.path.starts_with('/')
        || inner.path.starts_with("//")
    {
        return Err(invalid());
    }
    forward(inner, &mut tls, &target, Some(remote), ctx)?;
    tls.conn.send_close_notify();
    tls.flush().map_err(io_error)
}
#[derive(Default)]
struct Activity {
    last_second: std::sync::atomic::AtomicU64,
}
fn pump(
    mut reader: TcpStream,
    mut writer: TcpStream,
    start: std::time::Instant,
    activity: &Activity,
) -> io::Result<()> {
    use std::sync::atomic::Ordering;
    let mut buf = [0; 16384];
    loop {
        let error = match reader.read(&mut buf) {
            Ok(0) => return writer.shutdown(Shutdown::Write),
            Ok(n) => match writer.write_all(
                buf.get(..n)
                    .ok_or_else(|| io::Error::other("invalid tunnel read length"))?,
            ) {
                Ok(()) => {
                    activity
                        .last_second
                        .fetch_max(start.elapsed().as_secs(), Ordering::Relaxed);
                    continue;
                }
                Err(e) => e,
            },
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) && start
                    .elapsed()
                    .as_secs()
                    .saturating_sub(activity.last_second.load(Ordering::Relaxed))
                    < 30 =>
            {
                continue;
            }
            Err(e) => e,
        };
        let _read = reader.shutdown(Shutdown::Both);
        let _write = writer.shutdown(Shutdown::Both);
        return Err(error);
    }
}
fn passthrough(client: TcpStream, remote: TcpStream) -> Result<(), ProxyError> {
    let inbound = client.try_clone().map_err(io_error)?;
    let outbound = remote.try_clone().map_err(io_error)?;
    let start = std::time::Instant::now();
    let activity = std::sync::Arc::new(Activity::default());
    let upload = std::sync::Arc::clone(&activity);
    let worker = std::thread::Builder::new()
        .spawn(move || pump(inbound, outbound, start, &upload))
        .map_err(io_error)?;
    let download = pump(remote, client, start, &activity);
    worker
        .join()
        .map_err(|_| ProxyError::ActorClosed)?
        .map_err(io_error)?;
    download.map_err(io_error)
}

#[cfg(test)]
mod tests {
    use super::super::{ProxyConfig, ProxyRuntimeOptions, ProxyServer};
    use crate::domain::ru_egress::RuEgressPolicy;
    use crate::{CaAuthority, SessionDaemon};
    use broxy_ops::AntiSpinConfig;
    use broxy_scanner::ScanPolicy;
    use broxy_vault::VaultConfig;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::sync::Arc;
    use std::time::Duration;

    fn probe_connect(addr: SocketAddr, authority: &str) -> Result<String, Box<dyn std::error::Error>> {
        let mut tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
        tcp.set_read_timeout(Some(Duration::from_secs(2)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(2)))?;
        write!(tcp, "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n")?;
        let mut reply = String::new();
        tcp.take(4096).read_to_string(&mut reply)?;
        Ok(reply)
    }

    #[test]
    fn ru_sovereign_connect_distinguishes_mitm_enabled_from_disabled_and_keeps_egress_lock()
    -> Result<(), Box<dyn std::error::Error>> {
        let daemon = SessionDaemon::spawn(
            VaultConfig::default(),
            ScanPolicy::default(),
            AntiSpinConfig::default(),
        )?;
        let ru = RuEgressPolicy::RuSovereign {
            allow_hosts: Vec::new(),
        };
        let ca_dir = std::env::temp_dir().join(format!("broxy-tunnel-ru-ut-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&ca_dir);
        let ca = Arc::new(CaAuthority::load_or_create(&ca_dir)?);

        // 1. MITM-enabled RU sovereign listener rejects unwatched loopback probe via P0-05 (not CONNECT disabled)
        //    and STILL blocks foreign egress with ru-sovereign 403.
        let mitm_proxy = ProxyServer::bind_with_options(
            ProxyConfig {
                listen_addr: "127.0.0.1:0".into(),
                upstream_url: "http://127.0.0.1:9".into(),
                ..ProxyConfig::default()
            },
            ProxyRuntimeOptions {
                ca: Some(ca),
                ru_egress: ru.clone(),
                ..ProxyRuntimeOptions::default()
            },
            daemon.client(),
        )?;
        let self_mitm = probe_connect(mitm_proxy.local_addr(), &mitm_proxy.local_addr().to_string())?;
        assert!(
            self_mitm.starts_with("HTTP/1.1 403 Forbidden")
                && self_mitm.contains("uninspected HTTPS CONNECT passthrough forbidden under 152-FZ compliance"),
            "MITM-enabled RU listener returned unexpected probe reply: {self_mitm}"
        );
        let foreign = probe_connect(mitm_proxy.local_addr(), "api.openai.com:443")?;
        assert!(
            foreign.starts_with("HTTP/1.1 403 Forbidden") && foreign.contains("ru-sovereign"),
            "foreign CONNECT was not blocked by ru-sovereign: {foreign}"
        );
        mitm_proxy.shutdown();

        // 2. MITM-disabled RU sovereign listener MUST return "CONNECT disabled" on loopback probe.
        let no_mitm_proxy = ProxyServer::bind_with_options(
            ProxyConfig {
                listen_addr: "127.0.0.1:0".into(),
                upstream_url: "http://127.0.0.1:9".into(),
                ..ProxyConfig::default()
            },
            ProxyRuntimeOptions {
                ca: None,
                ru_egress: ru,
                ..ProxyRuntimeOptions::default()
            },
            daemon.client(),
        )?;
        let self_disabled = probe_connect(
            no_mitm_proxy.local_addr(),
            &no_mitm_proxy.local_addr().to_string(),
        )?;
        assert!(
            self_disabled.starts_with("HTTP/1.1 403 Forbidden")
                && self_disabled.contains("CONNECT disabled"),
            "MITM-disabled RU listener must return CONNECT disabled, got: {self_disabled}"
        );
        no_mitm_proxy.shutdown();
        daemon.shutdown();
        let _ = std::fs::remove_dir_all(&ca_dir);
        Ok(())
    }
}
