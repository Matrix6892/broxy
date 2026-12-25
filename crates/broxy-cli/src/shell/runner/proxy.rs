//! Live `broxy proxy` runner with optional `--session-scope` / `[proxy].session_scope` isolation.

use std::net::ToSocketAddrs;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use broxy_proxy::{IpcServer, ParsedUpstream, ProxyConfig, ProxyServer, write_contour_key_file};
use broxy_scanner::RehydratePolicy;

use super::super::{ca, endpoint::socket_path, io::Terminal};
use super::{load_config, session_daemon};
use crate::domain::args::ProxyArgs;
use crate::domain::config::scope_label;

pub(super) fn run(terminal: &mut dyn Terminal, args: ProxyArgs) -> Result<ExitCode, String> {
    let cfg = load_config(args.config_path.as_deref(), args.profile)?;
    let scope = cfg.proxy.resolve_session_scope(args.session_scope);
    let sock_path = socket_path(&cfg.proxy.ipc_socket, args.socket);
    let listen = args.listen.as_deref().unwrap_or(&cfg.proxy.listen);
    let upstream = args.upstream.as_deref().unwrap_or(&cfg.proxy.upstream);
    ParsedUpstream::parse(upstream).map_err(|err| err.to_string())?;
    listen
        .to_socket_addrs()
        .map_err(|err| format!("listen address: {err}"))?
        .next()
        .ok_or("listen address did not resolve")?;

    let scan_policy = cfg.modules.to_scan_policy();
    let (options, cert) = ca::options(&cfg).map_err(|err| err.to_string())?;
    let daemon = session_daemon(&cfg)?;
    let scoped_client = daemon.client().with_scope(scope.clone());
    let ipc = IpcServer::bind(sock_path, scoped_client.clone()).map_err(|err| err.to_string())?;
    let proxy = ProxyServer::bind_with_options(
        ProxyConfig {
            listen_addr: listen.into(),
            upstream_url: upstream.into(),
            max_body_bytes: cfg.proxy.max_body_bytes,
            response_rehydrate: RehydratePolicy::CleanOnly,
            scan_policy,
        },
        options,
        scoped_client,
    )
    .map_err(|err| err.to_string())?;
    let contour_key = proxy
        .contour_token()
        .map(|tok| write_contour_key_file(ipc.socket_path(), tok))
        .transpose()
        .map_err(|err| err.to_string())?;
    let announced = terminal.out_line(format_args!(
        "broxy proxy listening={} ipc={} ca={} mitm={} tool_guard={} profile={:?} scope={}",
        proxy.local_addr(),
        ipc.socket_path().display(),
        cert,
        cfg.modules.mitm_proxy.is_on(),
        cfg.modules.tool_guard.is_on(),
        cfg.profile,
        scope_label(&scope),
    ));
    if announced {
        while daemon.idle_ms().is_some() {
            thread::sleep(Duration::from_millis(250));
        }
    }
    if let Some(key_path) = contour_key
        && let Err(err) = std::fs::remove_file(&key_path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        terminal.err_line(format_args!(
            "broxy: failed to remove contour key file: {err}"
        ));
    }
    proxy.shutdown();
    ipc.shutdown();
    daemon.shutdown();
    Ok(ExitCode::SUCCESS)
}
