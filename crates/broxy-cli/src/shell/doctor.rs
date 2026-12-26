//! Read-only checks. Kernel rules require sufficient permission to inspect.
use super::io::Terminal;
use super::{Outcome, ca, runner};
use broxy_proxy::{
    CA_CERT_FILENAME, IpcRequest, IpcResponse, send_ipc_capabilities, send_ipc_request,
};
use broxy_vault::{MlockPolicy, MlockedBuffer};
use std::{
    env, fs,
    net::{SocketAddr, TcpStream},
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

fn connect_enabled(listen: SocketAddr) -> bool {
    use std::io::{Read, Write};
    if !listen.ip().is_loopback() {
        return false;
    }
    let timeout = Duration::from_millis(400);
    let probe = || -> std::io::Result<bool> {
        let mut tcp = TcpStream::connect_timeout(&listen, timeout)?;
        tcp.set_read_timeout(Some(timeout))?;
        tcp.set_write_timeout(Some(timeout))?;
        // Self-connect is rejected before dialing; under 152-FZ compliance, unwatched
        // loopback CONNECT fails closed after verifying a configured MITM CA. A disabled
        // CONNECT returns "CONNECT disabled", distinguishing a configured MITM listener.
        write!(tcp, "CONNECT {listen} HTTP/1.1\r\nHost: {listen}\r\n\r\n")?;
        let mut reply = String::new();
        tcp.take(4096).read_to_string(&mut reply)?;
        Ok(reply.starts_with("HTTP/1.1 403")
            && (reply.contains("CONNECT destination unavailable")
                || reply.contains(
                    "uninspected HTTPS CONNECT passthrough forbidden under 152-FZ compliance",
                )))
    };
    matches!(probe(), Ok(true))
}
fn executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
}
fn system_policy() -> bool {
    let path = Path::new("/etc/broxy/broxy.toml");
    path.ancestors().all(|p| {
        fs::symlink_metadata(p)
            .is_ok_and(|m| !m.is_symlink() && m.uid() == 0 && m.mode() & 0o022 == 0)
    })
}
fn sanitized_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    super::guarded::sanitize_child_env(&mut cmd);
    cmd
}
fn verify_ca(cert: &Path, bundle: &Path) -> bool {
    let mut verify = sanitized_command("openssl");
    verify
        .args(["verify", "-check_ss_sig", "-CAfile"])
        .arg(bundle);
    #[cfg(target_os = "linux")]
    verify.args(["-no-CApath", "-no-CAstore"]);
    // Darwin ships LibreSSL. Isolate the hash directory without OpenSSL 3's -no-CAstore.
    verify
        .arg(cert)
        .env_remove("SSL_CERT_FILE")
        .env("SSL_CERT_DIR", "/dev/null")
        .output()
        .is_ok_and(|o| o.status.success())
}
enum Egress {
    #[cfg(target_os = "linux")]
    Active,
    #[cfg(target_os = "linux")]
    Absent,
    #[cfg(target_os = "linux")]
    Unknown,
    #[cfg(not(target_os = "linux"))]
    Unavailable,
}
impl Egress {
    #[cfg(target_os = "linux")]
    fn probe() -> Self {
        let Ok(tables) = sanitized_command("nft").args(["list", "tables"]).output() else {
            return Self::Unknown;
        };
        if !tables.status.success() {
            return Self::Unknown;
        }
        if !String::from_utf8_lossy(&tables.stdout)
            .lines()
            .any(|l| l == "table inet broxy_egress")
        {
            return Self::Absent;
        }
        let Ok(result) = sanitized_command("nft")
            .args(["-n", "-y", "list", "table", "inet", "broxy_egress"])
            .output()
        else {
            return Self::Unknown;
        };
        let Ok(user) = sanitized_command("id").args(["-u", "broxy"]).output() else {
            return Self::Unknown;
        };
        if !result.status.success() || !user.status.success() {
            return Self::Unknown;
        }
        let uid = String::from_utf8_lossy(&user.stdout);
        let actual = String::from_utf8_lossy(&result.stdout);
        let expected = crate::domain::hardening::RULES.replace("\"broxy\"", uid.trim());
        if expected.split_whitespace().eq(actual.split_whitespace()) {
            Self::Active
        } else {
            Self::Unknown
        }
    }
    #[cfg(not(target_os = "linux"))]
    const fn probe() -> Self {
        Self::Unavailable
    }

    fn verified(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            matches!(self, Self::Active)
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    fn label(&self) -> &'static str {
        match self {
            #[cfg(target_os = "linux")]
            Self::Active => "verified configured IPv4/IPv6 web-port rules",
            #[cfg(target_os = "linux")]
            Self::Absent => "Broxy table absent; direct web egress unrestricted by Broxy",
            #[cfg(target_os = "linux")]
            Self::Unknown => "unverified (missing permission/tool or different rules)",
            #[cfg(not(target_os = "linux"))]
            Self::Unavailable => "n/a (non-Linux)",
        }
    }
}
fn policy_summary(terminal: &mut dyn Terminal) {
    let system = Path::new("/etc/broxy/broxy.toml");
    let path = if system.exists() {
        Some(system.to_owned())
    } else {
        runner::user_config_policy_path()
    };
    if let Some(p) = path
        && let Ok(meta) = fs::metadata(&p)
    {
        let writable = sanitized_command("/usr/bin/test")
            .arg("-w")
            .arg(&p)
            .status()
            .is_ok_and(|s| s.success());
        terminal.out_line(format_args!(
            "Baseline {} uid={} mode={:04o} writable_by_caller={writable}",
            p.display(),
            meta.uid(),
            meta.mode() & 0o777
        ));
    } else {
        terminal.out_line(format_args!(
            "No installed policy baseline visible to caller"
        ));
    }
}
pub fn run(
    terminal: &mut dyn Terminal,
    config: Option<&Path>,
    override_socket: Option<PathBuf>,
) -> Outcome {
    let cfg = runner::load_config(config, None)
        .map_err(|err| super::doctor_ru::sanitize_config_load_error(&err))?;
    let listen = cfg.proxy.listen.parse::<SocketAddr>()?;
    let path = env::var_os("PATH").and_then(|v| {
        env::split_paths(&v)
            .map(|d| d.join("broxy"))
            .find(|p| executable(p))
    });
    let local = env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/bin/broxy"));
    terminal.out_line(format_args!(
        "PATH executable={} ~/.local/bin/broxy={}",
        path.as_deref()
            .map_or_else(|| "missing".into(), |p| p.display().to_string()),
        local.as_deref().is_some_and(executable)
    ));
    if override_socket.is_none() && cfg.proxy.ipc_socket.is_empty()
        && matches!(broxy_proxy::SessionBinding::from_env()?, broxy_proxy::SessionBinding::Legacy)
        && let Some(ws) = super::session::Workspace::automatic()?
    {
        let status = match ws.lease(super::session::Access::Read) {
            Ok(Some(_)) => "active",
            Ok(None) => "on demand",
            Err(_) => "unavailable",
        };
        terminal.out_line(format_args!("Workspace session {status} (local IPC only)"));
    }
    let sock = super::endpoint::socket_path(&cfg.proxy.ipc_socket, override_socket);
    let mode = fs::symlink_metadata(&sock)
        .ok()
        .filter(|m| m.file_type().is_socket())
        .map(|m| m.mode() & 0o777);
    let ipc = matches!(
        send_ipc_request(&sock, &IpcRequest::Stats),
        Ok(IpcResponse::Stats { .. })
    );
    let compatible = capabilities(terminal, &sock, ipc);
    let tcp = connect_enabled(listen);
    terminal.out_line(format_args!(
        "Daemon IPC {} stats={} mode={} | configured loopback listener {} CONNECT_enabled={tcp}",
        sock.display(),
        ipc,
        mode.map_or_else(|| "unknown".into(), |m| format!("{m:04o}")),
        listen
    ));
    policy_summary(terminal);
    let locked = system_policy();
    let dir = ca::directory(Some(Path::new(&cfg.proxy.mitm.ca_dir)))?;
    let cert = dir.join(CA_CERT_FILENAME);
    let key_mode = fs::symlink_metadata(dir.join("root-key.pem"))
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.mode() & 0o777);
    let valid = cert.is_file() && verify_ca(&cert, &cert);
    let trust = super::install::BUNDLES
        .iter()
        .any(|p| Path::new(p).is_file() && verify_ca(&cert, Path::new(p)));
    terminal.out_line(format_args!(
        "CA {} valid={} key_mode={} system_trust={trust}",
        cert.display(),
        valid,
        key_mode.map_or_else(|| "unverified".into(), |m| format!("{m:04o}"))
    ));
    let line = locked_memory_limit()?;
    let mlock = MlockedBuffer::try_new(b"fixture", MlockPolicy::Strict).is_ok();
    terminal.out_line(format_args!("{line} | current process mlock={mlock}"));
    let egress = Egress::probe();
    terminal.out_line(format_args!(
        "Policy root-locked={} | nftables {}",
        locked,
        egress.label()
    ));
    let ru_verdict = super::doctor_ru::report(terminal, &cfg, config);
    git_hooks_status(terminal);
    let configured = compatible
        && ipc
        && mode == Some(0o600)
        && tcp
        && valid
        && key_mode == Some(0o600)
        && cfg.modules.mitm_proxy.is_on();
    let level = if configured && trust && locked && egress.verified() {
        "Level 3"
    } else if configured {
        "Level 2"
    } else {
        "Level 1"
    };
    terminal.out_line(format_args!(
        "{level} (evidence from current process): {}",
        if configured {
            "live daemon, private IPC, CA and watched-host MITM configured; individual client trust and routing depend on the client"
        } else {
            "local CLI protections available; active HTTPS protection unverified"
        }
    ));
    #[cfg(target_os = "linux")]
    terminal.out_line(format_args!(
        "sudo broxy install --hardened adds a root-owned baseline, system trust and host-wide direct TCP 80/443 and UDP 443 restrictions. Other ports and DNS remain available."
    ));
    ru_verdict.into_outcome()
}

#[cfg(target_os = "linux")]
fn locked_memory_limit() -> Outcome<String> {
    let limits = fs::read_to_string("/proc/self/limits")?;
    Ok(limits
        .lines()
        .find(|l| l.starts_with("Max locked memory"))
        .ok_or("missing RLIMIT_MEMLOCK")?
        .into())
}

#[cfg(not(target_os = "linux"))]
fn locked_memory_limit() -> Outcome<String> {
    Ok("RLIMIT_MEMLOCK n/a (non-Linux)".into())
}

fn capabilities(terminal: &mut dyn Terminal, socket: &Path, live: bool) -> bool {
    let cli = env!("CARGO_PKG_VERSION");
    let protocol = runner::PROTOCOL;
    match send_ipc_capabilities(socket) {
        Ok(caps) => {
            let log_view = caps.supports_log_view();
            let compatible = caps.protocol_version == protocol
                && caps.server_version == cli
                && caps.supports_reports()
                && log_view
                && caps.session_isolation
                && caps.mitm_supported
                && caps.tool_guard_supported;
            let verdict = if compatible {
                "compatible"
            } else {
                "stale/incompatible daemon; restart the matching build"
            };
            let vault_check = caps.capabilities.iter().any(|c| c == "vault_check.v1");
            terminal.out_line(format_args!("CLI {cli} proto={protocol} | daemon {} proto={} mitm={} tool_guard={} sessions={} cmd_ingest={} vault_check={vault_check} log_view={log_view} | {verdict}",
                caps.server_version, caps.protocol_version, caps.mitm_supported, caps.tool_guard_supported, caps.session_isolation, caps.command_ingest_supported));
            compatible
        }
        Err(_) => {
            let state = if live {
                "stale/incompatible daemon (no capability handshake, including v0.1); restart the matching build"
            } else {
                "daemon capabilities unavailable"
            };
            terminal.out_line(format_args!("CLI {cli} proto={protocol} | {state}"));
            false
        }
    }
}

fn git_hooks_status(terminal: &mut dyn Terminal) {
    let Some(hooks_dir) = super::check::git_ops::effective_hooks_dir(None) else {
        return;
    };
    let status = |name: &str| {
        if super::check::git_ops::has_broxy_hook(&hooks_dir, name) {
            "detected"
        } else {
            "missing"
        }
    };
    terminal.out_line(format_args!(
        "Git hooks ({}): pre-commit={} commit-msg={}",
        hooks_dir.display(),
        status("pre-commit"),
        status("commit-msg"),
    ));
}
