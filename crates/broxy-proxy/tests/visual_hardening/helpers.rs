use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use broxy_proxy::{
    ContourToggle, FreeTextGuardMode, ProxyConfig, ProxyRuntimeOptions, ProxyServer,
    RuEgressPolicy, RuGuardConfig, VisualAlias, VisualMediaKind, VisualRequest, VisualResponse,
    WireMicroTokens, encode_base64,
};

pub const RAW_PNG_A: &[u8] = b"\x89PNG\r\n\x1a\nRAW_CANARY_ALPHA_7707083893";
pub const RAW_PNG_B: &[u8] = b"\x89PNG\r\n\x1a\nRAW_CANARY_BETA_9901234561";
pub const CLEAN_PNG_A: &[u8] = b"\x89PNG\r\n\x1a\nCLEAN_MASKED_ALPHA";
pub const CLEAN_PNG_B: &[u8] = b"\x89PNG\r\n\x1a\nCLEAN_MASKED_BETA";
pub const RAW_JPG: &[u8] = b"\xFF\xD8\xFF\xE0RAW_CANARY_BLUR_JPEG";

pub fn spawn_mock_sidecar(
    sock: &Path,
    max_requests: usize,
) -> Result<thread::JoinHandle<()>, std::io::Error> {
    let listener = UnixListener::bind(sock)?;
    fs::set_permissions(sock, fs::Permissions::from_mode(0o600))?;
    Ok(thread::spawn(move || {
        for mut s in listener.incoming().take(max_requests).flatten() {
            let mut raw = Vec::new();
            if s.read_to_end(&mut raw).is_err() {
                break;
            }
            let Ok(req) = serde_json::from_slice::<VisualRequest>(&raw) else {
                break;
            };
            let reply = match req.media {
                VisualMediaKind::Png => {
                    let clean = if req.payload_b64 == encode_base64(RAW_PNG_B) {
                        CLEAN_PNG_B
                    } else {
                        CLEAN_PNG_A
                    };
                    VisualResponse::sanitized(
                        req.request_id,
                        VisualMediaKind::Png,
                        clean,
                        vec![
                            VisualAlias {
                                placeholder: "[V0123456789abcdef_1]".into(),
                                original: "ООО \"Альфа-Визуал\"".into(),
                                kind: Some("org".into()),
                            },
                            VisualAlias {
                                placeholder: "[V0123456789abcdef_10]".into(),
                                original: "ИНН 7707083893".into(),
                                kind: Some("org".into()),
                            },
                        ],
                    )
                }
                VisualMediaKind::Jpeg | VisualMediaKind::Pdf => {
                    VisualResponse::fail_closed(req.request_id, "unsupported_in_mock")
                }
            };
            if let Ok(wire) = serde_json::to_string(&reply)
                && s.write_all(wire.as_bytes()).is_ok()
            {
                drop(s.write_all(b"\n"));
            }
        }
    }))
}

pub fn start_proxy(
    upstream_addr: SocketAddr,
    visual_socket: PathBuf,
    clinical_mode: ContourToggle,
    free_text: FreeTextGuardMode,
    session: broxy_proxy::SessionClient,
) -> Result<ProxyServer, broxy_proxy::ProxyError> {
    ProxyServer::bind_with_options(
        ProxyConfig {
            listen_addr: "127.0.0.1:0".into(),
            upstream_url: format!("http://{upstream_addr}"),
            ..ProxyConfig::default()
        },
        ProxyRuntimeOptions {
            ru_egress: RuEgressPolicy::RuDeidentifiedCloud,
            wire_micro_tokens: WireMicroTokens::On,
            ru_guard: RuGuardConfig {
                enabled: ContourToggle::On,
                free_text,
                clinical_mode,
                wire_micro_tokens: ContourToggle::On,
                visual_socket: Some(visual_socket),
                visual_timeout_ms: 5_000,
                ..RuGuardConfig::default()
            },
            ..Default::default()
        },
        session,
    )
}

pub fn post_json(addr: SocketAddr, body: &str) -> std::io::Result<String> {
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    let wire = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(wire.as_bytes())?;
    s.flush()?;
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out)?;
    Ok(String::from_utf8_lossy(&out).to_string())
}

pub fn write_http_reply(c: &mut TcpStream, content_type: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    drop(c.write_all(resp.as_bytes()));
}
