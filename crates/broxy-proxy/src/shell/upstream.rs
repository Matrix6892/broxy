//! Upstream transport supporting plain TCP (`http://`) and pure-Rust TLS (`https://` via rustls).

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::domain::error::ProxyError;
use crate::domain::http::{ParsedUpstream, Scheme};

/// Connected upstream byte stream (plain TCP or rustls TLS).
pub enum UpstreamStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl UpstreamStream {
    /// Connects to `upstream` using TCP (and rustls TLS if `https://`).
    pub fn connect(upstream: &ParsedUpstream, tls_cfg: &Arc<ClientConfig>) -> Result<Self, ProxyError> {
        let tcp = if let Ok(ip) = upstream.host.parse::<IpAddr>() {
            TcpStream::connect(SocketAddr::new(ip, upstream.port))
        } else {
            TcpStream::connect((upstream.host.as_str(), upstream.port))
        }
        .map_err(|err| {
            ProxyError::Io(format!(
                "connect {}:{}: {err}",
                upstream.host, upstream.port
            ))
        })?;
        Self::from_tcp(upstream, tls_cfg, tcp)
    }

    pub(crate) fn from_tcp(
        upstream: &ParsedUpstream,
        tls_cfg: &Arc<ClientConfig>,
        tcp: TcpStream,
    ) -> Result<Self, ProxyError> {
        let _nd = tcp.set_nodelay(true);
        let _rt = tcp.set_read_timeout(Some(Duration::from_secs(120)));
        let _wt = tcp.set_write_timeout(Some(Duration::from_secs(30)));

        match upstream.scheme {
            Scheme::Http => Ok(Self::Plain(tcp)),
            Scheme::Https => {
                let server_name = ServerName::try_from(upstream.host.clone()).map_err(|err| {
                    ProxyError::InvalidUpstream(format!("TLS server name `{}`: {err}", upstream.host))
                })?;
                let conn = ClientConnection::new(Arc::clone(tls_cfg), server_name)
                    .map_err(|err| ProxyError::Io(format!("TLS init: {err}")))?;
                Ok(Self::Tls(Box::new(StreamOwned::new(conn, tcp))))
            }
        }
    }
}

impl Read for UpstreamStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for UpstreamStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

/// Builds a shared `rustls::ClientConfig` backed by bundled Mozilla WebPKI root certificates.
#[must_use]
pub fn build_tls_client_config() -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(cfg)
}
