use broxy_ops::AntiSpinConfig;
use broxy_proxy::{
    ContourToggle, FreeTextGuardMode, IpcRequest, IpcResponse, ProxyConfig, ProxyRuntimeOptions,
    ProxyServer, RuGuardConfig, SessionClient, SessionDaemon, SessionId, SessionScope,
};
use broxy_scanner::ScanPolicy;
use broxy_vault::VaultConfig;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub struct Harness {
    daemon: SessionDaemon,
    upstream: SocketAddr,
    received: Arc<AtomicUsize>,
    worker: Option<JoinHandle<std::io::Result<()>>>,
}

impl Harness {
    pub fn new(cfg: VaultConfig) -> Result<Self> {
        Self::observed(cfg, |_, _| {})
    }

    pub fn observed(cfg: VaultConfig, inspect: fn(&str, &[u8])) -> Result<Self> {
        let daemon = SessionDaemon::spawn(cfg, ScanPolicy::default(), AntiSpinConfig::default())?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let upstream = listener.local_addr()?;
        let received = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&received);
        let worker = thread::spawn(move || serve(listener, &count, inspect));
        Ok(Self {
            daemon,
            upstream,
            received,
            worker: Some(worker),
        })
    }

    pub fn bind(&self, id: &str) -> Result<Scope> {
        self.guarded(
            id,
            RuGuardConfig {
                enabled: ContourToggle::On,
                free_text: FreeTextGuardMode::AllowAfterGate1Ack,
                ..Default::default()
            },
        )
    }

    pub fn guarded(&self, id: &str, ru_guard: RuGuardConfig) -> Result<Scope> {
        self.with_egress(id, ru_guard, Default::default())
    }

    pub fn with_egress(
        &self,
        id: &str,
        ru_guard: RuGuardConfig,
        ru_egress: broxy_proxy::RuEgressPolicy,
    ) -> Result<Scope> {
        let session = self
            .daemon
            .client()
            .with_scope(SessionScope::Scoped(SessionId::parse(id)?));
        let proxy = ProxyServer::bind_with_options(
            ProxyConfig {
                listen_addr: "127.0.0.1:0".into(),
                upstream_url: format!("http://{}", self.upstream),
                ..Default::default()
            },
            ProxyRuntimeOptions {
                ru_egress,
                ru_guard,
                ..Default::default()
            },
            session.clone(),
        )?;
        Ok(Scope { proxy, session })
    }

    pub fn count(&self) -> usize {
        self.received.load(Ordering::SeqCst)
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        drop(TcpStream::connect(self.upstream));
        if let Some(worker) = self.worker.take() {
            let _joined = worker.join();
        }
    }
}

fn serve(
    listener: TcpListener,
    received: &AtomicUsize,
    inspect: fn(&str, &[u8]),
) -> std::io::Result<()> {
    for stream in listener.incoming() {
        let mut stream = stream?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut reader = BufReader::new(&stream);
        let mut length = None;
        let mut media = String::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 {
                return Ok(());
            }
            if line == "\r\n" {
                break;
            }
            if let Some((key, value)) = line.split_once(':')
                && key.eq_ignore_ascii_case("content-length")
            {
                length = value.trim().parse::<usize>().ok();
            } else if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-type")
            {
                media = value.trim().to_owned();
            }
        }
        let n = length.ok_or(std::io::ErrorKind::InvalidData)?;
        let mut body = vec![0; n];
        reader.read_exact(&mut body)?;
        inspect(&media, &body);
        received.fetch_add(1, Ordering::SeqCst);
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")?;
    }
    Ok(())
}

pub struct Scope {
    proxy: ProxyServer,
    pub session: SessionClient,
}

impl Scope {
    pub fn burn(&self) -> Result {
        assert!(matches!(
            self.session.handle_ipc(IpcRequest::Burn)?,
            IpcResponse::Burned { .. }
        ));
        Ok(())
    }

    pub fn chat(&self, messages: &[serde_json::Value]) -> Result<bool> {
        self.post(
            "application/json",
            &serde_json::json!({"messages": messages}).to_string(),
        )
    }

    /// Only a 403 with the exact linkage marker counts as a stop.
    pub fn post(&self, media: &str, body: &str) -> Result<bool> {
        self.post_bytes(media, body.as_bytes())
    }

    pub fn post_bytes(&self, media: &str, body: &[u8]) -> Result<bool> {
        let mut stream = TcpStream::connect(self.proxy.local_addr())?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        write!(
            stream,
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Type: {media}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )?;
        stream.write_all(body)?;
        let mut reply = String::new();
        stream.read_to_string(&mut reply)?;
        let (head, body) = reply
            .split_once("\r\n\r\n")
            .ok_or("incomplete HTTP response")?;
        match head.lines().next() {
            Some("HTTP/1.1 200 OK") => Ok(false),
            Some("HTTP/1.1 403 Forbidden") if body == "[BLOCKED_SESSION_RISK]" => Ok(true),
            status => Err(format!("unexpected status {status:?}").into()),
        }
    }
}
