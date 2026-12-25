//! Stream filter adapter delegating JSON/secret redaction to `broxy_proxy::StreamRedactor`
//! and overflow daemon capture chunking to `CaptureChunk` / `CaptureLease`.
use super::{Endpoint, FailureReason, FilterFailure, Read, Stage, io, keepalive::CaptureLease};
use broxy_proxy::{
    IpcRequest, IpcResponse, JsonRecovery, OversizedJsonPolicy, ProxyError, StreamRedactor,
    shell::redaction::Surface,
};
use broxy_scanner::{ScanPolicy, ScannerEngine, ScannerError};
use broxy_vault::{MonotonicClock, RefHandle, RefKind, TaintLevel, Vault, VaultConfig, VaultError};

const DAEMON_CHUNK_TARGET_BYTES: usize = 128 * 1024;

pub(super) struct Filter {
    redactor: StreamRedactor,
    vault: Vault,
    clock: MonotonicClock,
}

impl Filter {
    pub(super) fn new(oversized: OversizedJsonPolicy, recovery: JsonRecovery) -> io::Result<Self> {
        Ok(Self {
            redactor: StreamRedactor::new(oversized, recovery),
            vault: Vault::new(VaultConfig::default()).map_err(io::Error::other)?,
            clock: MonotonicClock::new(),
        })
    }

    pub(super) const fn omitted_lines(&self) -> usize {
        self.redactor.omitted_lines()
    }

    pub(super) fn filter(&mut self, ep: Option<&Endpoint>, chunk: Option<&str>) -> io::Result<String> {
        let engine = scanner_engine()?;
        let policy = ScanPolicy::default();
        let mut ctx = (&mut self.vault, &self.clock, None::<FailureReason>);
        let result = self.redactor.push(
            chunk,
            engine,
            &policy,
            &mut ctx,
            &mut |(vault, clock, ipc_reason), kind, bytes| match ep {
                Some(endpoint) => deposit(endpoint, kind, bytes, ipc_reason),
                None => vault.put(kind, bytes, clock.now_ms()),
            },
            &mut |(vault, clock, ipc_reason), json| match ep {
                Some(endpoint) => endpoint
                    .text(&IpcRequest::Redact {
                        text: json.to_owned(),
                    })
                    .map_err(|err| {
                        *ipc_reason = Some(err.reason);
                        ProxyError::IpcProtocol(err.message)
                    }),
                None => Surface::Local.content(engine, &policy, vault, json, clock.now_ms()),
            },
        );
        let ipc_reason = ctx.2;
        result.map_err(|err| {
            let (stage, reason) = match (&err, ipc_reason) {
                (ProxyError::BodyTooLarge { .. }, _) => (Stage::JsonLimit, FailureReason::SizeLimit),
                (_, Some(reason)) => (Stage::Ipc, reason),
                (ProxyError::InvalidHttp(_), None) => (Stage::Redaction, FailureReason::MalformedJson),
                (ProxyError::ResidualPii | ProxyError::Scanner(_) | ProxyError::Vault(_), None) => {
                    (Stage::Redaction, FailureReason::RedactionError)
                }
                (
                    ProxyError::ActorClosed
                    | ProxyError::Io(_)
                    | ProxyError::IpcProtocol(_)
                    | ProxyError::InvalidUpstream(_)
                    | ProxyError::ServiceUnavailable(_),
                    None,
                ) => (Stage::Ipc, FailureReason::IpcError),
            };
            io::Error::other(FilterFailure::new(stage, reason, None))
        })
    }
}

#[derive(Default)]
pub(super) struct DaemonCapture {
    lease: Option<CaptureLease>,
    buf: String,
}

impl DaemonCapture {
    pub(super) fn push(&mut self, ep: &Endpoint, mut chunk: &str) -> io::Result<()> {
        while !chunk.is_empty() {
            let room = DAEMON_CHUNK_TARGET_BYTES.saturating_sub(self.buf.len());
            if room == 0 {
                self.send_buffered(ep)?;
                continue;
            }
            if chunk.len() <= room {
                self.buf.push_str(chunk);
                break;
            }
            let mut split = chunk.floor_char_boundary(room);
            if split == 0 {
                if !self.buf.is_empty() {
                    self.send_buffered(ep)?;
                    continue;
                }
                split = chunk.ceil_char_boundary(1);
            }
            let (head, tail) = chunk.split_at(split);
            self.buf.push_str(head);
            self.send_buffered(ep)?;
            chunk = tail;
        }
        if self.buf.len() >= DAEMON_CHUNK_TARGET_BYTES {
            self.send_buffered(ep)?;
        }
        Ok(())
    }

    pub(super) fn finish(mut self, ep: &Endpoint) -> io::Result<CaptureLease> {
        if !self.buf.is_empty() || self.lease.is_none() {
            self.send_buffered(ep)?;
        }
        self.lease.take().ok_or_else(|| {
            io::Error::other(FilterFailure::new(Stage::Ipc, FailureReason::IpcError, None))
        })
    }

    fn send_buffered(&mut self, ep: &Endpoint) -> io::Result<()> {
        let chunk = std::mem::take(&mut self.buf);
        let capture_id = self.lease.as_ref().and_then(CaptureLease::id).cloned();
        let opened_already = capture_id.is_some();
        let req = IpcRequest::CaptureChunk { capture_id, chunk };
        let reply = ep
            .request(&req)
            .map_err(|err| io::Error::other(FilterFailure::new(Stage::Ipc, err.reason, None)))?;
        match (opened_already, reply) {
            (false, IpcResponse::CaptureOpened { capture_id }) => {
                let target = ep.keepalive_target().ok_or_else(|| {
                    io::Error::other(FilterFailure::new(Stage::Ipc, FailureReason::IpcError, None))
                })?;
                self.lease = Some(CaptureLease::start(target, capture_id));
                Ok(())
            }
            (true, IpcResponse::Ok) => Ok(()),
            _ => Err(io::Error::other(FilterFailure::new(
                Stage::Ipc,
                FailureReason::IpcError,
                None,
            ))),
        }
    }
}

fn scanner_engine() -> io::Result<&'static ScannerEngine> {
    // Both pipes share immutable patterns only. Each stream owns its pending bytes and vault.
    static RULES: std::sync::LazyLock<Result<ScannerEngine, ScannerError>> =
        std::sync::LazyLock::new(ScannerEngine::new);
    RULES.as_ref().map_err(|e| io::Error::other(e.to_string()))
}

fn deposit(
    ep: &Endpoint,
    kind: RefKind,
    bytes: &[u8],
    ipc_reason: &mut Option<FailureReason>,
) -> Result<RefHandle, VaultError> {
    let text = std::str::from_utf8(bytes).map_err(|_| VaultError::Sealed)?.to_owned();
    // Username spans omit their trigger. Supply that context for daemon classification
    // without granting the client authority to deposit arbitrary clean values.
    let prefix = if kind != RefKind::Env {
        ""
    } else if text.contains(' ') {
        "\"/home/"
    } else {
        "/home/"
    };
    let req = match kind.taint() {
        TaintLevel::Tainted | TaintLevel::ScopedPii => {
            IpcRequest::Seal { tag: kind.tag().into(), value: text }
        }
        TaintLevel::Clean => IpcRequest::Redact { text: format!("{prefix}{text}") },
    };
    let wire = ep.text(&req).map_err(|err| {
        *ipc_reason = Some(err.reason);
        VaultError::Sealed
    })?;
    let wire = wire.strip_prefix(prefix).ok_or_else(|| {
        *ipc_reason = Some(FailureReason::IpcError);
        VaultError::Sealed
    })?;
    let handle = RefHandle::parse(wire).map_err(|_| {
        *ipc_reason = Some(FailureReason::IpcError);
        VaultError::Sealed
    })?;
    if handle.kind() != kind {
        *ipc_reason = Some(FailureReason::IpcError);
        return Err(VaultError::Sealed);
    }
    Ok(handle)
}

pub(super) fn read_utf8(mut reader: impl Read, mut consume: impl FnMut(&str) -> io::Result<()>) -> io::Result<Result<(), u64>> {
    let mut buf = [0u8; 16384];
    let mut offset = 0u64;
    let mut carry = 0usize;
    loop {
        let tail = buf
            .get_mut(carry..)
            .ok_or_else(|| io::Error::other("invalid UTF-8 carry length"))?;
        let read = match reader.read(tail) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if read == 0 {
            break;
        }
        let end = carry
            .checked_add(read)
            .ok_or_else(|| io::Error::other("read length overflow"))?;
        let chunk = buf
            .get(..end)
            .ok_or_else(|| io::Error::other("invalid read length"))?;
        let valid = match std::str::from_utf8(chunk) {
            Ok(whole) => whole,
            Err(e) if e.error_len().is_some() => {
                io::copy(&mut reader, &mut io::sink())?;
                return Ok(Err(
                    offset + u64::try_from(e.valid_up_to()).map_err(io::Error::other)?
                ));
            }
            Err(e) => {
                let prefix = chunk
                    .get(..e.valid_up_to())
                    .ok_or_else(|| io::Error::other("invalid UTF-8 prefix length"))?;
                std::str::from_utf8(prefix).map_err(io::Error::other)?
            }
        };
        let len = valid.len();
        consume(valid)?;
        offset += u64::try_from(len).map_err(io::Error::other)?;
        carry = end - len;
        buf.copy_within(len..end, 0);
    }
    if carry != 0 {
        return Ok(Err(offset));
    }
    Ok(Ok(()))
}
