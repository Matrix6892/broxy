//! Each stream has its own UTF-8, terminal escape and redaction state.
use super::{Endpoint, io, Read};
use broxy_logzoom::domain::ansi::Ansi;
use broxy_scanner::{ScanPolicy, ScannerEngine, ScannerError, StreamScanner};
use broxy_vault::{MonotonicClock, RefHandle, RefKind, TaintLevel, Vault, VaultConfig, VaultError};
use broxy_proxy::IpcRequest;

pub(super) struct Filter {
    ansi: Ansi,
    scan: StreamScanner,
    vault: Vault,
    clock: MonotonicClock,
}

impl Filter {
    pub(super) fn new() -> io::Result<Self> {
        Ok(Self {
            ansi: Ansi::default(),
            scan: StreamScanner::new(),
            vault: Vault::new(VaultConfig::default()).map_err(io::Error::other)?,
            clock: MonotonicClock::new(),
        })
    }
    pub(super) fn filter(&mut self, ep: Option<&Endpoint>, chunk: Option<&str>) -> io::Result<String> {
        // Both pipes share immutable patterns only. Each stream owns its pending bytes and vault.
        static RULES: std::sync::LazyLock<Result<ScannerEngine, ScannerError>> =
            std::sync::LazyLock::new(ScannerEngine::new);
        let engine = RULES.as_ref().map_err(|e| io::Error::other(e.to_string()))?;
        let mut store = |kind, bytes: &[u8]| match ep {
            Some(endpoint) => deposit(endpoint, kind, bytes),
            None => self.vault.put(kind, bytes, self.clock.now_ms()),
        };
        let policy = ScanPolicy::default();
        match chunk {
            Some(text) => self.scan.push_bytes(self.ansi.push(text).as_bytes(), engine, &policy, &mut store),
            None => self.scan.flush(engine, &policy, &mut store),
        }.map_err(io::Error::other)
    }
}

fn deposit(ep: &Endpoint, kind: RefKind, bytes: &[u8]) -> Result<RefHandle, VaultError> {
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
        TaintLevel::Tainted => IpcRequest::Seal { tag: kind.tag().into(), value: text },
        TaintLevel::Clean => IpcRequest::Redact { text: format!("{prefix}{text}") },
    };
    let wire = ep.text(&req).map_err(|_| VaultError::Sealed)?;
    let wire = wire.strip_prefix(prefix).ok_or(VaultError::Sealed)?;
    let handle = RefHandle::parse(wire).map_err(|_| VaultError::Sealed)?;
    if handle.kind() != kind { return Err(VaultError::Sealed); }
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
