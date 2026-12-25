//! Each stream has its own UTF-8, terminal escape, JSON document and redaction state.
use super::{Endpoint, FilterFailure, RAW_DOCUMENT_LIMIT, Read, Stage, io};
use broxy_logzoom::domain::ansi::Ansi;
use broxy_proxy::{IpcRequest, shell::redaction::{Surface, JsonFrame, json_frame}};
use broxy_scanner::{
    ScanPolicy, ScannerEngine, ScannerError, StreamScanner, domain::stream::StreamMode,
};
use broxy_vault::{MonotonicClock, RefHandle, RefKind, TaintLevel, Vault, VaultConfig, VaultError};

pub(super) struct Filter {
    ansi: Ansi,
    scan: StreamScanner,
    vault: Vault,
    clock: MonotonicClock,
    pending: String,
    probe: usize,
    fail_oversized_json: bool,
}

impl Filter {
    pub(super) fn new(fail_oversized_json: bool) -> io::Result<Self> {
        Ok(Self {
            ansi: Ansi::default(),
            scan: StreamScanner::new(),
            vault: Vault::new(VaultConfig::default()).map_err(io::Error::other)?,
            clock: MonotonicClock::new(),
            pending: String::new(),
            probe: 0,
            fail_oversized_json,
        })
    }

    pub(super) fn filter(&mut self, ep: Option<&Endpoint>, chunk: Option<&str>) -> io::Result<String> {
        self.apply(ep, chunk).map_err(|error| {
            let stage = if error.kind() == io::ErrorKind::FileTooLarge {
                Stage::JsonLimit
            } else {
                Stage::Redaction
            };
            io::Error::other(FilterFailure(stage, error))
        })
    }

    fn apply(&mut self, ep: Option<&Endpoint>, chunk: Option<&str>) -> io::Result<String> {
        let mut out = String::new();
        if let Some(bytes) = chunk {
            self.pending.push_str(&self.ansi.push(bytes));
            // A byte at a time must not force a full reparse at every newline.
            if self.pending.len() < self.probe { return Ok(out); }
        }
        self.probe = 0;
        let buf = std::mem::take(&mut self.pending);
        let mut rest = buf.as_str();
        while !rest.is_empty() {
            match json_frame(rest, chunk.is_none()).map_err(io::Error::other)? {
                JsonFrame::Text => break,
                JsonFrame::Pending(start) => {
                    let (prefix, partial) = rest.split_at(start);
                    self.scan_into(ep, prefix, &mut out)?;
                    self.check_size(partial)?;
                    if partial.len() > RAW_DOCUMENT_LIMIT {
                        self.scan_into(ep, partial, &mut out)?;
                    } else {
                        self.probe = (partial.len() * 2).min(RAW_DOCUMENT_LIMIT + 1);
                        self.pending.push_str(partial);
                    }
                    rest = "";
                }
                JsonFrame::Complete(span) => {
                    let (prefix, tail) = rest.split_at(span.start);
                    let (json, suffix) = tail.split_at(span.len());
                    self.scan_into(ep, prefix, &mut out)?;
                    self.check_size(json)?;
                    self.document(ep, json, &mut out)?;
                    rest = suffix;
                }
            }
        }
        self.scan_into(ep, rest, &mut out)?;
        if chunk.is_none() {
            let mut store = make_store(ep, &mut self.vault, &self.clock);
            out.push_str(&self.scan.flush(scanner_engine()?, &ScanPolicy::default(), &mut store)
                .map_err(io::Error::other)?);
        }
        Ok(out)
    }

    fn check_size(&self, json: &str) -> io::Result<()> {
        if self.fail_oversized_json && json.len() > RAW_DOCUMENT_LIMIT {
            return Err(io::Error::new(io::ErrorKind::FileTooLarge, "raw JSON exceeds 1 MiB agent limit"));
        }
        Ok(())
    }

    fn document(&mut self, ep: Option<&Endpoint>, json: &str, out: &mut String) -> io::Result<()> {
        if self.scan.mode() != StreamMode::Normal { return self.scan_into(ep, json, out); }
        let redacted = match ep {
            Some(ep) => ep.text(&IpcRequest::Redact { text: json.to_owned() }).map_err(io::Error::other)?,
            None => Surface::Local
                .content(scanner_engine()?, &ScanPolicy::default(), &mut self.vault, json, self.clock.now_ms())
                .map_err(io::Error::other)?,
        };
        self.scan_into(ep, &redacted, out)
    }

    fn scan_into(&mut self, ep: Option<&Endpoint>, text: &str, out: &mut String) -> io::Result<()> {
        if text.is_empty() { return Ok(()); }
        let mut store = make_store(ep, &mut self.vault, &self.clock);
        out.push_str(&self.scan.push_bytes(text.as_bytes(), scanner_engine()?, &ScanPolicy::default(), &mut store)
            .map_err(io::Error::other)?);
        Ok(())
    }
}

fn scanner_engine() -> io::Result<&'static ScannerEngine> {
    // Both pipes share immutable patterns only. Each stream owns its pending bytes and vault.
    static RULES: std::sync::LazyLock<Result<ScannerEngine, ScannerError>> =
        std::sync::LazyLock::new(ScannerEngine::new);
    RULES.as_ref().map_err(|e| io::Error::other(e.to_string()))
}

fn make_store<'a>(
    ep: Option<&'a Endpoint>, vault: &'a mut Vault, clock: &'a MonotonicClock,
) -> impl FnMut(RefKind, &[u8]) -> Result<RefHandle, VaultError> + 'a {
    move |kind, bytes: &[u8]| match ep {
        Some(endpoint) => deposit(endpoint, kind, bytes),
        None => vault.put(kind, bytes, clock.now_ms()),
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
        TaintLevel::Tainted | TaintLevel::ScopedPii => {
            IpcRequest::Seal { tag: kind.tag().into(), value: text }
        }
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
