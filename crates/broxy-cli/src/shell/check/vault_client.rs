//! Daemon vault-check client supporting both direct session endpoints and
//! narrow `check-only` tokens (`BROXY_CHECK_TOKEN` / `BROXY_CHECK_SOCKET`) inside Git hooks.

use super::super::endpoint::Endpoint;
use broxy_proxy::{IpcRequest, IpcResponse, send_check_token_request};
use broxy_scanner::{CheckFinding, CheckReport, FindingKind, ParsedDiff};
use broxy_vault::Zeroizing;
use std::path::PathBuf;

pub(super) const VAULT_BATCH_BYTES: usize = 1_500_000;

/// Read-only query interface for anti-oracle daemon vault leak checks.
pub(super) trait VaultQuery {
    fn query_lines(&self, text: String) -> Result<Vec<usize>, String>;
}

/// Authenticated channel for anti-oracle vault leak checks.
pub(super) enum VaultChannel {
    Session(Endpoint),
    CheckToken {
        socket: PathBuf,
        token: Zeroizing<String>,
    },
}

impl VaultChannel {
    /// Connects via explicit socket, `BROXY_CHECK_TOKEN` (from `broxy run`), or active workspace session.
    pub(super) fn connect(explicit_socket: Option<PathBuf>) -> Result<Option<Self>, String> {
        if let Some(token_channel) = from_check_token_env(explicit_socket.as_deref())? {
            return Ok(Some(token_channel));
        }
        if let Some(explicit) = explicit_socket {
            return Ok(Some(Self::Session(Endpoint::open(Some(explicit))?)));
        }
        match Endpoint::open(None) {
            Ok(ep) if ep.online().unwrap_or(false) => Ok(Some(Self::Session(ep))),
            Ok(_) | Err(_) => Ok(None),
        }
    }
}

impl VaultQuery for Endpoint {
    fn query_lines(&self, text: String) -> Result<Vec<usize>, String> {
        if text.is_empty() {
            return Ok(Vec::new());
        }
        decode_vault_reply(self.request(&IpcRequest::CheckVaultLeaks { text })?)
    }
}

impl VaultQuery for VaultChannel {
    fn query_lines(&self, text: String) -> Result<Vec<usize>, String> {
        if text.is_empty() {
            return Ok(Vec::new());
        }
        let reply = match self {
            Self::Session(ep) => ep.request(&IpcRequest::CheckVaultLeaks { text })?,
            Self::CheckToken { socket, token } => {
                send_check_token_request(socket, token, text).map_err(|e| e.to_string())?
            }
        };
        decode_vault_reply(reply)
    }
}

fn decode_vault_reply(reply: IpcResponse) -> Result<Vec<usize>, String> {
    match reply {
        IpcResponse::VaultLeaks { lines } => Ok(lines),
        IpcResponse::Error { message } => Err(message),
        IpcResponse::Ok
        | IpcResponse::Text { .. }
        | IpcResponse::Presented { .. }
        | IpcResponse::Burned { .. }
        | IpcResponse::Stats { .. }
        | IpcResponse::LogDigest { .. }
        | IpcResponse::GrepHits { .. }
        | IpcResponse::SpinOutcome { .. }
        | IpcResponse::CheckToken { .. } => {
            Err("unexpected daemon response for vault leak check".into())
        }
    }
}

fn from_check_token_env(explicit_socket: Option<&std::path::Path>) -> Result<Option<VaultChannel>, String> {
    if std::env::var_os("BROXY_SESSION_ID").is_some()
        || std::env::var_os("BROXY_SESSION_FILE").is_some()
    {
        return Ok(None);
    }
    let Some(raw_token) = std::env::var_os("BROXY_CHECK_TOKEN") else {
        return Ok(None);
    };
    let token = Zeroizing::new(
        raw_token
            .into_string()
            .map_err(|_| "BROXY_CHECK_TOKEN must be UTF-8".to_owned())?,
    );
    let socket = explicit_socket
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("BROXY_CHECK_SOCKET").map(PathBuf::from))
        .ok_or_else(|| "BROXY_CHECK_TOKEN requires --socket or BROXY_CHECK_SOCKET".to_owned())?;
    Ok(Some(VaultChannel::CheckToken { socket, token }))
}

/// Queries `vault` in bounded line-aligned chunks and records `FindingKind::VaultSecret`.
pub(super) fn append_plain_vault_findings(
    vault: &dyn VaultQuery,
    text: &str,
    path: Option<&str>,
    report: &mut CheckReport,
) -> Result<(), String> {
    let mut chunk = String::new();
    let mut chunk_start_line = 1usize;
    let mut current_line = 1usize;
    for line in text.split_inclusive('\n') {
        if !chunk.is_empty() && chunk.len() + line.len() > VAULT_BATCH_BYTES {
            for hit in vault.query_lines(std::mem::take(&mut chunk))? {
                report.findings.push(CheckFinding {
                    path: path.map(str::to_owned),
                    line: chunk_start_line + hit.saturating_sub(1),
                    kind: FindingKind::VaultSecret,
                });
            }
            chunk_start_line = current_line;
        }
        if line.len() <= VAULT_BATCH_BYTES {
            chunk.push_str(line);
        }
        current_line = current_line.saturating_add(1);
    }
    if !chunk.is_empty() {
        for hit in vault.query_lines(chunk)? {
            report.findings.push(CheckFinding {
                path: path.map(str::to_owned),
                line: chunk_start_line + hit.saturating_sub(1),
                kind: FindingKind::VaultSecret,
            });
        }
    }
    Ok(())
}

struct HunkSpan {
    hunk_index: usize,
    start_line: usize,
    line_count: usize,
}

/// Batches diff hunks into minimal IPC calls and maps hits strictly onto added (`+`) lines.
pub(super) fn append_diff_vault_findings(
    vault: &dyn VaultQuery,
    parsed: &ParsedDiff,
    report: &mut CheckReport,
) -> Result<(), String> {
    let mut batch = String::new();
    let mut map: Vec<HunkSpan> = Vec::new();
    let mut next_line = 1usize;

    let flush = |batch: &mut String,
                 map: &mut Vec<HunkSpan>,
                 next_line: &mut usize,
                 report: &mut CheckReport|
     -> Result<(), String> {
        if batch.is_empty() {
            return Ok(());
        }
        for hit_line in vault.query_lines(std::mem::take(batch))? {
            if let Some(entry) = map
                .iter()
                .find(|m| hit_line >= m.start_line && hit_line < m.start_line + m.line_count)
                && let Some(hunk) = parsed.hunks.get(entry.hunk_index)
                && let Some(file_line) =
                    hunk.added_line_for_hunk_line(hit_line - entry.start_line + 1)
            {
                report.findings.push(CheckFinding {
                    path: Some(hunk.path.clone()),
                    line: file_line,
                    kind: FindingKind::VaultSecret,
                });
            }
        }
        map.clear();
        *next_line = 1;
        Ok(())
    };

    for (hunk_index, hunk) in parsed.hunks.iter().enumerate() {
        let extra = usize::from(!hunk.post_text.ends_with('\n'));
        if hunk.post_text.len() + extra > VAULT_BATCH_BYTES {
            continue;
        }
        if !batch.is_empty() && batch.len() + hunk.post_text.len() + extra > VAULT_BATCH_BYTES {
            flush(&mut batch, &mut map, &mut next_line, report)?;
        }
        let line_count = hunk.post_text.split_inclusive('\n').count().max(1);
        batch.push_str(&hunk.post_text);
        if extra == 1 {
            batch.push('\n');
        }
        map.push(HunkSpan {
            hunk_index,
            start_line: next_line,
            line_count,
        });
        next_line = next_line.saturating_add(line_count);
    }
    flush(&mut batch, &mut map, &mut next_line, report)
}
