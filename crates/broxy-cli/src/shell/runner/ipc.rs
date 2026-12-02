//! Daemon IPC command handlers (`burn`, `stats`, `log slice`, `log grep`).

use super::super::{endpoint::Endpoint, io::Terminal};
use broxy_logzoom::{SliceFormat, parse_numbered_slice};
use broxy_proxy::{IpcRequest, IpcResponse};
use std::{path::PathBuf, process::ExitCode};

pub(super) fn run_ipc(
    terminal: &mut dyn Terminal,
    socket: Option<PathBuf>,
    request: IpcRequest,
) -> Result<ExitCode, String> {
    let ep = Endpoint::open("", socket)?;
    match (&request, ep.request(&request)?) {
        (
            IpcRequest::Burn,
            IpcResponse::Burned {
                vault_entries,
                log_entries,
            },
        ) => {
            terminal.out_line(format_args!(
                "BURNED vault_entries={vault_entries} log_entries={log_entries}"
            ));
        }
        (
            IpcRequest::Stats,
            IpcResponse::Stats {
                live_entries,
                tainted_entries,
                mlocked_entries,
                burned_total,
                logs_stored,
            },
        ) => {
            terminal.out_line(format_args!(
                "live={live_entries} tainted={tainted_entries} mlocked={mlocked_entries} burned={burned_total} logs={logs_stored}"
            ));
        }
        _ => return Err("unexpected IPC response for command".into()),
    }
    Ok(ExitCode::SUCCESS)
}

pub(super) fn run_log_slice(
    terminal: &mut dyn Terminal,
    socket: Option<PathBuf>,
    handle: String,
    start: usize,
    end: usize,
    format: SliceFormat,
) -> Result<ExitCode, String> {
    let ep = Endpoint::open("", socket)?;
    let request = IpcRequest::LogSlice { handle, start, end };
    let IpcResponse::Text { text } = ep.request(&request)? else {
        return Err("unexpected IPC response for command".into());
    };
    match format {
        SliceFormat::Numbered => {
            terminal.out(format_args!("{text}"));
        }
        SliceFormat::Raw => {
            let raw = parse_numbered_slice(&text, start).map_err(|e| e.to_string())?;
            terminal.out(format_args!("{}", raw.text));
            if let Some(notice) = raw.truncation_notice {
                terminal.err_line(format_args!("broxy: {notice}"));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(super) fn run_log_grep(
    terminal: &mut dyn Terminal,
    socket: Option<PathBuf>,
    handle: String,
    pattern: String,
    max_matches: usize,
    format: SliceFormat,
) -> Result<ExitCode, String> {
    let ep = Endpoint::open("", socket)?;
    let request = IpcRequest::LogGrep {
        handle,
        pattern,
        max_matches,
    };
    let IpcResponse::GrepHits { hits } = ep.request(&request)? else {
        return Err("unexpected IPC response for command".into());
    };
    for hit in hits {
        match format {
            SliceFormat::Numbered => {
                terminal.out_line(format_args!("{}: {}", hit.line_number, hit.text));
            }
            SliceFormat::Raw => {
                terminal.out_line(format_args!("{}", hit.text));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
