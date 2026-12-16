//! Daemon IPC command handlers (`burn`, `stats`, `log slice`, `log grep`).

use super::super::{endpoint::Endpoint, io::Terminal};
use broxy_logzoom::SliceFormat;
use broxy_proxy::{IpcRequest, IpcResponse};
use std::{path::PathBuf, process::ExitCode};

pub(super) fn run_ipc(
    terminal: &mut dyn Terminal,
    socket: Option<PathBuf>,
    request: IpcRequest,
) -> Result<ExitCode, String> {
    let ep = Endpoint::open(socket)?;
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
    let ep = Endpoint::open(socket)?;
    let response = ep.request(&match format {
        SliceFormat::Raw => IpcRequest::LogSliceRaw { handle, start, end },
        SliceFormat::Numbered => IpcRequest::LogSlice { handle, start, end },
    })?;
    let unexpected = "unexpected IPC response for command";
    match format {
        SliceFormat::Numbered => {
            let IpcResponse::Text { text } = response else { return Err(unexpected.into()) };
            terminal.out(format_args!("{text}"));
        }
        SliceFormat::Raw => {
            let IpcResponse::Presented { text, notice } = response else { return Err(unexpected.into()) };
            terminal.out(format_args!("{text}"));
            if let Some(note) = notice { terminal.err_line(format_args!("broxy: {note}")); }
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
    let ep = Endpoint::open(socket)?;
    let request = IpcRequest::LogGrep {
        handle,
        pattern,
        max_matches,
    };
    let IpcResponse::GrepHits { hits } = ep.request(&request)? else {
        return Err("unexpected IPC response for command".into());
    };
    let agent = crate::shell::io::agent_mode();
    let mut hits = hits.into_iter().peekable();
    while let Some(hit) = hits.next() {
        match format {
            SliceFormat::Numbered => {
                let start = hit.line_number;
                let mut end = start;
                while agent && hits.next_if(|next| next.text == hit.text
                    && end.checked_add(1) == Some(next.line_number)).is_some()
                {
                    end += 1;
                }
                if end == start {
                    terminal.out_line(format_args!("{start}: {}", hit.text));
                } else {
                    terminal.out_line(format_args!("{start}..{end}: {}", hit.text));
                }
            }
            SliceFormat::Raw => {
                terminal.out_line(format_args!("{}", hit.text));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
