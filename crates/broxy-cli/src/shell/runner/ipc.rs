//! Daemon IPC command handlers (`burn`, `stats`, `log slice`, `log grep`, `log facts`, `log triage`).

use super::super::{efficiency::fail, endpoint::Endpoint, io::Terminal};
use crate::domain::{
    args::LogFactsArgs,
    efficiency::{FailureReason, Stage},
};
use broxy_logzoom::{RawSlice, SliceFormat, facts_from_view_page};
use broxy_proxy::{IpcRequest, IpcResponse};
use std::{path::PathBuf, process::ExitCode};

pub(super) fn run_ipc(
    terminal: &mut dyn Terminal,
    socket: Option<PathBuf>,
    request: IpcRequest,
) -> Result<ExitCode, String> {
    let ep = Endpoint::open(socket).map_err(|err| {
        fail(terminal, Stage::Ipc, err.reason);
        err.message
    })?;
    let reply = ep.request(&request).map_err(|err| {
        fail(terminal, Stage::Ipc, err.reason);
        err.message
    })?;
    match (&request, reply) {
        (IpcRequest::LogSlice { .. }, IpcResponse::Text { text }) => { terminal.out(format_args!("{text}")); }
        (IpcRequest::LogTriage { .. }, IpcResponse::Text { text }) => { terminal.out_line(format_args!("{text}")); }
        (IpcRequest::LogView { view, .. }, IpcResponse::Presented { text, notice, .. }) => {
            terminal.log_page(view, broxy_logzoom::RawSlice { text, truncation_notice: notice });
        }
        (IpcRequest::LogSliceRaw { .. }, IpcResponse::Presented { text, notice, .. }) => {
            terminal.out(format_args!("{text}"));
            if let Some(note) = notice { terminal.err_line(format_args!("broxy: {note}")); }
        }
        (IpcRequest::Burn, IpcResponse::Burned { vault_entries, log_entries }) => {
            terminal.out_line(format_args!("BURNED vault_entries={vault_entries} log_entries={log_entries}"));
        }
        (IpcRequest::Stats, IpcResponse::Stats {
            live_entries, tainted_entries, mlocked_entries, burned_total, logs_stored,
        }) => {
            terminal.out_line(format_args!(
                "live={live_entries} tainted={tainted_entries} mlocked={mlocked_entries} burned={burned_total} logs={logs_stored}"
            ));
        }
        _ => {
            fail(terminal, Stage::Ipc, FailureReason::IpcError);
            return Err("unexpected IPC response for command".into());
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
    let ep = Endpoint::open(socket).map_err(|err| {
        fail(terminal, Stage::Ipc, err.reason);
        err.message
    })?;
    let disclosed = ep.supports_log_grep_notice().map_err(|err| {
        fail(terminal, Stage::Ipc, err.reason);
        err.message
    })?;
    let request = if disclosed {
        IpcRequest::LogGrepDisclosed {
            handle,
            pattern,
            max_matches,
        }
    } else {
        IpcRequest::LogGrep {
            handle,
            pattern,
            max_matches,
        }
    };
    let reply = ep.request(&request).map_err(|err| {
        fail(terminal, Stage::Ipc, err.reason);
        err.message
    })?;
    let IpcResponse::GrepHits { hits, notice } = reply else {
        fail(terminal, Stage::Ipc, FailureReason::IpcError);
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
    if let Some(note) = notice {
        terminal.err_line(format_args!("broxy: {note}"));
    }
    Ok(ExitCode::SUCCESS)
}

pub(super) fn run_log_facts(
    terminal: &mut dyn Terminal,
    args: LogFactsArgs,
) -> Result<ExitCode, String> {
    let ep = Endpoint::open(args.socket).map_err(|err| {
        fail(terminal, Stage::Ipc, err.reason);
        err.message
    })?;
    let daemon_view = args.query.daemon_view().map_err(|err| {
        fail(terminal, Stage::LocalCompute, FailureReason::Unknown);
        err.to_owned()
    })?;
    let request = IpcRequest::LogView {
        handle: args.handle,
        view: daemon_view,
    };
    let reply = ep.request(&request).map_err(|err| {
        fail(terminal, Stage::Ipc, err.reason);
        err.message
    })?;
    let (IpcRequest::LogView { handle, .. }, IpcResponse::Presented { text, notice, .. }) =
        (&request, reply)
    else {
        fail(terminal, Stage::Ipc, FailureReason::IpcError);
        return Err("unexpected IPC response for command".into());
    };
    let raw = RawSlice {
        text,
        truncation_notice: notice,
    };
    let page = facts_from_view_page(handle, &args.query, &raw).map_err(|err| {
        fail(terminal, Stage::Presentation, FailureReason::IpcError);
        err.to_string()
    })?;
    let render_view = args.query.render_view();
    terminal.log_page(&render_view, page);
    Ok(ExitCode::SUCCESS)
}
