//! Final presentation of captured command output across daemon and local routes.

use super::super::{
    capture,
    efficiency::{partial_omissions, stage},
    endpoint::Endpoint,
    io::Terminal,
    runner::local_redact_mixed,
};
use crate::domain::{
    args::OutputMode,
    config::BroxyConfig,
    efficiency::{FailureReason, Stage},
};
use broxy_logzoom::{
    RedactedTranscript, ReportMode, TranscriptCapture, domain::window::LineMap, strip_ansi,
};
use broxy_proxy::{CaptureFinish, IpcRequest, IpcResponse, domain::ipc::Diagnostic};

pub(super) type PresentErr = (Stage, FailureReason);

pub(super) fn present(
    terminal: &mut dyn Terminal,
    cfg: &BroxyConfig,
    live: Option<&Endpoint>,
    spin: Option<(String, i32)>,
    mode: OutputMode,
    output: capture::Output,
) -> Result<(), PresentErr> {
    let capture::Output {
        text,
        termination,
        jumps,
        truncated,
        omitted_lines,
        capture_lease,
        ..
    } = output;
    let outcome = termination.into();
    let view = match mode {
        OutputMode::Triage => ReportMode::Triage,
        OutputMode::Default if crate::shell::io::agent_mode() => ReportMode::Agent,
        OutputMode::Default | OutputMode::Raw | OutputMode::RawWithStdin => ReportMode::Plain,
    };
    let end = if view == ReportMode::Triage { "\n" } else { "" };
    if let (Some(ep), Some(lease)) = (live, capture_lease) {
        return finish_daemon_capture(
            terminal,
            ep,
            lease,
            CaptureMeta {
                termination,
                spin,
                mode: view,
                store_log: cfg.modules.logzoom.is_on(),
                end,
            },
        );
    }
    // Overflow has already passed through the streaming scanner before excerpt selection.
    let local = |terminal: &mut dyn Terminal, text: String| -> Result<(String, usize), PresentErr> {
        if truncated {
            Ok((text, omitted_lines))
        } else {
            stage(terminal, Stage::Redaction);
            local_redact_mixed(&strip_ansi(&text), &cfg.modules.to_scan_policy())
                .map(|res| (res.text, res.omitted_lines))
                .map_err(|err| (Stage::Redaction, err.reason))
        }
    };
    let local_report = |terminal: &mut dyn Terminal, text: String, jumps| -> Result<String, PresentErr> {
        stage(terminal, Stage::Presentation);
        let map = LineMap::new(jumps, text.lines().count())
            .map_err(|_| (Stage::Presentation, FailureReason::Unknown))?;
        let (safe, omitted) = local(terminal, text)?;
        partial_omissions(terminal, omitted);
        let capture = TranscriptCapture::Combined(safe);
        stage(terminal, Stage::Presentation);
        Ok(RedactedTranscript {
            capture,
            outcome,
            truncated,
        }
        .report_partial(map, omitted, None, view))
    };
    if matches!(mode, OutputMode::Raw | OutputMode::RawWithStdin) || !cfg.modules.logzoom.is_on() {
        return present_without_logzoom(
            terminal,
            live,
            WithoutLogzoom {
                mode,
                view,
                end,
                spin,
                text,
                jumps,
                termination,
                truncated,
            },
            local,
            local_report,
        );
    }
    present_with_logzoom(
        terminal,
        live,
        view,
        end,
        LogzoomPayload {
            text,
            termination,
            jumps,
            truncated,
            spin,
        },
        local_report,
    )
}

struct LogzoomPayload {
    text: String,
    termination: broxy_proxy::IpcTermination,
    jumps: Vec<(usize, usize)>,
    truncated: bool,
    spin: Option<(String, i32)>,
}

fn present_with_logzoom(
    terminal: &mut dyn Terminal,
    live: Option<&Endpoint>,
    view: ReportMode,
    end: &str,
    payload: LogzoomPayload,
    local_report: impl Fn(&mut dyn Terminal, String, Vec<(usize, usize)>) -> Result<String, PresentErr>,
) -> Result<(), PresentErr> {
    let LogzoomPayload {
        text,
        termination,
        jumps,
        truncated,
        spin,
    } = payload;
    let request = match view {
        ReportMode::Plain => IpcRequest::Present {
            text,
            termination,
            jumps,
            truncated,
            spin,
        },
        ReportMode::Agent | ReportMode::Triage => IpcRequest::Diagnose(Diagnostic {
            text,
            termination,
            jumps,
            truncated,
            spin,
            mode: view,
            store_log: true,
        }),
    };
    if let Some(ep) = live {
        stage(terminal, Stage::Ipc);
        match ep.request(&request) {
            Ok(IpcResponse::Presented {
                text,
                notice,
                omitted_lines,
            }) => {
                partial_omissions(terminal, omitted_lines);
                if let Some(note) = notice {
                    terminal.err_line(format_args!("broxy {note}"));
                }
                terminal.out(format_args!("{text}{end}"));
                return Ok(());
            }
            Err(err) if ep.required() => return Err((Stage::Ipc, err.reason)),
            Ok(_) => return Err((Stage::Ipc, FailureReason::IpcError)),
            Err(_) => (),
        }
    }
    let (IpcRequest::Present { text, jumps, .. }
    | IpcRequest::Diagnose(Diagnostic { text, jumps, .. })) = request
    else {
        return Err((Stage::Presentation, FailureReason::Unknown));
    };
    let body = local_report(terminal, text, jumps)?;
    terminal.out(format_args!("{body}{end}"));
    Ok(())
}

struct CaptureMeta {
    termination: broxy_proxy::IpcTermination,
    spin: Option<(String, i32)>,
    mode: ReportMode,
    store_log: bool,
    end: &'static str,
}

fn finish_daemon_capture(
    terminal: &mut dyn Terminal,
    ep: &Endpoint,
    mut lease: capture::CaptureLease,
    meta: CaptureMeta,
) -> Result<(), PresentErr> {
    let CaptureMeta {
        termination,
        spin,
        mode,
        store_log,
        end,
    } = meta;
    stage(terminal, Stage::Ipc);
    lease.stop_keepalive();
    let Some(capture_id) = lease.id().cloned() else {
        return Err((Stage::Ipc, FailureReason::IpcError));
    };
    let finish = CaptureFinish {
        capture_id,
        termination,
        spin,
        mode,
        store_log,
    };
    match ep.request(&IpcRequest::CaptureFinish(finish)) {
        Ok(IpcResponse::Presented { text, notice, omitted_lines }) => {
            lease.disarm();
            partial_omissions(terminal, omitted_lines);
            if let Some(note) = notice {
                terminal.err_line(format_args!("broxy {note}"));
            }
            terminal.out(format_args!("{text}{end}"));
            Ok(())
        }
        Ok(_) => Err((Stage::Ipc, FailureReason::IpcError)),
        Err(err) => Err((Stage::Ipc, err.reason)),
    }
}

struct WithoutLogzoom {
    mode: OutputMode,
    view: ReportMode,
    end: &'static str,
    spin: Option<(String, i32)>,
    text: String,
    jumps: Vec<(usize, usize)>,
    termination: broxy_proxy::IpcTermination,
    truncated: bool,
}

fn present_without_logzoom(
    terminal: &mut dyn Terminal,
    live: Option<&Endpoint>,
    input: WithoutLogzoom,
    local: impl Fn(&mut dyn Terminal, String) -> Result<(String, usize), PresentErr>,
    local_report: impl Fn(&mut dyn Terminal, String, Vec<(usize, usize)>) -> Result<String, PresentErr>,
) -> Result<(), PresentErr> {
    let WithoutLogzoom {
        mode,
        view,
        end,
        spin,
        text,
        jumps,
        termination,
        truncated,
    } = input;
    // New daemons support unstored Diagnose (store_log=false) so mixed-output isolation and
    // --triage work identically when logzoom storage is disabled without weakening Redact.
    if matches!(mode, OutputMode::Default | OutputMode::Triage)
        && let Some(ep) = live
        && ep.supports_capture_window()
    {
        stage(terminal, Stage::Ipc);
        let req = IpcRequest::Diagnose(Diagnostic {
            text,
            termination,
            jumps,
            truncated,
            spin,
            mode: view,
            store_log: false,
        });
        return match ep.request(&req) {
            Ok(IpcResponse::Presented { text, notice, omitted_lines }) => {
                partial_omissions(terminal, omitted_lines);
                if let Some(note) = notice {
                    terminal.err_line(format_args!("broxy {note}"));
                }
                terminal.out(format_args!("{text}{end}"));
                Ok(())
            }
            Ok(_) => Err((Stage::Ipc, FailureReason::IpcError)),
            Err(err) => Err((Stage::Ipc, err.reason)),
        };
    }
    if let (Some(ep), Some((command, exit_code))) = (live, spin)
        && let Ok(IpcResponse::SpinOutcome { action, count, signature, hint }) = ep.request(
            &IpcRequest::SpinObserve {
                command,
                exit_code,
                stderr_sample: text.chars().take(512).collect(),
            },
        )
        && action != "continue"
    {
        terminal.err_line(format_args!("broxy anti-spin [{action} x{count} sig={signature}]: {hint}"));
    }
    if mode == OutputMode::Triage {
        let body = local_report(terminal, text, jumps)?;
        terminal.out_line(format_args!("{body}"));
        return Ok(());
    }
    if mode == OutputMode::Default {
        let (body, omitted) = match live {
            Some(ep) => {
                stage(terminal, Stage::Ipc);
                let redacted = ep
                    .text(&IpcRequest::Redact {
                        text: strip_ansi(&text),
                    })
                    .map_err(|err| (Stage::Ipc, err.reason))?;
                (redacted, 0)
            }
            None => local(terminal, text)?,
        };
        partial_omissions(terminal, omitted);
        if let Some(status) = broxy_logzoom::ExitOutcome::from(termination).failure() {
            terminal.out_line(format_args!("{status}"));
        }
        if truncated {
            terminal.err_line(format_args!("broxy: capture truncated"));
        }
        if omitted > 0 {
            let unit = if omitted == 1 { "line" } else { "lines" };
            terminal.out_line(format_args!(
                "partial output: omitted {omitted} malformed private JSON {unit}"
            ));
            terminal.err_line(format_args!(
                "broxy: partial output: omitted {omitted} malformed private JSON {unit}"
            ));
        }
        terminal.out(format_args!("{body}"));
    }
    Ok(())
}
