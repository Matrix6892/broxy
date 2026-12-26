//! Single-pipe default/triage capture draining with bounded overflow and clean UTF-8 cut points.

use std::io::{self, Read};

use broxy_logzoom::domain::window::{CAPTURE_BYTES as LIMIT, Window};
use broxy_proxy::{IpcTermination, JsonRecovery, OversizedJsonPolicy};
use broxy_vault::Zeroizing;

use super::{
    Captured, FilterFailure,
    recovery::{SafeSummary, salvage_daemon_capture, salvage_utf8_prefix, salvage_window_prefix},
    stream::{DaemonCapture, Filter},
    utf8::{LineBuffer, read_utf8_salvaging},
};
use super::super::endpoint::Endpoint;
use crate::domain::efficiency::{FailureReason, Stage};

pub(super) enum Utf8Salvage {
    None,
    Prefix(Zeroizing<String>),
    Local(Box<(Filter, Window)>),
    Daemon(DaemonCapture),
}

pub(super) enum DrainOutcome {
    Complete(Captured),
    InvalidUtf8 {
        offset: u64,
        salvage: Utf8Salvage,
    },
    Fault {
        failure: FilterFailure,
        eof_reached: bool,
        salvage_window: Option<(Box<Window>, usize)>,
    },
}

enum Overflow {
    Local(Box<(Filter, Window)>),
    Daemon(DaemonCapture),
}

pub(super) fn resolve_utf8_salvage(
    salvage: Utf8Salvage,
    ep: Option<&Endpoint>,
    termination: IpcTermination,
) -> Option<SafeSummary> {
    match salvage {
        Utf8Salvage::None => None,
        Utf8Salvage::Prefix(prefix) => salvage_utf8_prefix(&prefix, ep, termination),
        Utf8Salvage::Local(local) => {
            let (mut filter, mut window) = *local;
            let tail = filter.filter(ep, None).ok()?;
            window.push(&tail);
            salvage_window_prefix(window, filter.omitted_lines(), termination)
        }
        Utf8Salvage::Daemon(daemon) => {
            let endpoint = ep?;
            let lease = daemon.flush_and_take_lease(endpoint)?;
            salvage_daemon_capture(endpoint, lease, termination)
        }
    }
}

fn extract_filter_failure(error: &io::Error) -> FilterFailure {
    error
        .get_ref()
        .and_then(|e| e.downcast_ref::<FilterFailure>())
        .map_or(
            FilterFailure::new(Stage::Capture, FailureReason::CaptureError, None),
            |fault| FilterFailure::new(fault.stage, fault.reason, fault.offset),
        )
}

fn push_overflow(overflow: &mut Overflow, ep: Option<&Endpoint>, text: &str) -> io::Result<()> {
    match overflow {
        Overflow::Daemon(daemon) => {
            if let Some(ep) = ep {
                daemon.push(ep, text)?;
            }
        }
        Overflow::Local(local) => {
            let (filter, window) = &mut **local;
            window.push(&filter.filter(ep, Some(text))?);
        }
    }
    Ok(())
}

fn trim_complete_lines(mut text: String) -> Option<Zeroizing<String>> {
    let nl = text.rfind('\n')?;
    text.truncate(nl + 1);
    Some(Zeroizing::new(text))
}

fn drain_fault(error: &io::Error, eof_reached: bool, overflow: Option<Overflow>) -> DrainOutcome {
    let salvage_window = match overflow {
        Some(Overflow::Local(local)) => {
            let (filter, window) = *local;
            Some((Box::new(window), filter.omitted_lines()))
        }
        Some(Overflow::Daemon(_)) | None => None,
    };
    DrainOutcome::Fault {
        failure: extract_filter_failure(error),
        eof_reached,
        salvage_window,
    }
}

pub(super) fn drain(reader: impl Read, ep: Option<&Endpoint>) -> DrainOutcome {
    let mut prefix = String::new();
    let mut overflow: Option<Overflow> = None;
    let mut line_buf = LineBuffer::default();
    let status = read_utf8_salvaging(reader, |chunk| {
        if overflow.is_none() && prefix.len() + chunk.len() <= LIMIT {
            prefix.push_str(chunk);
            return Ok(());
        }
        if overflow.is_none() {
            overflow = Some(match ep {
                Some(ep) if ep.supports_capture_window() => Overflow::Daemon(DaemonCapture::default()),
                Some(_) => Overflow::Local(Box::new((
                    Filter::new(OversizedJsonPolicy::FailClosed, JsonRecovery::Strict)?,
                    Window::default(),
                ))),
                None => Overflow::Local(Box::new((
                    Filter::new(OversizedJsonPolicy::FailClosed, JsonRecovery::IsolateMixedLines)?,
                    Window::default(),
                ))),
            });
        }
        if let Some(ov) = overflow.as_mut() {
            if !prefix.is_empty() {
                // Start the scanner at byte zero, even when a PEM spans the cut.
                let carried = Zeroizing::new(std::mem::take(&mut prefix));
                line_buf.push(&carried, |part| push_overflow(ov, ep, part))?;
            }
            line_buf.push(chunk, |part| push_overflow(ov, ep, part))?;
        }
        Ok(())
    });
    match status {
        Err(error) => return drain_fault(&error, false, overflow),
        Ok(Err(offset)) => {
            let clean = line_buf.discard_incomplete();
            let salvage = match overflow {
                None => trim_complete_lines(prefix)
                    .map_or(Utf8Salvage::None, Utf8Salvage::Prefix),
                Some(Overflow::Local(local)) if clean => Utf8Salvage::Local(local),
                Some(Overflow::Daemon(daemon)) if clean => Utf8Salvage::Daemon(daemon),
                Some(Overflow::Local(_) | Overflow::Daemon(_)) => Utf8Salvage::None,
            };
            return DrainOutcome::InvalidUtf8 { offset, salvage };
        }
        Ok(Ok(())) => (),
    }
    let eof_err = overflow
        .as_mut()
        .and_then(|ov| line_buf.flush_eof(|part| push_overflow(ov, ep, part)).err());
    if let Some(error) = eof_err {
        return drain_fault(&error, true, overflow);
    }
    finish_overflow(overflow, prefix, ep)
}

fn finish_overflow(
    overflow: Option<Overflow>,
    prefix: String,
    ep: Option<&Endpoint>,
) -> DrainOutcome {
    match overflow {
        Some(Overflow::Daemon(daemon)) => {
            let Some(ep) = ep else {
                return DrainOutcome::Fault {
                    failure: FilterFailure::new(Stage::Ipc, FailureReason::IpcError, None),
                    eof_reached: true,
                    salvage_window: None,
                };
            };
            match daemon.finish(ep) {
                Ok(lease) => DrainOutcome::Complete(Captured {
                    text: String::new(),
                    jumps: Vec::new(),
                    truncated: true,
                    omitted_lines: 0,
                    capture_lease: Some(lease),
                }),
                Err(error) => drain_fault(&error, true, None),
            }
        }
        Some(Overflow::Local(mut local)) => {
            let tail = match local.0.filter(ep, None) {
                Ok(tail) => tail,
                Err(error) => return drain_fault(&error, true, Some(Overflow::Local(local))),
            };
            let (filter, mut window) = *local;
            window.push(&tail);
            let omitted_lines = filter.omitted_lines();
            let (text, jumps) = window.finish();
            DrainOutcome::Complete(Captured {
                text,
                jumps,
                truncated: true,
                omitted_lines,
                capture_lease: None,
            })
        }
        None => DrainOutcome::Complete(Captured {
            text: prefix,
            jumps: Vec::new(),
            truncated: false,
            omitted_lines: 0,
            capture_lease: None,
        }),
    }
}
