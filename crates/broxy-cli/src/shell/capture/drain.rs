//! Single-pipe default/triage capture draining with bounded overflow, pre-truncation prefix
//! closure witness, and clean UTF-8 cut points.

use std::io::{self, Read};

use broxy_logzoom::domain::window::{CAPTURE_BYTES as LIMIT, Window};
use broxy_proxy::IpcTermination;
use broxy_vault::Zeroizing;

mod overflow;
use overflow::{Overflow, OverflowState};

use super::{
    Captured, FilterFailure,
    recovery::{SafeSummary, salvage_daemon_capture, salvage_utf8_prefix, salvage_window_prefix},
    stream::{DaemonCapture, Filter},
    utf8::{LineBuffer, read_utf8_salvaging},
    witness::{PrefixProof, WitnessSnapshot},
};
use super::super::endpoint::Endpoint;
use crate::domain::efficiency::{FailureReason, Stage};

/// Offline overflow window paired with a pre-truncation [`PrefixProof`] for fault salvage.
pub(super) struct LocalWindowSalvage {
    pub(super) window: Box<Window>,
    pub(super) omitted_lines: usize,
    pub(super) proof: PrefixProof,
}

pub(super) enum Utf8Salvage {
    None,
    Prefix(Zeroizing<String>),
    Local {
        filter: Box<Filter>,
        window: Box<Window>,
        proof: PrefixProof,
    },
    Daemon {
        daemon: DaemonCapture,
        proof: PrefixProof,
    },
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
        salvage_window: Option<LocalWindowSalvage>,
    },
}

pub(super) fn resolve_utf8_salvage(
    salvage: Utf8Salvage,
    ep: Option<&Endpoint>,
    termination: IpcTermination,
) -> Option<SafeSummary> {
    match salvage {
        Utf8Salvage::None => None,
        Utf8Salvage::Prefix(prefix) => salvage_utf8_prefix(&prefix, ep, termination),
        Utf8Salvage::Local {
            mut filter,
            mut window,
            proof,
        } => {
            if ep.is_some() {
                return None;
            }
            let tail = filter.filter(None, None).ok()?;
            window.push(&tail);
            salvage_window_prefix(
                LocalWindowSalvage {
                    window,
                    omitted_lines: filter.omitted_lines(),
                    proof,
                },
                termination,
            )
        }
        Utf8Salvage::Daemon { daemon, proof } => {
            let endpoint = ep?;
            let lease = daemon.flush_and_take_lease(endpoint)?;
            salvage_daemon_capture(endpoint, lease, proof, termination)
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

fn trim_complete_lines(mut text: String) -> Option<Zeroizing<String>> {
    let nl = text.rfind('\n')?;
    text.truncate(nl + 1);
    Some(Zeroizing::new(text))
}

fn build_utf8_salvage(
    overflow: Option<OverflowState>,
    prefix: String,
    clean: bool,
    ep: Option<&Endpoint>,
) -> Utf8Salvage {
    let Some(OverflowState { sink, witness, .. }) = overflow else {
        return trim_complete_lines(prefix).map_or(Utf8Salvage::None, Utf8Salvage::Prefix);
    };
    if !clean {
        return Utf8Salvage::None;
    }
    match sink {
        Overflow::Local(local) => {
            if ep.is_some() {
                return Utf8Salvage::None;
            }
            match witness.prove_salvageable() {
                Some(proof) => {
                    let (filter, window) = *local;
                    Utf8Salvage::Local {
                        filter: Box::new(filter),
                        window: Box::new(window),
                        proof,
                    }
                }
                None => Utf8Salvage::None,
            }
        }
        Overflow::Daemon(daemon) => match witness.prove_salvageable() {
            Some(proof) => Utf8Salvage::Daemon { daemon, proof },
            None => Utf8Salvage::None,
        },
    }
}

fn drain_fault(
    error: &io::Error,
    eof_reached: bool,
    overflow: Option<OverflowState>,
    ep: Option<&Endpoint>,
) -> DrainOutcome {
    let salvage_window = match overflow {
        Some(OverflowState {
            sink: Overflow::Local(local),
            committed_before_fault,
            ..
        }) if ep.is_none() => committed_before_fault
            .and_then(WitnessSnapshot::prove_for_fault)
            .map(|proof| {
                let (filter, window) = *local;
                LocalWindowSalvage {
                    window: Box::new(window),
                    omitted_lines: filter.omitted_lines(),
                    proof,
                }
            }),
        Some(OverflowState {
            sink: Overflow::Local(_) | Overflow::Daemon(_),
            ..
        })
        | None => None,
    };
    DrainOutcome::Fault {
        failure: extract_filter_failure(error),
        eof_reached,
        salvage_window,
    }
}

pub(super) fn drain(reader: impl Read, ep: Option<&Endpoint>) -> DrainOutcome {
    let mut prefix = String::new();
    let mut overflow: Option<OverflowState> = None;
    let mut line_buf = LineBuffer::default();
    let status = read_utf8_salvaging(reader, |chunk| {
        if overflow.is_none() && prefix.len() + chunk.len() <= LIMIT {
            prefix.push_str(chunk);
            return Ok(());
        }
        if overflow.is_none() {
            overflow = Some(OverflowState::open(ep)?);
        }
        if let Some(ov) = overflow.as_mut() {
            if !prefix.is_empty() {
                // Start both witness and scanner at byte zero, even when a PEM or quote spans the cut.
                let carried = Zeroizing::new(std::mem::take(&mut prefix));
                line_buf.push(&carried, |kind, text| ov.push_event(ep, kind, text))?;
            }
            line_buf.push(chunk, |kind, text| ov.push_event(ep, kind, text))?;
        }
        Ok(())
    });
    match status {
        Err(error) => return drain_fault(&error, false, overflow, ep),
        Ok(Err(offset)) => {
            let clean = line_buf.discard_incomplete();
            let salvage = build_utf8_salvage(overflow, prefix, clean, ep);
            return DrainOutcome::InvalidUtf8 { offset, salvage };
        }
        Ok(Ok(())) => (),
    }
    let eof_err = overflow
        .as_mut()
        .and_then(|ov| line_buf.flush_eof(|kind, text| ov.push_event(ep, kind, text)).err());
    if let Some(error) = eof_err {
        return drain_fault(&error, true, overflow, ep);
    }
    finish_overflow(overflow, prefix, ep)
}

fn finish_overflow(
    overflow: Option<OverflowState>,
    prefix: String,
    ep: Option<&Endpoint>,
) -> DrainOutcome {
    match overflow {
        Some(OverflowState {
            sink: Overflow::Daemon(daemon),
            ..
        }) => {
            let Some(endpoint) = ep else {
                return DrainOutcome::Fault {
                    failure: FilterFailure::new(Stage::Ipc, FailureReason::IpcError, None),
                    eof_reached: true,
                    salvage_window: None,
                };
            };
            match daemon.finish(endpoint) {
                Ok(lease) => DrainOutcome::Complete(Captured {
                    text: String::new(),
                    jumps: Vec::new(),
                    truncated: true,
                    omitted_lines: 0,
                    capture_lease: Some(lease),
                }),
                Err(error) => drain_fault(&error, true, None, ep),
            }
        }
        Some(OverflowState {
            sink: Overflow::Local(mut local),
            witness,
            committed_before_fault,
        }) => {
            let tail = match local.0.filter(ep, None) {
                Ok(tail) => tail,
                Err(error) => {
                    return drain_fault(
                        &error,
                        true,
                        Some(OverflowState {
                            sink: Overflow::Local(local),
                            witness,
                            committed_before_fault,
                        }),
                        ep,
                    );
                }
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
