//! Dual-pipe streaming capture for `broxy run --raw` / `--raw --stdin`.
//!
//! Keeps stdout and stderr independent, preserves strict fail-closed UTF-8/JSON filtering,
//! and stops sibling pipe readers early once a fault terminates streaming.

use std::io::{self, Read};

use broxy_proxy::{JsonRecovery, OversizedJsonPolicy};

use super::super::{
    endpoint::Endpoint,
    io::{OutputStream, Terminal},
};
use super::stream::Filter;
use super::utf8::read_utf8;
use super::{Captured, FilterFailure};
use crate::domain::efficiency::{FailureReason, Stage};

enum Packet {
    Chunk(OutputStream, String),
    End(OutputStream, u64),
    Fault(FilterFailure, bool),
}

pub(super) struct RawFault {
    pub(super) failure: FilterFailure,
    pub(super) eof_reached: bool,
}

pub(super) fn run_raw<'s>(
    scope: &'s std::thread::Scope<'s, '_>,
    out: io::PipeReader,
    err: io::PipeReader,
    ep: Option<&'s Endpoint>,
    terminal: &mut dyn Terminal,
) -> io::Result<Result<Captured, RawFault>> {
    let mut sample = String::new();
    let (send, recv) = std::sync::mpsc::sync_channel(4);
    let measure = terminal.observation().is_some();
    for (channel, reader) in [(OutputStream::Stdout, out), (OutputStream::Stderr, err)] {
        let tx = send.clone();
        std::thread::Builder::new().spawn_scoped(scope, move || {
            let mut reader = reader.take(u64::MAX);
            match pump_until(&mut reader, ep, |text| {
                tx.send(Ok(Packet::Chunk(channel, text))).is_ok()
            }) {
                Ok(()) if measure => {
                    let _sent = tx.send(Ok(Packet::End(channel, u64::MAX - reader.limit())));
                }
                Ok(()) => (),
                Err(PumpError::Fault { failure, eof_reached }) => {
                    let _sent = tx.send(Ok(Packet::Fault(failure, eof_reached)));
                }
                Err(PumpError::Io(error)) => {
                    let _sent = tx.send(Err(error));
                }
            }
        })?;
    }
    drop(send);
    for next in recv {
        match next? {
            Packet::End(stream, bytes) => {
                if let Some(call) = terminal.observation() {
                    match stream {
                        OutputStream::Stdout => call.input.stdout = bytes,
                        OutputStream::Stderr => call.input.stderr = bytes,
                    }
                }
            }
            Packet::Chunk(OutputStream::Stdout, text) => {
                terminal.out(format_args!("{text}"));
            }
            Packet::Chunk(OutputStream::Stderr, text) => {
                terminal.err(format_args!("{text}"));
                sample.push_str(&text);
                let cut = sample.ceil_char_boundary(sample.len().saturating_sub(2048));
                sample.drain(..cut);
            }
            Packet::Fault(failure, eof_reached) => {
                return Ok(Err(RawFault {
                    failure,
                    eof_reached,
                }));
            }
        }
    }
    Ok(Ok(Captured {
        text: sample,
        jumps: Vec::new(),
        truncated: false,
        omitted_lines: 0,
        capture_lease: None,
    }))
}

pub(super) enum PumpError {
    Fault {
        failure: FilterFailure,
        eof_reached: bool,
    },
    Io(io::Error),
}

fn classify_pump_io(err: io::Error, eof_reached: bool) -> PumpError {
    if let Some(fault) = err.get_ref().and_then(|e| e.downcast_ref::<FilterFailure>()) {
        return PumpError::Fault {
            failure: FilterFailure::new(fault.stage, fault.reason, fault.offset),
            eof_reached,
        };
    }
    PumpError::Io(err)
}

#[cfg(test)]
pub(super) fn pump(
    reader: impl Read,
    ep: Option<&Endpoint>,
    _stream: OutputStream,
    mut emit: impl FnMut(String),
) -> Result<(), PumpError> {
    pump_until(reader, ep, |text| {
        emit(text);
        true
    })
}

fn pump_until(
    reader: impl Read,
    ep: Option<&Endpoint>,
    mut emit: impl FnMut(String) -> bool,
) -> Result<(), PumpError> {
    let oversized = if super::super::io::agent_mode() {
        OversizedJsonPolicy::FailClosed
    } else {
        OversizedJsonPolicy::ScanAsText
    };
    let mut filter = Filter::new(oversized, JsonRecovery::Strict).map_err(PumpError::Io)?;
    let mut disconnected = false;
    let status = read_utf8(reader, |chunk| {
        let text = filter.filter(ep, Some(chunk))?;
        if !text.is_empty() && !emit(text) {
            disconnected = true;
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "raw receiver closed",
            ));
        }
        Ok(())
    });
    if disconnected {
        return Ok(());
    }
    let status = status.map_err(|err| classify_pump_io(err, false))?;
    if let Err(at) = status {
        return Err(PumpError::Fault {
            failure: FilterFailure::new(Stage::InvalidUtf8, FailureReason::InvalidUtf8, Some(at)),
            eof_reached: true,
        });
    }
    let tail = filter
        .filter(ep, None)
        .map_err(|err| classify_pump_io(err, true))?;
    if !tail.is_empty() {
        let _sent = emit(tail);
    }
    Ok(())
}
