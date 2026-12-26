//! Overflow sink state and pre-truncation witness feeding for [`super::drain`].

use std::io;

use broxy_logzoom::domain::window::Window;
use broxy_proxy::{JsonRecovery, OversizedJsonPolicy};

use super::super::{
    stream::{DaemonCapture, Filter},
    utf8::LineKind,
    witness::{PrefixWitness, UnprovenReason, WitnessSnapshot},
};
use super::super::super::endpoint::Endpoint;

pub(super) enum Overflow {
    Local(Box<(Filter, Window)>),
    Daemon(DaemonCapture),
}

pub(super) struct OverflowState {
    pub(super) sink: Overflow,
    pub(super) witness: PrefixWitness,
    pub(super) committed_before_fault: Option<WitnessSnapshot>,
}

impl OverflowState {
    pub(super) fn open(ep: Option<&Endpoint>) -> io::Result<Self> {
        let sink = match ep {
            Some(endpoint) if endpoint.supports_capture_window() => {
                Overflow::Daemon(DaemonCapture::default())
            }
            Some(_) => Overflow::Local(Box::new((
                Filter::new(OversizedJsonPolicy::FailClosed, JsonRecovery::Strict)?,
                Window::default(),
            ))),
            None => Overflow::Local(Box::new((
                Filter::new(OversizedJsonPolicy::FailClosed, JsonRecovery::IsolateMixedLines)?,
                Window::default(),
            ))),
        };
        Ok(Self {
            sink,
            witness: PrefixWitness::new(),
            committed_before_fault: None,
        })
    }

    pub(super) fn push_event(&mut self, ep: Option<&Endpoint>, kind: LineKind, text: &str) -> io::Result<()> {
        match kind {
            LineKind::CompleteLines => self.push_complete_lines(ep, text),
            LineKind::OversizedComplete => {
                self.witness.mark_unproven(UnprovenReason::OversizedLine);
                push_raw_slice(&mut self.sink, ep, text)?;
                if ep.is_none() {
                    self.committed_before_fault = Some(self.witness.snapshot());
                }
                Ok(())
            }
            LineKind::OversizedStart => {
                // Keep committed_before_fault at the last complete line: if THIS oversized line
                // faults (e.g. 2 MiB JSON), prior clean lines remain salvageable.
                self.witness.mark_unproven(UnprovenReason::OversizedLine);
                push_raw_slice(&mut self.sink, ep, text)
            }
            LineKind::OversizedChunk { completed_line } => {
                self.witness.mark_unproven(UnprovenReason::OversizedLine);
                push_raw_slice(&mut self.sink, ep, text)?;
                if completed_line && ep.is_none() {
                    self.committed_before_fault = Some(self.witness.snapshot());
                }
                Ok(())
            }
            LineKind::EofIncomplete => {
                self.witness.mark_unproven(UnprovenReason::IncompleteEofLine);
                push_raw_slice(&mut self.sink, ep, text)
            }
        }
    }

    fn push_complete_lines(&mut self, ep: Option<&Endpoint>, lines: &str) -> io::Result<()> {
        match &mut self.sink {
            Overflow::Daemon(daemon) => {
                for line in lines.split_inclusive('\n') {
                    self.witness.feed_line(line);
                }
                if let Some(endpoint) = ep {
                    daemon.push(endpoint, lines)?;
                }
                Ok(())
            }
            Overflow::Local(local) => {
                let (filter, window) = &mut **local;
                push_complete_lines_local(
                    lines,
                    &mut self.witness,
                    &mut self.committed_before_fault,
                    filter,
                    window,
                    ep,
                )
            }
        }
    }
}

fn push_complete_lines_local(
    lines: &str,
    witness: &mut PrefixWitness,
    committed: &mut Option<WitnessSnapshot>,
    filter: &mut Filter,
    window: &mut Window,
    ep: Option<&Endpoint>,
) -> io::Result<()> {
    let mut batch_start = 0usize;
    let mut cursor = 0usize;
    for line in lines.split_inclusive('\n') {
        let next = cursor.saturating_add(line.len());
        let was_open_json = witness.is_in_open_json();
        let snap_before = witness.snapshot();
        witness.feed_line(line);
        let entered_boundary =
            (!was_open_json && witness.is_in_open_json()) || witness.is_unproven();
        if entered_boundary {
            if cursor > batch_start {
                let prefix = lines
                    .get(batch_start..cursor)
                    .ok_or_else(|| io::Error::other("invalid batch split"))?;
                window.push(&filter.filter(ep, Some(prefix))?);
                if ep.is_none() && !was_open_json {
                    *committed = Some(snap_before);
                }
            }
            window.push(&filter.filter(ep, Some(line))?);
            if ep.is_none() && witness.is_unproven() {
                *committed = Some(witness.snapshot());
            }
            batch_start = next;
        } else if was_open_json && !witness.is_in_open_json() {
            let slice = lines
                .get(batch_start..next)
                .ok_or_else(|| io::Error::other("invalid batch split"))?;
            window.push(&filter.filter(ep, Some(slice))?);
            if ep.is_none() {
                *committed = Some(witness.snapshot());
            }
            batch_start = next;
        }
        cursor = next;
    }
    if batch_start < lines.len() {
        let tail = lines
            .get(batch_start..)
            .ok_or_else(|| io::Error::other("invalid batch tail"))?;
        window.push(&filter.filter(ep, Some(tail))?);
        if ep.is_none() && !witness.is_in_open_json() {
            *committed = Some(witness.snapshot());
        }
    }
    Ok(())
}

fn push_raw_slice(sink: &mut Overflow, ep: Option<&Endpoint>, text: &str) -> io::Result<()> {
    match sink {
        Overflow::Daemon(daemon) => {
            if let Some(endpoint) = ep {
                daemon.push(endpoint, text)?;
            }
        }
        Overflow::Local(local) => {
            let (filter, window) = &mut **local;
            window.push(&filter.filter(ep, Some(text))?);
        }
    }
    Ok(())
}
