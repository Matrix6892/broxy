//! No session, path-bearing diagnostics or output until both files have been reconciled.
use super::Terminal;
use crate::domain::reconcile::{Spec, Verdict};
use broxy_ops::read_bounded;
use std::{fs::File, path::Path, process::ExitCode};

const MAX_BYTES: usize = 4 * 1024 * 1024;

fn read(path: &Path) -> Result<Vec<u8>, &'static str> {
    let file = File::open(path).map_err(|_| "reconcile input unavailable")?;
    read_bounded(file, MAX_BYTES).map_err(|_| "reconcile input unavailable or larger than 4 MiB")
}

pub(super) fn run(
    terminal: &mut dyn Terminal,
    before: &Path,
    after: &Path,
    spec: &Spec,
) -> Result<ExitCode, String> {
    let left = read(before)?;
    let right = read(after)?;
    crate::shell::efficiency::local_input(terminal, left.len() + right.len());
    let (verdict, json) = spec.compare(&left, &right)?;
    terminal.out_line(format_args!("{json}"));
    Ok(match verdict {
        Verdict::Equal => ExitCode::SUCCESS,
        Verdict::Different | Verdict::Ambiguous => ExitCode::from(1),
    })
}
