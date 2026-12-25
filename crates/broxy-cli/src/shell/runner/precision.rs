use super::{Endpoint, MAX_TEXT_INPUT_BYTES, Terminal};
use broxy_ops::{
    DiffKind, DiffOutcome, EqVerdict, FormatKind, HashVerdict, ValidationReport, compare_bytes,
    diff_files, read_bounded, structural_diff_summary, validate_syntax, verify_file_sha256,
};
use broxy_vault::RefHandle;
use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
    process::ExitCode,
};

const MAX_TEXT_DIFF_BYTES: usize = 16 * 1024 * 1024;

pub(super) fn run_eq(
    terminal: &mut dyn Terminal,
    left: &str,
    right: &str,
    socket: Option<PathBuf>,
) -> Result<ExitCode, String> {
    let mut resolve = resolver(socket);
    let a = resolve(left)?;
    let b = resolve(right)?;
    let verdict = compare_bytes(a.as_bytes(), b.as_bytes());
    match verdict {
        EqVerdict::Equal { len } => {
            terminal.out_line(format_args!("EQUAL len={len}"));
            Ok(ExitCode::SUCCESS)
        }
        EqVerdict::Different { len_a, len_b, .. } => {
            let kind = verdict
                .diff_kind()
                .ok_or("invalid difference coordinates")?;
            terminal.out_line(format_args!(
                "DIFFERENT len_a={len_a} len_b={len_b} {}",
                coordinates(kind)
            ));
            Ok(ExitCode::from(1))
        }
    }
}

fn coordinates(kind: DiffKind) -> String {
    match kind {
        DiffKind::LengthOnly {
            common_prefix_bytes,
        } => format!("kind=LengthOnly common_prefix_bytes={common_prefix_bytes}"),
        DiffKind::Byte {
            byte_index,
            bit_in_byte,
            global_bit,
        } => format!(
            "kind=Byte byte_index={byte_index} bit_in_byte={bit_in_byte} global_bit={global_bit}"
        ),
        DiffKind::WideByte {
            byte_index,
            bit_in_byte,
            global_bit,
        } => format!(
            "kind=WideByte byte_index={byte_index} bit_in_byte={bit_in_byte} global_bit={global_bit}"
        ),
    }
}

pub(super) fn run_verify_file(
    terminal: &mut dyn Terminal,
    path: &Path,
    expected: &str,
    socket: Option<PathBuf>,
) -> Result<ExitCode, String> {
    let expected = resolver(socket)(expected)?;
    let expected = expected.trim();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected a 64-character hexadecimal SHA-256 digest".into());
    }
    let verdict = verify_file_sha256(path, expected).map_err(|e| e.to_string())?;
    match &verdict {
        HashVerdict::Match { sha256 } => {
            if crate::shell::io::agent_mode() {
                terminal.out_line(format_args!("MATCH"));
            } else {
                terminal.out_line(format_args!("MATCH sha256={sha256}"));
            }
            Ok(ExitCode::SUCCESS)
        }
        HashVerdict::Mismatch {
            expected, actual, ..
        } => {
            let d = verdict
                .digest_difference()
                .ok_or("invalid digest coordinates")?;
            let details = if crate::shell::io::agent_mode() {
                String::new()
            } else {
                format!(" expected={expected} actual={actual}")
            };
            terminal.out_line(format_args!("MISMATCH first_diff_hex_char={} first_diff_digest_byte={} first_diff_bit_in_byte={} first_diff_digest_bit={}{details}",
                d.first_diff_hex_char, d.first_diff_digest_byte, d.first_diff_bit_in_byte, d.first_diff_digest_bit));
            Ok(ExitCode::from(1))
        }
    }
}

const MAX_PROJECT_INPUT_BYTES: usize = 4 * 1024 * 1024;

fn read_agent_file(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let fmt = |err: &dyn std::fmt::Display| {
        if crate::shell::io::agent_mode() {
            format!("read input: {err}")
        } else {
            format!("read {}: {err}", path.display())
        }
    };
    let file = File::open(path).map_err(|e| fmt(&e))?;
    read_bounded(file, limit).map_err(|e| fmt(&e))
}

pub(super) fn run_project(
    terminal: &mut dyn Terminal,
    mode: crate::domain::project::ProjectMode,
    compare: Option<&Path>,
) -> Result<ExitCode, String> {
    let input = read_bounded(io::stdin(), MAX_PROJECT_INPUT_BYTES)
        .map_err(|_| "project input unavailable or too large")?;
    let output = match compare {
        Some(baseline) => {
            let file = File::open(baseline).map_err(|_| "baseline input unavailable")?;
            let before = read_bounded(file, MAX_PROJECT_INPUT_BYTES)
                .map_err(|_| "baseline input unavailable or too large")?;
            crate::shell::efficiency::local_input(terminal, input.len() + before.len());
            crate::domain::project::compare(&before, &input)?
        }
        None => {
            crate::shell::efficiency::local_input(terminal, input.len());
            let salt = std::hash::BuildHasher::hash_one(
                &std::collections::hash_map::RandomState::new(),
                0u64,
            );
            crate::domain::project::project(&input, mode, salt)?
        }
    };
    terminal.out_line(format_args!("{output}"));
    Ok(ExitCode::SUCCESS)
}

pub(super) fn run_diff(
    terminal: &mut dyn Terminal,
    path_a: &Path,
    path_b: &Path,
    summary: bool,
) -> Result<ExitCode, String> {
    if summary {
        let bytes_a = read_agent_file(path_a, MAX_TEXT_DIFF_BYTES)?;
        let bytes_b = read_agent_file(path_b, MAX_TEXT_DIFF_BYTES)?;
        let hint = |p: &Path| {
            p.extension()
                .and_then(|e| e.to_str())
                .map_or_else(String::new, |e| format!("f.{e}"))
        };
        let (identical, report) =
            structural_diff_summary(&bytes_a, &bytes_b, &hint(path_a), &hint(path_b))?;
        terminal.out_line(format_args!("{report}"));
        return Ok(if identical { ExitCode::SUCCESS } else { ExitCode::from(1) });
    }
    let outcome = diff_files(
        path_a,
        path_b,
        &path_a.to_string_lossy(),
        &path_b.to_string_lossy(),
        MAX_TEXT_DIFF_BYTES,
    )
    .map_err(|e| e.to_string())?;
    match outcome {
        DiffOutcome::Identical => {
            terminal.out_line(format_args!("IDENTICAL"));
            return Ok(ExitCode::SUCCESS);
        }
        DiffOutcome::TextUnified(text) => {
            let safe = if crate::shell::io::agent_mode() {
                super::local_redact(&text, &broxy_scanner::ScanPolicy::default())?
            } else {
                text
            };
            terminal.out(format_args!("{safe}"));
        }
        DiffOutcome::BinaryDiffer {
            len_a,
            len_b,
            first_diff,
        } => {
            terminal.out_line(format_args!(
                "BINARY DIFFER len_a={len_a} len_b={len_b} {}",
                coordinates(first_diff)
            ));
        }
    }
    Ok(ExitCode::from(1))
}

// Parser diagnostics can quote the rejected source, including private TOML lines.
fn diagnostic_location(message: &str) -> String {
    let Some(line) = message.lines().next() else { return String::new() };
    let words: Vec<_> = line.split_ascii_whitespace().collect();
    let mut out = String::new();
    for pair in words.windows(2) {
        if let [label @ ("line" | "column" | "byte"), n] = pair
            && let Ok(number) = n.trim_end_matches([',', ':']).parse::<usize>()
        {
            out.push_str(&format!(" {label}={number}"));
        }
    }
    out
}

pub(super) fn run_validate(
    terminal: &mut dyn Terminal,
    format: &str,
    path: Option<&Path>,
) -> Result<ExitCode, String> {
    let kind = FormatKind::parse(format).map_err(|err| err.to_string())?;
    let bytes = match path {
        Some(p) => read_agent_file(p, MAX_TEXT_INPUT_BYTES)?,
        None => read_bounded(io::stdin(), MAX_TEXT_INPUT_BYTES)
            .map_err(|err| format!("read stdin: {err}"))?,
    };
    let content =
        String::from_utf8(bytes).map_err(|err| format!("input is not valid UTF-8: {err}"))?;
    match validate_syntax(kind, &content) {
        ValidationReport::Valid { .. } => {
            terminal.out_line(format_args!("VALID ({format})"));
            Ok(ExitCode::SUCCESS)
        }
        ValidationReport::Invalid { error, .. } => {
            if crate::shell::io::agent_mode() {
                let location = diagnostic_location(&error);
                terminal.out_line(format_args!("INVALID ({format}){location}"));
            } else {
                terminal.out_line(format_args!("INVALID ({format}): {error}"));
            }
            Ok(ExitCode::from(1))
        }
    }
}

// Literal comparisons need no daemon. Two handles must use the same endpoint.
fn resolver(mut socket: Option<PathBuf>) -> impl FnMut(&str) -> Result<String, String> {
    let mut endpoint = None;
    move |input| {
        let Ok(handle) = RefHandle::parse(input) else { return Ok(input.to_owned()) };
        let ep = match &endpoint {
            Some(ep) => ep,
            None => endpoint.insert(Endpoint::open(socket.take())?),
        };
        ep.resolve(&handle).map_err(String::from)
    }
}
