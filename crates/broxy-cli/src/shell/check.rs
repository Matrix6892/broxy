//! Block-only leak checker (`broxy check`) for staged Git diffs, commit messages,
//! unified diffs, files, and stdin. Zero-Trace: never emits secret bytes or snippets.

mod vault_client;

use super::{endpoint::Endpoint, io::Terminal};
use crate::domain::args::{CheckArgs, CheckFormat, CheckSource};
use broxy_ast::GitCommitIntent;
use broxy_ops::read_bounded;
use broxy_scanner::{
    CheckReport, PrivacyMode, ScannerEngine, check_commit_message, check_parsed_diff, check_text,
    parse_unified_diff, strip_git_commit_comments,
};
use serde::Serialize;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use vault_client::{VaultChannel, VaultQuery, append_diff_vault_findings, append_plain_vault_findings};

const MAX_CHECK_INPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_BINARY_BLOB_INSPECT_BYTES: usize = 2 * 1024 * 1024;

pub(super) fn run(terminal: &mut dyn Terminal, args: CheckArgs) -> Result<ExitCode, String> {
    let CheckArgs {
        source,
        privacy,
        format,
        socket,
    } = args;
    let (mut report, vault_checked) = match source {
        CheckSource::HookSnippet => {
            print_hook_snippet(terminal);
            return Ok(ExitCode::SUCCESS);
        }
        CheckSource::StagedGit => {
            let engine = ScannerEngine::new().map_err(|e| format!("scanner init failed: {e}"))?;
            let channel = VaultChannel::connect(socket)?;
            let vault = channel.as_ref().map(as_query);
            check_staged_in_dir(&engine, None, privacy, vault)?
        }
        CheckSource::UnifiedDiff(path) => {
            let engine = ScannerEngine::new().map_err(|e| format!("scanner init failed: {e}"))?;
            let channel = VaultChannel::connect(socket)?;
            let raw = read_input_bytes(path.as_deref())?;
            let vault = channel.as_ref().map(as_query);
            check_diff_bytes(&engine, &raw, privacy, vault)?
        }
        CheckSource::CommitMsg(path) => {
            let engine = ScannerEngine::new().map_err(|e| format!("scanner init failed: {e}"))?;
            let channel = VaultChannel::connect(socket)?;
            let raw = read_input_bytes(Some(&path))?;
            let text = String::from_utf8_lossy(&raw);
            let vault = channel.as_ref().map(as_query);
            check_commit_msg_text(&engine, &text, privacy, vault)?
        }
        CheckSource::StdinOrFiles(files) => {
            let engine = ScannerEngine::new().map_err(|e| format!("scanner init failed: {e}"))?;
            let channel = VaultChannel::connect(socket)?;
            let vault = channel.as_ref().map(as_query);
            check_plain_inputs(&engine, &files, privacy, vault)?
        }
    };
    report.sort_and_dedup();
    render_report(terminal, &report, format, vault_checked)?;
    Ok(if report.is_clean() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

/// Runs pre-exec staged-diff and commit-message leak checks inside `broxy run` using the
/// active authenticated session endpoint without exposing session tokens to child processes.
pub(super) fn pre_exec_git_commit_check(
    intent: &GitCommitIntent,
    endpoint: Option<&Endpoint>,
) -> Result<(), String> {
    if intent.commits.is_empty() {
        return Ok(());
    }
    let engine = ScannerEngine::new().map_err(|e| format!("scanner init failed: {e}"))?;
    let vault = endpoint.map(as_query);
    let mut combined = CheckReport::default();
    for call in &intent.commits {
        let dir = call.repo_dir.as_deref().map(Path::new);
        if let Ok((rep, _)) = check_staged_in_dir(&engine, dir, PrivacyMode::Off, vault) {
            combined.findings.extend(rep.findings);
        }
        for msg in &call.messages {
            let (rep, _) = check_commit_msg_text(&engine, msg, PrivacyMode::Off, vault)?;
            combined.findings.extend(rep.findings);
        }
    }
    combined.sort_and_dedup();
    if combined.is_clean() {
        return Ok(());
    }
    let lines: Vec<String> = combined
        .findings
        .iter()
        .map(|f| {
            let loc = f.path.as_deref().unwrap_or("<stdin>");
            format!("BLOCKED [GitLeakGuard]: {loc}:{} [{}]", f.line, f.kind.label())
        })
        .collect();
    Err(lines.join("\n"))
}

fn as_query(q: &impl VaultQuery) -> &dyn VaultQuery {
    q
}

fn check_staged_in_dir(
    engine: &ScannerEngine,
    repo_dir: Option<&Path>,
    privacy: PrivacyMode,
    vault: Option<&dyn VaultQuery>,
) -> Result<(CheckReport, bool), String> {
    let raw = read_git_staged_diff(repo_dir)?;
    let parsed = parse_unified_diff(&raw);
    let mut report = check_parsed_diff(engine, &parsed, privacy);
    if let Some(q) = vault {
        append_diff_vault_findings(q, &parsed, &mut report)?;
    }
    for path in &parsed.binary_paths {
        if let Some(blob) = read_git_staged_blob(repo_dir, path)
            && !blob.contains(&0u8)
        {
            report.skipped_binaries = report.skipped_binaries.saturating_sub(1);
            let text = String::from_utf8_lossy(&blob);
            let sub = check_text(engine, &text, Some(path), privacy);
            report.scanned_hunks = report.scanned_hunks.saturating_add(sub.scanned_hunks);
            report.findings.extend(sub.findings);
            if let Some(q) = vault {
                append_plain_vault_findings(q, &text, Some(path), &mut report)?;
            }
        }
    }
    Ok((report, vault.is_some()))
}

fn read_git_staged_diff(repo_dir: Option<&Path>) -> Result<Vec<u8>, String> {
    let mut cmd = Command::new("git");
    if let Some(dir) = repo_dir {
        cmd.current_dir(dir);
    }
    let output = cmd
        .args(["diff", "--cached", "--no-color", "--unified=3"])
        .output()
        .map_err(|e| format!("failed to run git diff --cached: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let msg = stderr.trim();
        return Err(if msg.is_empty() {
            "git diff --cached failed".into()
        } else {
            format!("git diff --cached failed: {msg}")
        });
    }
    if output.stdout.len() > MAX_CHECK_INPUT_BYTES {
        return Err("staged diff exceeds maximum check size (16 MiB)".into());
    }
    Ok(output.stdout)
}

fn read_git_staged_blob(repo_dir: Option<&Path>, path: &str) -> Option<Vec<u8>> {
    let mut cmd = Command::new("git");
    if let Some(dir) = repo_dir {
        cmd.current_dir(dir);
    }
    let output = cmd.args(["show", &format!(":{path}")]).output().ok()?;
    if !output.status.success() || output.stdout.len() > MAX_BINARY_BLOB_INSPECT_BYTES {
        return None;
    }
    Some(output.stdout)
}

fn read_input_bytes(path: Option<&Path>) -> Result<Vec<u8>, String> {
    match path {
        Some(p) => {
            let file = File::open(p).map_err(|e| format!("failed to open {}: {e}", p.display()))?;
            read_bounded(file, MAX_CHECK_INPUT_BYTES)
                .map_err(|e| format!("failed to read {}: {e}", p.display()))
        }
        None => read_bounded(io::stdin(), MAX_CHECK_INPUT_BYTES)
            .map_err(|e| format!("failed to read stdin: {e}")),
    }
}

fn check_diff_bytes(
    engine: &ScannerEngine,
    raw: &[u8],
    privacy: PrivacyMode,
    vault: Option<&dyn VaultQuery>,
) -> Result<(CheckReport, bool), String> {
    let parsed = parse_unified_diff(raw);
    let mut report = check_parsed_diff(engine, &parsed, privacy);
    if let Some(q) = vault {
        append_diff_vault_findings(q, &parsed, &mut report)?;
    }
    Ok((report, vault.is_some()))
}

fn check_commit_msg_text(
    engine: &ScannerEngine,
    raw: &str,
    privacy: PrivacyMode,
    vault: Option<&dyn VaultQuery>,
) -> Result<(CheckReport, bool), String> {
    let mut report = check_commit_message(engine, raw, privacy);
    if let Some(q) = vault {
        let visible = strip_git_commit_comments(raw);
        append_plain_vault_findings(q, &visible, Some("COMMIT_EDITMSG"), &mut report)?;
    }
    Ok((report, vault.is_some()))
}

fn check_plain_inputs(
    engine: &ScannerEngine,
    files: &[PathBuf],
    privacy: PrivacyMode,
    vault: Option<&dyn VaultQuery>,
) -> Result<(CheckReport, bool), String> {
    let mut report = CheckReport::default();
    if files.is_empty() {
        let bytes = read_input_bytes(None)?;
        let text = String::from_utf8_lossy(&bytes);
        report = check_text(engine, &text, None, privacy);
        if let Some(q) = vault {
            append_plain_vault_findings(q, &text, None, &mut report)?;
        }
        return Ok((report, vault.is_some()));
    }
    for path in files {
        let bytes = read_input_bytes(Some(path))?;
        let text = String::from_utf8_lossy(&bytes);
        let label = path.to_string_lossy();
        let file_report = check_text(engine, &text, Some(&label), privacy);
        report.scanned_hunks = report.scanned_hunks.saturating_add(file_report.scanned_hunks);
        report.findings.extend(file_report.findings);
        if let Some(q) = vault {
            append_plain_vault_findings(q, &text, Some(&label), &mut report)?;
        }
    }
    Ok((report, vault.is_some()))
}

#[derive(Serialize)]
struct JsonFinding {
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    line: usize,
    kind: String,
}

#[derive(Serialize)]
struct JsonReport {
    status: String,
    findings_count: usize,
    scanned_hunks: usize,
    skipped_binaries: usize,
    vault_checked: bool,
    findings: Vec<JsonFinding>,
}

fn render_report(
    terminal: &mut dyn Terminal,
    report: &CheckReport,
    format: CheckFormat,
    vault_checked: bool,
) -> Result<(), String> {
    match format {
        CheckFormat::Json => {
            let payload = JsonReport {
                status: if report.is_clean() { "clean" } else { "blocked" }.to_owned(),
                findings_count: report.findings.len(),
                scanned_hunks: report.scanned_hunks,
                skipped_binaries: report.skipped_binaries,
                vault_checked,
                findings: report
                    .findings
                    .iter()
                    .map(|f| JsonFinding {
                        path: f.path.clone(),
                        line: f.line,
                        kind: f.kind.label().to_owned(),
                    })
                    .collect(),
            };
            let json = serde_json::to_string(&payload).map_err(|e| e.to_string())?;
            terminal.out_line(format_args!("{json}"));
        }
        CheckFormat::Text => {
            if report.is_clean() {
                terminal.out_line(format_args!(
                    "CLEAN hunks={} skipped_binaries={} vault_checked={}",
                    report.scanned_hunks, report.skipped_binaries, vault_checked
                ));
            } else {
                for f in &report.findings {
                    let loc = f.path.as_deref().unwrap_or("<stdin>");
                    terminal.err_line(format_args!(
                        "BROXY CHECK BLOCKED: {loc}:{} [{}]",
                        f.line,
                        f.kind.label()
                    ));
                }
            }
        }
    }
    Ok(())
}

fn print_hook_snippet(terminal: &mut dyn Terminal) {
    terminal.out_line(format_args!(
        "# .git/hooks/pre-commit\n#!/usr/bin/env sh\nexec broxy check --staged\n\n# .git/hooks/commit-msg\n#!/usr/bin/env sh\nexec broxy check --commit-msg \"$1\"\n\n# .git/hooks/pre-push (public repo privacy check)\n#!/usr/bin/env sh\nexec git diff @{{u}}..HEAD | broxy check --diff --privacy"
    ));
}
