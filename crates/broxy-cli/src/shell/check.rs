//! Block-only leak checker (`broxy check`) for staged Git diffs, commit messages,
//! unified diffs, files, and stdin. Zero-Trace: never emits secret bytes or snippets.

pub(super) mod git_ops;
mod vault_client;

use super::{endpoint::Endpoint, io::Terminal};
use crate::domain::args::{CheckArgs, CheckFormat, CheckSource};
use broxy_ast::{CommitIndexScope, GitCommitIntent};
use broxy_ops::read_bounded;
use broxy_scanner::{
    CheckReport, PrivacyMode, ScannerEngine, check_commit_message, check_parsed_diff, check_text,
    parse_unified_diff, strip_git_commit_comments,
};
use git_ops::{
    BlobInspection, MAX_CHECK_INPUT_BYTES, effective_hooks_dir, has_broxy_hook,
    inspect_binary_path, list_binary_paths, read_git_diff,
};
use serde::Serialize;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use vault_client::{VaultChannel, VaultQuery, append_diff_vault_findings, append_plain_vault_findings};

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
            check_git_scope(&engine, None, &CommitIndexScope::StagedOnly, privacy, vault)?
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
            check_commit_msg_text(&engine, &text, privacy, vault, true)?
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

/// Fail-closed pre-exec leak check inside `broxy run` before `git commit`.
/// Handles staged commits, `-a`/`--all`, path-limited commits, `-m` messages verbatim,
/// and requires an active broxy hook when index mutations or dynamic arguments occur.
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
        let dir = call.repo_dir.as_deref();
        if matches!(call.index_scope, CommitIndexScope::PrecededByStaging)
            || call.has_unresolved_args
        {
            let hooks = effective_hooks_dir(dir);
            let pre_ok = hooks
                .as_deref()
                .is_some_and(|h| has_broxy_hook(h, "pre-commit"));
            if !pre_ok {
                return Err(
                    "BLOCKED [GitLeakGuard]: compound git staging/dynamic commit requires an active broxy pre-commit hook or separate commands"
                        .into(),
                );
            }
            if call.has_unresolved_args {
                let msg_ok = hooks
                    .as_deref()
                    .is_some_and(|h| has_broxy_hook(h, "commit-msg"));
                if !msg_ok {
                    return Err(
                        "BLOCKED [GitLeakGuard]: dynamic git commit arguments require an active broxy commit-msg hook"
                            .into(),
                    );
                }
            }
        }
        let (rep, _) = check_git_scope(&engine, dir, &call.index_scope, PrivacyMode::Off, vault)?;
        combined.findings.extend(rep.findings);
        for msg in &call.messages {
            // `-m` messages are kept verbatim by Git (never strip `#` or scissor markers).
            let (rep, _) = check_commit_msg_text(&engine, msg, PrivacyMode::Off, vault, false)?;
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

fn check_git_scope(
    engine: &ScannerEngine,
    repo_dir: Option<&Path>,
    scope: &CommitIndexScope,
    privacy: PrivacyMode,
    vault: Option<&dyn VaultQuery>,
) -> Result<(CheckReport, bool), String> {
    let raw = read_git_diff(repo_dir, scope)?;
    let parsed = parse_unified_diff(&raw);
    let mut report = check_parsed_diff(engine, &parsed, privacy);
    if let Some(q) = vault {
        append_diff_vault_findings(q, &parsed, &mut report)?;
    }
    let binary_paths = list_binary_paths(repo_dir, scope)?;
    let mut genuine_binaries = 0usize;
    for path in &binary_paths {
        match inspect_binary_path(repo_dir, scope, path)? {
            BlobInspection::GenuineBinary => genuine_binaries += 1,
            BlobInspection::DisguisedText(blob) => {
                let text = String::from_utf8_lossy(&blob);
                let sub = check_text(engine, &text, Some(path), privacy);
                report.scanned_hunks = report.scanned_hunks.saturating_add(sub.scanned_hunks);
                report.findings.extend(sub.findings);
                if let Some(q) = vault {
                    append_plain_vault_findings(q, &text, Some(path), &mut report)?;
                }
            }
        }
    }
    report.skipped_binaries = genuine_binaries;
    Ok((report, vault.is_some()))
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
    strip_scissor: bool,
) -> Result<(CheckReport, bool), String> {
    let (mut report, vault_text) = if strip_scissor {
        (
            check_commit_message(engine, raw, privacy),
            strip_git_commit_comments(raw),
        )
    } else {
        (
            check_text(engine, raw, Some("COMMIT_EDITMSG"), privacy),
            raw.to_owned(),
        )
    };
    if let Some(q) = vault {
        append_plain_vault_findings(q, &vault_text, Some("COMMIT_EDITMSG"), &mut report)?;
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
        concat!(
            "# .git/hooks/pre-commit\n",
            "#!/usr/bin/env sh\n",
            "exec broxy check --staged\n\n",
            "# .git/hooks/commit-msg\n",
            "#!/usr/bin/env sh\n",
            "exec broxy check --commit-msg \"$1\"\n\n",
            "# .git/hooks/pre-push (public repo privacy check)\n",
            "#!/usr/bin/env sh\n",
            "set -eu\n",
            "ZERO=0000000000000000000000000000000000000000\n",
            "TMP=$(mktemp)\n",
            "trap 'rm -f \"$TMP\"' EXIT\n",
            "while read -r _ local_sha _ remote_sha; do\n",
            "  [ \"$local_sha\" = \"$ZERO\" ] && continue\n",
            "  if [ \"$remote_sha\" = \"$ZERO\" ]; then\n",
            "    git log -p --no-color \"$local_sha\" --not --remotes > \"$TMP\"\n",
            "  else\n",
            "    git diff --no-color \"$remote_sha..$local_sha\" > \"$TMP\"\n",
            "  fi\n",
            "  broxy check --diff --privacy \"$TMP\"\n",
            "done"
        )
    ));
}
