//! Sanitized Git subprocess helpers for `broxy check` and `broxy doctor`.
//! Uses NUL-delimited `--numstat -z` and bounded `git cat-file blob` reads so
//! quoted/octal/space-containing filenames and oversized disguised blobs never escape.

use super::super::guarded::sanitize_child_env;
use broxy_ast::CommitIndexScope;
use broxy_ops::read_bounded;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub(super) const MAX_CHECK_INPUT_BYTES: usize = 16 * 1024 * 1024;
pub(super) const MAX_BINARY_BLOB_INSPECT_BYTES: usize = 2 * 1024 * 1024;

pub(super) enum BlobInspection {
    GenuineBinary,
    DisguisedText(Vec<u8>),
}

fn git_cmd(repo_dir: Option<&Path>) -> Command {
    let mut cmd = Command::new("git");
    sanitize_child_env(&mut cmd);
    if let Some(dir) = repo_dir {
        cmd.current_dir(dir);
    }
    cmd
}

/// Reads the unified diff for the requested commit scope with strict byte bounds.
pub(super) fn read_git_diff(
    repo_dir: Option<&Path>,
    scope: &CommitIndexScope,
) -> Result<Vec<u8>, String> {
    let args = diff_args(repo_dir, scope);
    let mut child = git_cmd(repo_dir)
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to run git diff: {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "git diff stdout unavailable".to_owned())?;
    let data = read_bounded(stdout, MAX_CHECK_INPUT_BYTES + 1)
        .map_err(|e| format!("failed to read git diff: {e}"))?;
    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for git diff: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let msg = stderr.trim();
        return Err(if msg.is_empty() {
            "git diff failed".into()
        } else {
            format!("git diff failed: {msg}")
        });
    }
    if data.len() > MAX_CHECK_INPUT_BYTES {
        return Err("git diff exceeds maximum check size (16 MiB)".into());
    }
    Ok(data)
}

/// Uses NUL-delimited `git diff --numstat -z` to list exact binary destination paths
/// without Git quoting, octal escapes, or `" and "` ambiguity.
pub(super) fn list_binary_paths(
    repo_dir: Option<&Path>,
    scope: &CommitIndexScope,
) -> Result<Vec<String>, String> {
    let mut args = numstat_args(repo_dir, scope);
    args.push("--numstat".into());
    args.push("-z".into());
    let output = git_cmd(repo_dir)
        .args(&args)
        .output()
        .map_err(|e| format!("failed to run git diff --numstat -z: {e}"))?;
    if !output.status.success() {
        return Err("git diff --numstat -z failed".into());
    }
    Ok(parse_numstat_z_binary_paths(&output.stdout))
}

/// Inspects a staged or worktree binary-flagged path with bounded streaming I/O.
/// Fails closed if a disguised text blob exceeds 2 MiB or cannot be read.
pub(super) fn inspect_binary_path(
    repo_dir: Option<&Path>,
    scope: &CommitIndexScope,
    path: &str,
) -> Result<BlobInspection, String> {
    let bytes = match scope {
        CommitIndexScope::StagedOnly | CommitIndexScope::PrecededByStaging => {
            read_staged_blob_bounded(repo_dir, path)?
        }
        CommitIndexScope::AllTracked | CommitIndexScope::Paths(_) => {
            let full = repo_dir.map_or_else(|| PathBuf::from(path), |d| d.join(path));
            if !full.exists() {
                return Ok(BlobInspection::GenuineBinary);
            }
            let file = fs::File::open(&full)
                .map_err(|e| format!("failed to read binary-flagged path {path}: {e}"))?;
            read_bounded(file, MAX_BINARY_BLOB_INSPECT_BYTES + 1)
                .map_err(|e| format!("failed to read binary-flagged path {path}: {e}"))?
        }
    };
    if bytes.contains(&0u8) {
        return Ok(BlobInspection::GenuineBinary);
    }
    if bytes.len() > MAX_BINARY_BLOB_INSPECT_BYTES {
        return Err(format!(
            "binary-flagged text blob `{path}` exceeds 2 MiB check limit"
        ));
    }
    Ok(BlobInspection::DisguisedText(bytes))
}

fn read_staged_blob_bounded(repo_dir: Option<&Path>, path: &str) -> Result<Vec<u8>, String> {
    let check_exists = git_cmd(repo_dir)
        .args(["cat-file", "-e", &format!(":{path}")])
        .output()
        .map_err(|e| format!("failed to inspect staged blob `{path}`: {e}"))?;
    if !check_exists.status.success() {
        // Staged deletion has no index blob to scan.
        return Ok(vec![0u8]);
    }
    let mut child = git_cmd(repo_dir)
        .args(["cat-file", "blob", &format!(":{path}")])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to read staged blob `{path}`: {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "git cat-file stdout unavailable".to_owned())?;
    let bytes = read_bounded(stdout, MAX_BINARY_BLOB_INSPECT_BYTES + 1)
        .map_err(|e| format!("failed to stream staged blob `{path}`: {e}"))?;
    let status = child
        .wait()
        .map_err(|e| format!("failed waiting for git cat-file: {e}"))?;
    if !status.success() && bytes.len() <= MAX_BINARY_BLOB_INSPECT_BYTES {
        return Err(format!("git cat-file blob failed for `{path}`"));
    }
    Ok(bytes)
}

/// Resolves Git's effective hook directory (supporting linked worktrees and `core.hooksPath`).
pub(crate) fn effective_hooks_dir(repo_dir: Option<&Path>) -> Option<PathBuf> {
    let output = git_cmd(repo_dir)
        .args(["rev-parse", "--git-path", "hooks"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if raw.is_empty() {
        return None;
    }
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        Some(path)
    } else {
        Some(repo_dir.map_or(path.clone(), |d| d.join(&path)))
    }
}

/// Returns true when the named hook in Git's effective hook directory is executable and
/// contains a non-comment invocation of `broxy` + `check`.
pub(crate) fn has_broxy_hook(hooks_dir: &Path, name: &str) -> bool {
    let path = hooks_dir.join(name);
    let is_exec = fs::metadata(&path).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0);
    if !is_exec {
        return false;
    }
    let Ok(body) = fs::read_to_string(&path) else {
        return false;
    };
    body.lines().any(|line| {
        let trimmed = line.trim();
        !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && trimmed.contains("check")
            && (trimmed.contains("broxy") || trimmed.contains("--staged") || trimmed.contains("--commit-msg"))
    })
}

fn has_head_commit(repo_dir: Option<&Path>) -> bool {
    git_cmd(repo_dir)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn diff_args(repo_dir: Option<&Path>, scope: &CommitIndexScope) -> Vec<String> {
    let mut args = numstat_args(repo_dir, scope);
    args.push("--no-color".into());
    args.push("--unified=3".into());
    if let CommitIndexScope::Paths(paths) = scope {
        args.push("--".into());
        args.extend(paths.iter().cloned());
    }
    args
}

fn numstat_args(repo_dir: Option<&Path>, scope: &CommitIndexScope) -> Vec<String> {
    let mut args = vec!["diff".to_owned()];
    match scope {
        CommitIndexScope::StagedOnly | CommitIndexScope::PrecededByStaging => {
            args.push("--cached".into());
        }
        CommitIndexScope::AllTracked | CommitIndexScope::Paths(_) => {
            if has_head_commit(repo_dir) {
                args.push("HEAD".into());
            } else {
                args.push("--cached".into());
            }
        }
    }
    args
}

fn parse_numstat_z_binary_paths(raw: &[u8]) -> Vec<String> {
    let mut paths = Vec::new();
    let mut parts = raw.split(|&b| b == 0u8);
    while let Some(record) = parts.next() {
        if record.is_empty() {
            continue;
        }
        let Some(rest) = record.strip_prefix(b"-\t-\t") else {
            // Non-binary entry; still skip rename target record if path field was empty.
            if record.ends_with(b"\t") {
                let _old = parts.next();
                let _new = parts.next();
            }
            continue;
        };
        if rest.is_empty() {
            let _old = parts.next();
            if let Some(new_path) = parts.next()
                && !new_path.is_empty()
            {
                paths.push(String::from_utf8_lossy(new_path).into_owned());
            }
        } else {
            paths.push(String::from_utf8_lossy(rest).into_owned());
        }
    }
    paths
}
