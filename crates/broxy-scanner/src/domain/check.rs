//! High-precision block-only leak checker for Git diffs and plain text.
//! Zero-Trace by construction: [`CheckFinding`] never stores secret bytes,
//! matched snippets, or vault handle identifiers.

use super::config::{ScanPolicy, ScanToggle};
use super::diff::{ParsedDiff, parse_unified_diff};
use super::fingerprint::find_fingerprint_spans;
use super::patterns::{DetectedSpan, ScannerEngine};
use broxy_vault::{RefKind, extract_handles};
use core::net::IpAddr;

/// Controls whether local environment fingerprints are flagged alongside secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyMode {
    /// Only high-confidence secrets, private keys, JWTs, and leaked Broxy handles.
    Off,
    /// Also flag local user paths, private/CGNAT IPs, and internal domains.
    PublicRepo,
}

/// Closed taxonomy of findings emitted by [`check_text`] and [`check_parsed_diff`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingKind {
    Secret,
    Pem,
    Jwt,
    BroxyHandle,
    PrivacyPath,
    PrivacyIp,
    PrivacyHost,
    VaultSecret,
}

impl FindingKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Pem => "pem_private_key",
            Self::Jwt => "jwt",
            Self::BroxyHandle => "broxy_handle",
            Self::PrivacyPath => "privacy_path",
            Self::PrivacyIp => "privacy_ip",
            Self::PrivacyHost => "privacy_host",
            Self::VaultSecret => "vault_secret",
        }
    }
}

/// One redacted finding coordinate. Contains zero secret material or snippets.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CheckFinding {
    pub path: Option<String>,
    pub line: usize,
    pub kind: FindingKind,
}

/// Deterministic summary of a block-only leak check.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckReport {
    pub findings: Vec<CheckFinding>,
    pub scanned_hunks: usize,
    pub skipped_binaries: usize,
}

impl CheckReport {
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    pub fn sort_and_dedup(&mut self) {
        self.findings.sort();
        self.findings.dedup();
    }
}

/// Checks raw plain text (stdin or file contents) for high-confidence leaks.
#[must_use]
pub fn check_text(
    engine: &ScannerEngine,
    text: &str,
    path: Option<&str>,
    privacy: PrivacyMode,
) -> CheckReport {
    let mut report = CheckReport {
        findings: Vec::new(),
        scanned_hunks: usize::from(!text.is_empty()),
        skipped_binaries: 0,
    };
    let line_starts = compute_line_starts(text);
    collect_findings(engine, text, privacy, |start, _end, kind| {
        report.findings.push(CheckFinding {
            path: path.map(str::to_owned),
            line: line_number_at(&line_starts, start),
            kind,
        });
    });
    report.sort_and_dedup();
    report
}

/// Checks a Git commit message (`COMMIT_EDITMSG` or `-m`), ignoring comment lines (`#`)
/// and any diff preview below the Git scissor marker (`# ------------------------ >8 ------------------------`).
#[must_use]
pub fn check_commit_message(
    engine: &ScannerEngine,
    raw: &str,
    privacy: PrivacyMode,
) -> CheckReport {
    let visible = strip_git_commit_comments(raw);
    check_text(engine, &visible, Some("COMMIT_EDITMSG"), privacy)
}

/// Strips Git comment lines while preserving original 1-based line numbers for findings.
#[must_use]
pub fn strip_git_commit_comments(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.starts_with("# ------------------------ >8 ------------------------") {
            break;
        }
        if trimmed.starts_with('#') {
            if line.ends_with('\n') {
                out.push('\n');
            }
        } else {
            out.push_str(line);
        }
    }
    out
}

/// Parses and checks a unified diff with hunk-context awareness.
#[must_use]
pub fn check_diff(engine: &ScannerEngine, raw: &[u8], privacy: PrivacyMode) -> CheckReport {
    let parsed = parse_unified_diff(raw);
    check_parsed_diff(engine, &parsed, privacy)
}

/// Checks an already-parsed unified diff, reporting only findings touching added (`+`) lines.
#[must_use]
pub fn check_parsed_diff(
    engine: &ScannerEngine,
    diff: &ParsedDiff,
    privacy: PrivacyMode,
) -> CheckReport {
    let mut report = CheckReport {
        findings: Vec::new(),
        scanned_hunks: diff.hunks.len(),
        skipped_binaries: diff.skipped_binaries,
    };
    for hunk in &diff.hunks {
        collect_findings(engine, &hunk.post_text, privacy, |start, end, kind| {
            if let Some(file_line) = hunk.added_line_for_span(start..end) {
                report.findings.push(CheckFinding {
                    path: Some(hunk.path.clone()),
                    line: file_line,
                    kind,
                });
            }
        });
    }
    report.sort_and_dedup();
    report
}

fn secret_only_policy() -> ScanPolicy {
    ScanPolicy {
        secrets: ScanToggle::Enabled,
        pass_by_ref: ScanToggle::Disabled,
        fingerprint: ScanToggle::Disabled,
        entropy_min_len: usize::MAX,
        entropy_threshold_milli: u32::MAX,
    }
}

fn collect_findings(
    engine: &ScannerEngine,
    text: &str,
    privacy: PrivacyMode,
    mut emit: impl FnMut(usize, usize, FindingKind),
) {
    let policy = secret_only_policy();
    for span in engine.find_spans(text, &policy) {
        if let Some(kind) = classify_secret_span(text, span) {
            emit(span.start, span.end, kind);
        }
    }
    for handle in extract_handles(text) {
        emit(handle.start, handle.end, FindingKind::BroxyHandle);
    }
    if matches!(privacy, PrivacyMode::PublicRepo) {
        for span in find_fingerprint_spans(text) {
            if let Some(kind) = classify_privacy_span(text, span) {
                emit(span.start, span.end, kind);
            }
        }
    }
}

fn classify_secret_span(text: &str, span: DetectedSpan) -> Option<FindingKind> {
    match span.kind {
        RefKind::Pem => Some(FindingKind::Pem),
        RefKind::Jwt => Some(FindingKind::Jwt),
        RefKind::Secret if is_high_confidence_secret(text, span) => Some(FindingKind::Secret),
        RefKind::Secret
        | RefKind::Sha256
        | RefKind::Hash
        | RefKind::Uuid
        | RefKind::Log
        | RefKind::Env => None,
    }
}

fn is_high_confidence_secret(text: &str, span: DetectedSpan) -> bool {
    let value = text.get(span.start..span.end).unwrap_or("");
    if value.is_empty() {
        return false;
    }
    if span.context_start == span.start {
        return !is_non_secret_digest_alias(value);
    }
    let prefix = text.get(span.context_start..span.start).unwrap_or("");
    let quoted = prefix.ends_with(['"', '\'']);
    if quoted {
        return true;
    }
    let lower_prefix = prefix.to_ascii_lowercase();
    if lower_prefix.starts_with("bearer ") || lower_prefix.starts_with("basic ") {
        return !looks_like_code_expr(value);
    }
    if prefix.ends_with('=') && !prefix.ends_with(" =") && !looks_like_code_expr(value) {
        return true;
    }
    if prefix.ends_with(": ") && is_yaml_or_config_secret_value(value) {
        return true;
    }
    false
}

fn is_yaml_or_config_secret_value(value: &str) -> bool {
    if value.len() < 8 || looks_like_code_expr(value) {
        return false;
    }
    if value.starts_with(['$', '<', '['])
        || value.starts_with("{{")
        || value.ends_with([',', ';'])
        || value.starts_with("Option<")
        || value.starts_with("Result<")
        || value.starts_with("Vec<")
        || value.starts_with("HashMap<")
        || value.starts_with("Promise<")
        || value.starts_with("Optional<")
    {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "string"
            | "number"
            | "boolean"
            | "object"
            | "unknown"
            | "optional"
            | "nullable"
            | "required"
            | "undefined"
            | "changeme"
            | "placeholder"
            | "redacted"
            | "disabled"
    ) {
        return false;
    }
    let has_digit_or_sym = value.bytes().any(|b| {
        b.is_ascii_digit()
            || matches!(
                b,
                b'!' | b'@' | b'#' | b'$' | b'%' | b'^' | b'*' | b'_' | b'-' | b'+' | b'/' | b'='
            )
    });
    let has_alpha = value.bytes().any(|b| b.is_ascii_alphabetic());
    (has_alpha && has_digit_or_sym) || value.len() >= 16
}

fn is_non_secret_digest_alias(value: &str) -> bool {
    value
        .strip_prefix("sha256-")
        .is_some_and(|tail| tail.len() < 16)
}

fn looks_like_code_expr(value: &str) -> bool {
    value.starts_with(':')
        || value.contains("::")
        || value.contains('(')
        || value.contains("...")
        || value.contains('`')
        || value.ends_with('?')
}

fn classify_privacy_span(text: &str, span: DetectedSpan) -> Option<FindingKind> {
    if span.kind != RefKind::Env {
        return None;
    }
    let value = text.get(span.start..span.end).unwrap_or("");
    if value.parse::<IpAddr>().is_ok() {
        return Some(FindingKind::PrivacyIp);
    }
    let lower = value.to_ascii_lowercase();
    let internal_host = [
        ".internal",
        ".local",
        ".lan",
        ".corp",
        ".home.arpa",
        ".ts.net",
        ".localdomain",
        ".intranet",
    ]
    .iter()
    .any(|suffix| lower.ends_with(suffix));
    if internal_host {
        Some(FindingKind::PrivacyHost)
    } else {
        Some(FindingKind::PrivacyPath)
    }
}

fn compute_line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0];
    for (idx, b) in text.bytes().enumerate() {
        if b == b'\n' && idx + 1 < text.len() {
            starts.push(idx + 1);
        }
    }
    starts
}

fn line_number_at(line_starts: &[usize], byte_offset: usize) -> usize {
    match line_starts.binary_search(&byte_offset) {
        Ok(idx) => idx + 1,
        Err(idx) => idx.max(1),
    }
}
