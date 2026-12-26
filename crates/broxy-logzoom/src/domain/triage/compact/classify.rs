//! Closed-world routine progress and telemetry classifiers for certified online local folding.

use super::super::super::diagnostics::is_error_line;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ProgressKind {
    Compile,
    Check,
    Download,
    Downloaded,
    Fresh,
    RustTestOk,
    RustTestIgnored,
    GoPkgOk,
    PytestOk,
    PytestSkipped,
    JsTestPass,
    BuildStep,
}

impl ProgressKind {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Compile => "Compiling",
            Self::Check => "Checking",
            Self::Download => "Downloading",
            Self::Downloaded => "Downloaded",
            Self::Fresh => "Fresh",
            Self::RustTestOk | Self::JsTestPass => "test ok",
            Self::RustTestIgnored => "test ignored",
            Self::GoPkgOk => "go pkg ok",
            Self::PytestOk => "pytest ok",
            Self::PytestSkipped => "pytest skipped",
            Self::BuildStep => "build step",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TelemetryLevel {
    Info,
    Debug,
    Trace,
}

pub(super) fn go_run_name(raw: &str) -> Option<&str> {
    let line = strip_eol(raw)?;
    if line.contains("{{ref:") || is_error_line(line) {
        return None;
    }
    let name = line.strip_prefix("=== RUN")?.trim_start();
    let valid = !name.is_empty()
        && !name.contains(char::is_whitespace)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'/' | b'.'));
    valid.then_some(name)
}

pub(super) fn go_pass_matches(raw: &str, expected_name: &str) -> bool {
    let Some(line) = strip_eol(raw) else {
        return false;
    };
    if line.contains("{{ref:") || is_error_line(line) {
        return false;
    }
    let Some(rest) = line.strip_prefix("--- PASS: ") else {
        return false;
    };
    let Some((name, dur)) = rest.split_once(' ') else {
        return false;
    };
    name == expected_name
        && dur
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix("s)"))
            .is_some_and(|n| n.parse::<f64>().is_ok())
}

pub(super) fn routine_telemetry_level(raw: &str) -> Option<TelemetryLevel> {
    let line = strip_eol(raw)?;
    if line.trim().is_empty() || line.contains("{{ref:") || is_error_line(line) {
        return None;
    }
    let trimmed = strip_optional_timestamp(line.trim_start());
    if trimmed.starts_with("INFO ") || trimmed.starts_with("[INFO] ") {
        Some(TelemetryLevel::Info)
    } else if trimmed.starts_with("DEBUG ") || trimmed.starts_with("[DEBUG] ") {
        Some(TelemetryLevel::Debug)
    } else if trimmed.starts_with("TRACE ") || trimmed.starts_with("[TRACE] ") {
        Some(TelemetryLevel::Trace)
    } else {
        None
    }
}

pub(super) fn classify_progress(raw: &str) -> Option<ProgressKind> {
    let line = strip_eol(raw)?;
    if line.contains("{{ref:") || is_error_line(line) {
        return None;
    }
    let trimmed = line.trim_start_matches(' ');
    if let Some(kind) = classify_cargo_or_rust(trimmed) {
        return Some(kind);
    }
    if let Some(kind) = classify_go_pkg_or_pytest(trimmed) {
        return Some(kind);
    }
    classify_js_or_build_step(trimmed)
}

fn strip_optional_timestamp(s: &str) -> &str {
    let bytes = s.as_bytes();
    let looks_like_ts = bytes.len() >= 8
        && bytes.first().is_some_and(u8::is_ascii_digit)
        && bytes.get(1).is_some_and(u8::is_ascii_digit)
        && (bytes.get(2) == Some(&b':') || bytes.get(4) == Some(&b'-'));
    if !looks_like_ts {
        return s;
    }
    s.split_once(char::is_whitespace)
        .map_or(s, |(_, rest)| rest.trim_start())
}

fn classify_cargo_or_rust(trimmed: &str) -> Option<ProgressKind> {
    let (prefix, rest) = trimmed.split_once(' ')?;
    let valid_ident = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
    let kind = match prefix {
        "Compiling" => ProgressKind::Compile,
        "Checking" => ProgressKind::Check,
        "Downloading" => ProgressKind::Download,
        "Downloaded" => ProgressKind::Downloaded,
        "Fresh" => ProgressKind::Fresh,
        "test" => {
            if let Some(name) = rest.strip_suffix(" ... ok") {
                return (!name.is_empty() && name.bytes().all(|b| valid_ident(b) || b == b':'))
                    .then_some(ProgressKind::RustTestOk);
            }
            if let Some(name) = rest.strip_suffix(" ... ignored") {
                return (!name.is_empty() && name.bytes().all(|b| valid_ident(b) || b == b':'))
                    .then_some(ProgressKind::RustTestIgnored);
            }
            return None;
        }
        _ => return None,
    };
    let (name, version) = rest.split_once(" v")?;
    if name.is_empty() || !name.bytes().all(valid_ident) {
        return None;
    }
    let mut parts = version.split('.');
    for _ in 0..3 {
        let n = parts.next()?;
        if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    parts.next().is_none().then_some(kind)
}

fn classify_go_pkg_or_pytest(trimmed: &str) -> Option<ProgressKind> {
    let mut fields = trimmed.split_whitespace();
    if let (Some("ok"), Some(_), Some(time), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
        && (time == "(cached)"
            || time
                .strip_suffix('s')
                .is_some_and(|n| n.parse::<f64>().is_ok()))
    {
        return Some(ProgressKind::GoPkgOk);
    }
    let mut tokens = trimmed.split_whitespace();
    let first = tokens.next()?;
    let second = tokens.next()?;
    if first.contains("::") && first.split_once("::").is_some_and(|(p, _)| p.ends_with(".py")) {
        let tail_ok = tokens.next().is_none_or(|t| t.starts_with('['));
        if tail_ok && second == "PASSED" {
            return Some(ProgressKind::PytestOk);
        }
        if tail_ok && second == "SKIPPED" {
            return Some(ProgressKind::PytestSkipped);
        }
    }
    None
}

fn classify_js_or_build_step(trimmed: &str) -> Option<ProgressKind> {
    if let Some(rest) = trimmed.strip_prefix("PASS ") {
        let path = rest.split_whitespace().next().unwrap_or("");
        if [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]
            .iter()
            .any(|ext| path.ends_with(ext))
        {
            return Some(ProgressKind::JsTestPass);
        }
    }
    if trimmed.starts_with("✓ ") || trimmed.starts_with("✔ ") {
        return Some(ProgressKind::JsTestPass);
    }
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((counter, body)) = rest.split_once("] ")
        && let Some((cur, total)) = counter.split_once('/')
        && let (Ok(c), Ok(t)) = (cur.trim().parse::<usize>(), total.trim().parse::<usize>())
        && c > 0
        && c <= t
        && !body.to_ascii_lowercase().contains("warning")
    {
        return Some(ProgressKind::BuildStep);
    }
    None
}

fn strip_eol(raw: &str) -> Option<&str> {
    let line = raw.strip_suffix('\n')?;
    Some(line.strip_suffix('\r').unwrap_or(line))
}
