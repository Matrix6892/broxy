//! Closed-world frame code, repo path, and excerpt validators matching `broxy-logzoom`.

use broxy_proxy::shell::redaction::Surface;
use broxy_scanner::ScanPolicy;
use broxy_vault::{MonotonicClock, Vault, VaultConfig};

use super::FrameCategory;
use super::super::stream::scanner_engine;

const MAX_EXCERPT_BYTES: usize = 160;

pub(super) fn is_valid_code(category: FrameCategory, code: &str) -> bool {
    match category {
        FrameCategory::Signal => matches!(code, "SIGSEGV" | "OOM"),
        FrameCategory::Rustc => code
            .strip_prefix('E')
            .is_some_and(|d| d.len() == 4 && d.bytes().all(|b| b.is_ascii_digit())),
        FrameCategory::Test => matches!(code, "TEST_FAILED" | "ASSERTION_FAILED"),
        FrameCategory::Os => is_valid_os_code(code),
        FrameCategory::Parse => matches!(
            code,
            "SYNTAX_ERROR"
                | "VALUE_ERROR"
                | "KEY_ERROR"
                | "TYPE_ERROR"
                | "IMPORT_ERROR"
                | "RUNTIME_ERROR"
                | "ZERO_DIVISION"
                | "JSON_PARSE"
                | "YAML_PARSE"
                | "TOML_PARSE"
                | "SQL_PARSE"
        ),
        FrameCategory::Http => code
            .strip_prefix("HTTP_")
            .filter(|d| d.len() == 3 && d.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|d| d.parse::<u16>().ok())
            .is_some_and(|n| (400..=599).contains(&n)),
        FrameCategory::Unclassified => code == "UNCLASSIFIED",
    }
}

fn is_valid_os_code(code: &str) -> bool {
    if let Some(digits) = code.strip_prefix("OS_ERR_") {
        return !digits.is_empty()
            && digits.len() <= 5
            && digits.bytes().all(|b| b.is_ascii_digit())
            && digits.bytes().any(|b| b != b'0');
    }
    matches!(
        code,
        "ECONNREFUSED"
            | "ECONNRESET"
            | "ETIMEDOUT"
            | "ENOTFOUND"
            | "EHOSTUNREACH"
            | "ENETUNREACH"
            | "ECONNABORTED"
            | "EAI_AGAIN"
            | "EACCES"
            | "ENOENT"
            | "EISDIR"
            | "EPIPE"
            | "EADDRINUSE"
            | "ENOSPC"
            | "ENOMEM"
            | "EMFILE"
            | "CMD_NOT_FOUND"
    )
}

pub(super) fn is_safe_repo_path(path: &str) -> bool {
    if path.is_empty()
        || path.len() > 64
        || path.starts_with(['/', '~', '$', '.'])
        || path.contains("..")
        || path.contains(['\\', '@', ':'])
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        return false;
    }
    const ROOTS: &[&str] = &[
        "src/",
        "crates/",
        "tests/",
        "tools/",
        "docs/",
        "config/",
        "scripts/",
        "app/",
        "lib/",
        "pkg/",
        "cmd/",
        "migrations/",
    ];
    const EXTS: &[&str] = &[
        ".rs", ".py", ".ts", ".js", ".go", ".toml", ".yaml", ".yml", ".json", ".sql", ".sh", ".md",
    ];
    ROOTS.iter().any(|r| path.starts_with(r))
        || (!path.contains('/') && EXTS.iter().any(|e| path.ends_with(e)))
}

pub(super) fn is_valid_excerpt(
    category: FrameCategory,
    excerpt: Option<&str>,
    scan_excerpts: bool,
) -> bool {
    match (category, excerpt) {
        (FrameCategory::Signal | FrameCategory::Http, Some(_))
        | (FrameCategory::Unclassified, None) => false,
        (
            FrameCategory::Signal
            | FrameCategory::Http
            | FrameCategory::Rustc
            | FrameCategory::Test
            | FrameCategory::Os
            | FrameCategory::Parse,
            None,
        ) => true,
        (
            FrameCategory::Rustc
            | FrameCategory::Test
            | FrameCategory::Os
            | FrameCategory::Parse
            | FrameCategory::Unclassified,
            Some(text),
        ) => is_clean_excerpt(text, scan_excerpts),
    }
}

fn is_clean_excerpt(text: &str, scan_excerpts: bool) -> bool {
    if text.is_empty()
        || text.len() > MAX_EXCERPT_BYTES
        || text.chars().any(char::is_control)
        || text.contains("{{ref:")
        || text.contains("-----BEGIN")
        || text.contains("-----END")
    {
        return false;
    }
    if !scan_excerpts {
        return true;
    }
    let Ok(engine) = scanner_engine() else {
        return false;
    };
    let Ok(mut vault) = Vault::new(VaultConfig::default()) else {
        return false;
    };
    let clock = MonotonicClock::new();
    Surface::Local
        .content(engine, &ScanPolicy::default(), &mut vault, text, clock.now_ms())
        .is_ok_and(|redacted| redacted == text)
}
