//! Strict timestamp and log-level prefix parsers for routine telemetry and scrubbing.

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TelemetryLevel {
    Info,
    Debug,
    Trace,
}

impl TelemetryLevel {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
            Self::Trace => "TRACE",
        }
    }
}

pub(super) fn strip_eol(raw: &str) -> Option<&str> {
    let line = raw.strip_suffix('\n')?;
    Some(line.strip_suffix('\r').unwrap_or(line))
}

pub(super) fn is_leveled_log_line(raw: &str) -> bool {
    let trimmed = raw.trim_start_matches([' ', '\t']);
    let body = strip_strict_timestamp(trimmed).map_or(trimmed, |(_, rest)| rest);
    has_log_level_prefix(body)
}

pub(super) fn split_routine_telemetry_prefix(raw: &str) -> Option<(Option<&str>, TelemetryLevel, &str)> {
    let line = strip_eol(raw)?;
    let trimmed = line.trim_start_matches(' ');
    let (timestamp, rest) = match strip_strict_timestamp(trimmed) {
        Some((ts, after)) => (Some(ts), after),
        None => (None, trimmed),
    };
    let (level, body) = if let Some(b) = rest
        .strip_prefix("INFO ")
        .or_else(|| rest.strip_prefix("[INFO] "))
    {
        (TelemetryLevel::Info, b)
    } else if let Some(b) = rest
        .strip_prefix("DEBUG ")
        .or_else(|| rest.strip_prefix("[DEBUG] "))
    {
        (TelemetryLevel::Debug, b)
    } else {
        let b = rest
            .strip_prefix("TRACE ")
            .or_else(|| rest.strip_prefix("[TRACE] "))?;
        (TelemetryLevel::Trace, b)
    };
    let clean_body = body.trim_start_matches(' ');
    (!clean_body.is_empty()).then_some((timestamp, level, clean_body))
}

fn strip_strict_timestamp(s: &str) -> Option<(&str, &str)> {
    let (tok, rest) = s.split_once(' ')?;
    if is_strict_iso_or_time(tok) {
        return Some((tok, rest.trim_start_matches(' ')));
    }
    if is_iso_date(tok)
        && let Some((time_tok, tail)) = rest.split_once(' ')
        && is_time_of_day(time_tok)
    {
        let ts_len = tok.len().checked_add(1)?.checked_add(time_tok.len())?;
        return Some((s.get(..ts_len)?, tail.trim_start_matches(' ')));
    }
    None
}

fn is_strict_iso_or_time(tok: &str) -> bool {
    let b = tok.as_bytes();
    if b.len() >= 19 && b.get(10) == Some(&b'T') {
        let date = tok.get(..10).unwrap_or("");
        let time = tok.get(11..).unwrap_or("");
        return is_iso_date(date) && is_time_of_day(time);
    }
    is_time_of_day(tok)
}

fn is_iso_date(tok: &str) -> bool {
    let b = tok.as_bytes();
    b.len() == 10
        && b.get(4) == Some(&b'-')
        && b.get(7) == Some(&b'-')
        && is_digits(b.get(0..4))
        && is_digits(b.get(5..7))
        && is_digits(b.get(8..10))
}

fn is_time_of_day(tok: &str) -> bool {
    let b = tok.as_bytes();
    b.len() >= 8
        && b.get(2) == Some(&b':')
        && b.get(5) == Some(&b':')
        && is_digits(b.get(0..2))
        && is_digits(b.get(3..5))
        && is_digits(b.get(6..8))
        && is_timestamp_tail(tok.get(8..).unwrap_or(""))
}

fn is_digits(slice: Option<&[u8]>) -> bool {
    slice.is_some_and(|s| !s.is_empty() && s.iter().all(u8::is_ascii_digit))
}

fn is_timestamp_tail(tail: &str) -> bool {
    let rest = if let Some(after_dot) = tail.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if frac_len == 0 || frac_len > 9 {
            return false;
        }
        after_dot.get(frac_len..).unwrap_or("")
    } else {
        tail
    };
    if rest.is_empty() || rest == "Z" {
        return true;
    }
    let Some(off) = rest.strip_prefix(['+', '-']) else {
        return false;
    };
    let ob = off.as_bytes();
    ob.len() == 5 && ob.get(2) == Some(&b':') && is_digits(ob.get(0..2)) && is_digits(ob.get(3..5))
}

fn has_log_level_prefix(s: &str) -> bool {
    const LEVELS: &[&str] = &[
        "INFO", "DEBUG", "TRACE", "WARN", "WARNING", "ERROR", "FATAL", "CRIT", "CRITICAL",
    ];
    let (candidate, after) = if let Some(inner) = s.strip_prefix('[') {
        let Some((lvl, tail)) = inner.split_once(']') else {
            return false;
        };
        (lvl, tail)
    } else {
        let cut = s.bytes().take_while(u8::is_ascii_uppercase).count();
        (s.get(..cut).unwrap_or(""), s.get(cut..).unwrap_or(""))
    };
    LEVELS.contains(&candidate)
        && (after.starts_with(' ') || after.starts_with(':') || after.starts_with('\t'))
}
