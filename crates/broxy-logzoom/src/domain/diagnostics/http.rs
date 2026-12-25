//! Zero-allocation HTTP 4xx/5xx status detector with zero-counter and unit guards.

use super::zero_count_at;

pub(super) fn detect_http(line: &str, lower: &str, mut emit: impl FnMut(&'static str, String)) {
    let mut words = line.split_whitespace();
    let mut cur = words.next();
    let mut next_opt = words.next();
    while let Some(raw_tok) = cur {
        let after_next = words.next();
        let trimmed = raw_tok
            .trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ',' | ';' | '\'' | '"'));
        if let Some((k, v)) = trimmed.split_once(['=', ':'])
            && is_http_key(k)
            && let Some((code, clean_v)) = parse_http_err(v)
            && !span_zero_counted(line, lower, trimmed, clean_v)
        {
            emit("http", format!("HTTP_{code}"));
        } else {
            let label = trimmed.trim_end_matches([':', '=']);
            if is_http_label(label)
                && let Some(next_raw) = next_opt
            {
                let next = next_raw.trim_matches(|c: char| {
                    matches!(
                        c,
                        '(' | ')' | '[' | ']' | ',' | ';' | ':' | '.' | '\'' | '"'
                    )
                });
                let skip_unit = label.eq_ignore_ascii_case("status")
                    && !trimmed.ends_with([':', '='])
                    && after_next.is_some_and(is_non_http_unit);
                if !skip_unit
                    && let Some((code, clean_next)) = parse_http_err(next)
                    && !span_zero_counted(line, lower, label, clean_next)
                {
                    emit("http", format!("HTTP_{code}"));
                }
            }
        }
        cur = next_opt;
        next_opt = after_next;
    }
}

fn span_zero_counted(line: &str, lower: &str, first: &str, last: &str) -> bool {
    let Some(start) = line.substr_range(first).map(|r| r.start) else {
        return false;
    };
    let Some(end) = line.substr_range(last).map(|r| r.end) else {
        return false;
    };
    end >= start && zero_count_at(lower, start, end - start)
}

fn is_http_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "http"
            | "status"
            | "http_status"
            | "http-status"
            | "status_code"
            | "status-code"
            | "http_code"
            | "http-code"
    )
}

fn is_http_label(label: &str) -> bool {
    is_http_key(label)
        || matches!(
            label.to_ascii_lowercase().as_str(),
            "http/1.0" | "http/1.1" | "http/2" | "http/2.0" | "http/3"
        )
}

fn parse_http_err(raw: &str) -> Option<(u16, &str)> {
    let clean = raw.trim_end_matches([',', ';', ':', '.', ')', ']']);
    if clean.len() != 3 || !clean.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let code = clean.parse::<u16>().ok()?;
    (400..=599).contains(&code).then_some((code, clean))
}

fn is_non_http_unit(tok: &str) -> bool {
    let clean = tok
        .trim_matches(|c: char| !c.is_ascii_alphanumeric())
        .to_ascii_lowercase();
    matches!(
        clean.as_str(),
        "ms" | "us"
            | "ns"
            | "s"
            | "sec"
            | "kb"
            | "mb"
            | "gb"
            | "b"
            | "bytes"
            | "items"
            | "rows"
            | "lines"
            | "files"
            | "tests"
            | "passed"
            | "ok"
    )
}
