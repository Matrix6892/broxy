//! Zero-allocation HTTP 4xx/5xx status detector with delimiter, zero-counter, and unit guards.

use super::zero_count_at;

pub(super) fn detect_http(line: &str, lower: &str, mut emit: impl FnMut(&'static str, String)) {
    let mut cursor = 0usize;
    let mut cur = next_token(line, &mut cursor);
    let mut next_opt = next_token(line, &mut cursor);
    let mut after_opt = next_token(line, &mut cursor);
    while let Some((c_start, c_end, raw_tok)) = cur {
        let stripped = raw_tok.trim_start_matches(':');
        if let Some((k, v)) = stripped.split_once(['=', ':'])
            && is_http_key(k)
            && let Some((code, clean_v)) = parse_http_err(v)
            && !span_zero_counted(line, lower, c_start, clean_v)
        {
            emit("http", format!("HTTP_{code}"));
        } else {
            let label = stripped.trim_end_matches([':', '=']);
            let explicit_sep = stripped.ends_with([':', '=']);
            if is_http_label(label)
                && let Some((n_start, n_end, next_raw)) = next_opt
                && is_label_value_gap(line.get(c_end..n_start).unwrap_or(""))
            {
                let (val_end, val_tok, follow_opt, has_sep) = if matches!(next_raw, ":" | "=")
                    && let Some((a_start, a_end, a_tok)) = after_opt
                    && is_label_value_gap(line.get(n_end..a_start).unwrap_or(""))
                {
                    (a_end, a_tok, peek_token(line, cursor), true)
                } else {
                    let sep = explicit_sep || next_raw.starts_with([':', '=']);
                    (
                        n_end,
                        next_raw.trim_start_matches([':', '=']),
                        after_opt,
                        sep,
                    )
                };
                let skip_unit = label.eq_ignore_ascii_case("status")
                    && !has_sep
                    && follow_opt.is_some_and(|(f_start, _, f_tok)| {
                        line.get(val_end..f_start)
                            .is_some_and(|gap| gap.chars().all(char::is_whitespace))
                            && is_non_http_unit(f_tok)
                    });
                if !skip_unit
                    && let Some((code, clean_next)) = parse_http_err(val_tok)
                    && !span_zero_counted(line, lower, c_start, clean_next)
                {
                    emit("http", format!("HTTP_{code}"));
                }
            }
        }
        cur = next_opt;
        next_opt = after_opt;
        after_opt = next_token(line, &mut cursor);
    }
}

fn is_http_delim(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            ',' | ';' | '|' | '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\'' | '`'
        )
}

fn is_label_value_gap(gap: &str) -> bool {
    gap.chars()
        .all(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '[' | '(' | '{'))
}

fn next_token<'a>(line: &'a str, cursor: &mut usize) -> Option<(usize, usize, &'a str)> {
    let (start, end, tok) = peek_token(line, *cursor)?;
    *cursor = end;
    Some((start, end, tok))
}

fn peek_token(line: &str, cursor: usize) -> Option<(usize, usize, &str)> {
    let rest = line.get(cursor..)?;
    let skip = rest
        .char_indices()
        .find(|(_, c)| !is_http_delim(*c))
        .map(|(i, _)| i)?;
    let start = cursor + skip;
    let body = line.get(start..)?;
    let len = body
        .char_indices()
        .find(|(_, c)| is_http_delim(*c))
        .map_or(body.len(), |(i, _)| i);
    let end = start + len;
    Some((start, end, line.get(start..end)?))
}

fn span_zero_counted(line: &str, lower: &str, start: usize, last: &str) -> bool {
    let Some(end) = line.substr_range(last).map(|r| r.end) else {
        return false;
    };
    // The counter separator follows the closing delimiters when the status is wrapped.
    let tail = line.get(end..).unwrap_or("");
    let after = tail.trim_start_matches([']', ')', '}', '"', '\'', '`']);
    let span_end = line.len() - after.len();
    span_end >= start && zero_count_at(lower, start, span_end - start)
}

pub(super) fn is_http_key(key: &str) -> bool {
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

pub(super) fn is_http_label(label: &str) -> bool {
    is_http_key(label)
        || matches!(
            label.to_ascii_lowercase().as_str(),
            "http/1.0" | "http/1.1" | "http/2" | "http/2.0" | "http/3"
        )
}

pub(super) fn parse_http_err(raw: &str) -> Option<(u16, &str)> {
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
