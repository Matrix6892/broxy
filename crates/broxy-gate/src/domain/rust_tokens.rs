//! Count keyword tokens and fplint pragmas in Rust source without false matches in literals.
fn is_rust_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{0009}'..='\u{000D}'
            | '\u{0020}'
            | '\u{0085}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

fn split_non_doc_comment(source: &str) -> Option<&str> {
    if source.starts_with("//") {
        let is_doc = source.starts_with("//!")
            || (source.starts_with("///") && !source.starts_with("////"));
        if is_doc {
            return None;
        }
        return split_comment(source).map(|(_, after)| after);
    }
    if source.starts_with("/*") {
        let is_doc = source.starts_with("/*!")
            || (source.starts_with("/**")
                && !source.starts_with("/**/")
                && !source.starts_with("/***"));
        if is_doc {
            return None;
        }
        return split_comment(source).map(|(_, after)| after);
    }
    None
}

fn skip_shebang(source: &str) -> &str {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let Some(mut rest) = source.strip_prefix("#!") else {
        return source;
    };
    loop {
        rest = rest.trim_start_matches(is_rust_whitespace);
        if let Some(after) = split_non_doc_comment(rest) {
            rest = after;
        } else {
            break;
        }
    }
    if rest.starts_with('[') {
        return source;
    }
    source
        .strip_prefix("#!")
        .and_then(|s| s.split_once('\n'))
        .map_or("", |(_, tail)| tail)
}

fn split_comment(source: &str) -> Option<(&str, &str)> {
    if let Some(line) = source.strip_prefix("//") {
        let (body, rest) = line.split_once('\n').unwrap_or((line, ""));
        return Some((body, rest));
    }
    let rest = source.strip_prefix("/*")?;
    let mut cursor = rest;
    let mut depth = 1usize;
    while let Some(index) = cursor.find(['/', '*']) {
        cursor = cursor.get(index..)?;
        if let Some(next) = cursor.strip_prefix("*/") {
            depth -= 1;
            if depth == 0 {
                let body_len = rest.len().saturating_sub(cursor.len());
                let body = rest.get(..body_len).unwrap_or("");
                return Some((body, next));
            }
            cursor = next;
        } else if let Some(next) = cursor.strip_prefix("/*") {
            depth += 1;
            cursor = next;
        } else {
            cursor = cursor.get(1..)?;
        }
    }
    Some((rest, ""))
}

fn skip_raw(source: &str) -> Option<&str> {
    let suffix = ["br", "cr", "r"]
        .iter()
        .find_map(|s| source.strip_prefix(s))?;
    let rest = suffix.trim_start_matches('#');
    let body = rest.strip_prefix('"')?;
    let hashes = suffix.get(..suffix.len() - rest.len())?;
    let delimiter = format!("\"{hashes}");
    Some(body.split_once(&delimiter).map_or("", |(_, tail)| tail))
}

fn skip_string(source: &str) -> Option<&str> {
    let mut chars = source.strip_prefix('"')?.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => break,
            '\\' => {
                chars.next();
            }
            _ => (),
        }
    }
    Some(chars.as_str())
}

fn skip_char(source: &str) -> Option<&str> {
    let mut chars = source.strip_prefix('\'')?.chars();
    match chars.next()? {
        '\\' => match chars.next()? {
            'x' => {
                let _ = (chars.next()?, chars.next()?);
            }
            'u' => {
                if chars.next()? != '{' {
                    return None;
                }
                let tail = chars.as_str();
                let (_, after) = tail.split_once('}')?;
                return after.strip_prefix('\'');
            }
            _ => (),
        },
        '\'' | '\n' | '\r' => return None,
        _ => (),
    }
    chars.as_str().strip_prefix('\'')
}

pub fn unsafe_count(source: &str) -> usize {
    let mut rest_src = skip_shebang(source);
    let mut count = 0;
    while let Some(first) = rest_src.chars().next() {
        if let Some((_, rest)) = split_comment(rest_src) {
            rest_src = rest;
        } else if let Some(rest) = skip_raw(rest_src)
            .or_else(|| skip_string(rest_src))
            .or_else(|| skip_char(rest_src))
        {
            rest_src = rest;
        } else if let Some(rest) = rest_src.strip_prefix("r#") {
            rest_src = rest.trim_start_matches(identifier);
        } else if identifier(first) {
            let rest = rest_src.trim_start_matches(identifier);
            if rest_src.strip_suffix(rest) == Some("unsafe") {
                count += 1;
            }
            rest_src = rest;
        } else {
            rest_src = rest_src.get(first.len_utf8()..).unwrap_or("");
        }
    }
    count
}

pub fn fplint_allow_count(source: &str) -> usize {
    let mut rest_src = skip_shebang(source);
    let mut count = 0;
    while let Some(first) = rest_src.chars().next() {
        if let Some((body, rest)) = split_comment(rest_src) {
            count += count_pragmas_in_comment(body);
            rest_src = rest;
        } else if let Some(rest) = skip_raw(rest_src)
            .or_else(|| skip_string(rest_src))
            .or_else(|| skip_char(rest_src))
        {
            rest_src = rest;
        } else if identifier(first) {
            rest_src = rest_src.trim_start_matches(identifier);
        } else {
            rest_src = rest_src.get(first.len_utf8()..).unwrap_or("");
        }
    }
    count
}

fn count_pragmas_in_comment(mut body: &str) -> usize {
    let mut count = 0;
    while let Some(pos) = body.find("fplint:") {
        let after = body.get(pos + "fplint:".len()..).unwrap_or("");
        if after.trim_start().starts_with("allow(") {
            count += 1;
        }
        body = after;
    }
    count
}

fn identifier(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric() || c == '_';
    }
    super::xid::BOUNDARIES.partition_point(|start| *start <= u32::from(c)) % 2 == 1
}
