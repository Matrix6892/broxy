//! Only complete, positively identified progress rows can become a group.
//! An online group points to its original lines. Offline it carries each name and version.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Progress { Compile, Check, Passed }

fn row(line: &str) -> Option<(Progress, &str)> {
    let line = line.strip_suffix('\n')?;
    let line = line.strip_suffix('\r').unwrap_or(line).trim_start_matches(' ');
    let (prefix, rest) = line.split_once(' ')?;
    let valid = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
    let kind = match prefix {
        "Compiling" => Progress::Compile,
        "Checking" => Progress::Check,
        "test" => {
            let test = rest.strip_suffix(" ... ok")?;
            return (!test.is_empty() && test.bytes().all(|b| valid(b) || b == b':'))
                .then_some((Progress::Passed, test));
        }
        _ => return None,
    };
    let (name, version) = rest.split_once(" v")?;
    if name.is_empty() || !name.bytes().all(valid) { return None; }
    let mut parts = version.split('.');
    for _ in 0..3 {
        let n = parts.next()?;
        if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) { return None; }
    }
    parts.next().is_none().then_some((kind, rest))
}

pub(super) fn group(text: &str, retained: bool) -> Option<String> {
    if !text.contains(" ... ok") && !text.contains("Compiling ") && !text.contains("Checking ") {
        return None;
    }
    let mut lines = text.split_inclusive('\n').enumerate().peekable();
    let mut out = String::new();
    let mut copied = 0;
    while let Some((index, line)) = lines.next() {
        let Some((kind, _)) = row(line) else { continue };
        let range = text.substr_range(line)?;
        let mut end = range.end;
        let mut count = 1;
        while let Some((_, more)) = lines.next_if(|(_, s)| row(s).is_some_and(|(next, _)| next == kind)) {
            end += more.len();
            count += 1;
        }
        if count < 3 { continue; }
        let label = match kind {
            Progress::Compile => "Compiling",
            Progress::Check => "Checking",
            Progress::Passed => "test ok",
        };
        out.push_str(&text[copied..range.start]);
        if retained {
            out.push_str(&format!("L{}..{} {label} [x{count}]", index + 1, index + count));
        } else {
            out.push_str(label);
            for part in text[range.start..end].split_inclusive('\n') {
                out.push(' ');
                out.push_str(row(part)?.1);
            }
        }
        out.push('\n');
        copied = end;
    }
    if copied == 0 { return None; }
    out.push_str(&text[copied..]);
    Some(out)
}
