//! A bounded index of recognized source spans, never their names or payloads.
use super::{
    diagnostics::{is_rustc_gutter, is_stacktrace_continuation},
    window::LineMap,
};

#[derive(Clone, Copy)]
enum Section {
    Diff,
    Tests,
    Diagnostic,
}

impl Section {
    fn start(line: &str, is_error: bool) -> Option<Self> {
        if line.starts_with("diff --git ") || line.starts_with("@@ -") {
            return Some(Self::Diff);
        }
        if let Some(rest) = line.strip_prefix("running ")
            && let Some((count, "test" | "tests")) = rest.split_once(' ')
            && count.parse::<usize>().is_ok()
        {
            return Some(Self::Tests);
        }
        if line.starts_with("warning:") || line.starts_with("warning[") || is_error {
            return Some(Self::Diagnostic);
        }
        None
    }

    fn contains(self, line: &str) -> bool {
        match self {
            Self::Diff => {
                line.starts_with(['+', '-', ' '])
                    || [
                        "@@ -",
                        "index ",
                        "new file mode ",
                        "deleted file mode ",
                        "\\ No newline",
                    ]
                    .iter()
                    .any(|prefix| line.starts_with(prefix))
            }
            Self::Tests => line.starts_with("test "),
            Self::Diagnostic => {
                is_stacktrace_continuation(line)
                    || is_rustc_gutter(line)
                    || line.trim_start().starts_with('|')
            }
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Diff => "diff",
            Self::Tests => "tests",
            Self::Diagnostic => "diagnostic",
        }
    }
}

pub(super) fn index(lines: &[&str], error_rows: &[bool], map: &LineMap, boundary: usize) -> String {
    let mut out = String::new();
    let mut rows = lines.iter().enumerate().peekable();
    let mut spans = 0;
    while let Some((i, line)) = rows.next() {
        let is_error = error_rows.get(i).copied().unwrap_or(false);
        let Some(section) = Section::start(line, is_error) else {
            continue;
        };
        let first = map.source(i + 1);
        let mut last = first;
        while let Some((j, row)) = rows.next_if(|(j, row)| {
            *j != boundary
                && last.checked_add(1) == Some(map.source(*j + 1))
                && section.contains(row)
        }) {
            last = map.source(j + 1);
            if matches!(section, Section::Tests) && row.starts_with("test result:") {
                break;
            }
        }
        if last == first {
            continue;
        }
        let name = section.name();
        let separator = if spans == 0 { "[SECTIONS] " } else { " | " };
        let span = format!("{separator}{name} {first}..{last}");
        if spans == 6 || out.len() + span.len() > 216 {
            out.push_str(" | ...");
            break;
        }
        out.push_str(&span);
        spans += 1;
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out
}
