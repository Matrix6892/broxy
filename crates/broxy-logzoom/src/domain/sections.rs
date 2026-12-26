//! A bounded index of recognized source spans, never their names or payloads.
use super::{
    diagnostics::{BlockKind, advance_block},
    window::LineMap,
};

#[derive(Clone, Copy)]
enum Section {
    Diff,
    Tests,
    GoTests,
    Pytest,
    Diagnostic(BlockKind),
}

impl Section {
    fn start(line: &str, next: Option<&str>, is_error: bool) -> Option<Self> {
        if line.starts_with("diff --git ") || line.starts_with("@@ -") {
            return Some(Self::Diff);
        }
        if let Some(rest) = line.strip_prefix("running ")
            && let Some((count, "test" | "tests")) = rest.split_once(' ')
            && count.parse::<usize>().is_ok()
        {
            return Some(Self::Tests);
        }
        if line.starts_with("=== RUN ") {
            return Some(Self::GoTests);
        }
        if is_pytest_section_start(line) {
            return Some(Self::Pytest);
        }
        if line.starts_with("warning:") || line.starts_with("warning[") || is_error {
            return Some(Self::Diagnostic(BlockKind::from_head(line, next)));
        }
        None
    }

    fn advance(self, line: &str) -> Option<Self> {
        match self {
            Self::Diff => {
                let keep = line.starts_with(['+', '-', ' '])
                    || [
                        "@@ -",
                        "index ",
                        "new file mode ",
                        "deleted file mode ",
                        "\\ No newline",
                    ]
                    .iter()
                    .any(|prefix| line.starts_with(prefix));
                keep.then_some(Self::Diff)
            }
            Self::Tests => line.starts_with("test ").then_some(Self::Tests),
            Self::GoTests => {
                let keep = line.starts_with("=== RUN ")
                    || line.starts_with("--- PASS:")
                    || line.starts_with("--- FAIL:")
                    || line.starts_with("    ")
                    || line.starts_with('\t')
                    || line == "PASS"
                    || line == "FAIL";
                keep.then_some(Self::GoTests)
            }
            Self::Pytest => {
                let keep = line.contains("::")
                    && (line.contains(" PASSED")
                        || line.contains(" FAILED")
                        || line.contains(" SKIPPED"));
                keep.then_some(Self::Pytest)
            }
            Self::Diagnostic(kind) => advance_block(kind, line)
                .map(Self::Diagnostic)
                .or_else(|| line.trim_start().starts_with('|').then_some(Self::Diagnostic(kind))),
        }
    }

    fn is_terminal(self, line: &str) -> bool {
        match self {
            Self::Tests => line.starts_with("test result:"),
            Self::GoTests => line == "PASS" || line == "FAIL",
            Self::Diff | Self::Pytest | Self::Diagnostic(_) => false,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Diff => "diff",
            Self::Tests | Self::GoTests | Self::Pytest => "tests",
            Self::Diagnostic(_) => "diagnostic",
        }
    }
}

fn is_pytest_section_start(line: &str) -> bool {
    line.contains("::")
        && (line.contains(" PASSED") || line.contains(" FAILED") || line.contains(" SKIPPED"))
}

pub(super) fn index(lines: &[&str], error_rows: &[bool], map: &LineMap, boundary: usize) -> String {
    let mut out = String::new();
    let mut rows = lines.iter().enumerate().peekable();
    let mut spans = 0;
    while let Some((i, line)) = rows.next() {
        let is_error = error_rows.get(i).copied().unwrap_or(false);
        let next = rows
            .peek()
            .filter(|(j, _)| {
                *j != boundary && map.source(i + 1).checked_add(1) == Some(map.source(*j + 1))
            })
            .map(|(_, row)| **row);
        let Some(mut section) = Section::start(line, next, is_error) else {
            continue;
        };
        let first = map.source(i + 1);
        let mut last = first;
        while let Some((j, row)) = rows.peek().copied() {
            if j == boundary || last.checked_add(1) != Some(map.source(j + 1)) {
                break;
            }
            let Some(next_section) = section.advance(row) else {
                break;
            };
            let _ = rows.next();
            section = next_section;
            last = map.source(j + 1);
            if section.is_terminal(row) {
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
