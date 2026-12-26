//! Byte-exact comparison and zero-context unified patches.

mod myers;

use super::compare::{DiffKind, compare_bytes};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffOutcome {
    Identical,
    TextUnified(String),
    BinaryDiffer {
        len_a: usize,
        len_b: usize,
        first_diff: DiffKind,
    },
}

/// Equal bytes (including binary data) need no decoding. NUL or non-UTF-8
/// content on either side selects the byte/bit comparison.
#[must_use]
pub fn diff_bytes(a: &[u8], b: &[u8], label_a: &str, label_b: &str) -> DiffOutcome {
    if a == b {
        return DiffOutcome::Identical;
    }
    if let (Some(old), Some(new)) = (text(a), text(b)) {
        return DiffOutcome::TextUnified(text_patch(old, new, label_a, label_b).unified);
    }
    match compare_bytes(a, b).diff_kind() {
        None => DiffOutcome::Identical,
        Some(first_diff) => DiffOutcome::BinaryDiffer {
            len_a: a.len(),
            len_b: b.len(),
            first_diff,
        },
    }
}

fn text(bytes: &[u8]) -> Option<&str> {
    if bytes.contains(&0) {
        return None;
    }
    std::str::from_utf8(bytes).ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffReport {
    pub identical: bool,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub unified: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Edit {
    Keep,
    Delete,
    Insert,
}

#[must_use]
pub fn unified_diff(old: &str, new: &str, label_old: &str, label_new: &str) -> DiffReport {
    if old == new {
        return DiffReport {
            identical: true,
            added_lines: 0,
            removed_lines: 0,
            unified: String::new(),
        };
    }
    text_patch(old, new, label_old, label_new)
}

fn text_patch(old: &str, new: &str, label_old: &str, label_new: &str) -> DiffReport {
    let old: Vec<_> = old.split_inclusive('\n').collect();
    let new: Vec<_> = new.split_inclusive('\n').collect();
    let (mut old, mut new) = (old.as_slice(), new.as_slice());
    let mut prefix = 0;
    while let ([a, rest_a @ ..], [b, rest_b @ ..]) = (old, new)
        && a == b
    {
        (old, new) = (rest_a, rest_b);
        prefix += 1;
    }
    while let ([rest_a @ .., a], [rest_b @ .., b]) = (old, new)
        && a == b
    {
        (old, new) = (rest_a, rest_b);
    }
    let edits = myers::edit_script(old, new);
    let mut report = DiffReport {
        identical: false,
        added_lines: 0,
        removed_lines: 0,
        unified: format!("--- {label_old}\n+++ {label_new}\n"),
    };
    report.hunks(prefix, old, new, &edits);
    report
}

impl DiffReport {
    fn hunks(&mut self, prefix: usize, old: &[&str], new: &[&str], edits: &[Edit]) {
        let (mut i, mut j) = (0, 0);
        for run in edits.chunk_by(|a, b| (*a == Edit::Keep) == (*b == Edit::Keep)) {
            if run.first() == Some(&Edit::Keep) {
                i += run.len();
                j += run.len();
                continue;
            }
            let removed = run.iter().filter(|e| **e == Edit::Delete).count();
            let added = run.len() - removed;
            let from = range(prefix + i, removed);
            let to = range(prefix + j, added);
            self.unified.push_str(&format!("@@ -{from} +{to} @@\n"));
            for line in old.iter().skip(i).take(removed) {
                push_line(&mut self.unified, '-', line);
            }
            for line in new.iter().skip(j).take(added) {
                push_line(&mut self.unified, '+', line);
            }
            self.removed_lines += removed;
            self.added_lines += added;
            i += removed;
            j += added;
        }
    }
}

// An empty range names the preceding line, including line zero at BOF.
fn range(offset: usize, len: usize) -> String {
    let start = offset + usize::from(len != 0);
    format!("{start},{len}")
}

fn push_line(out: &mut String, sigil: char, raw: &str) {
    out.push(sigil);
    out.push_str(raw);
    if !raw.ends_with('\n') {
        out.push_str("\n\\ No newline at end of file\n");
    }
}
