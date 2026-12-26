//! Per-block-kind semantic line salience classifiers (Traceback, Rustc, Panic/Assert, Pytest, JS).

use super::super::super::diagnostics::{
    BlockKind, is_assert_continuation, is_pytest_error_line, is_pytest_footer_location,
};
use super::LineTier;

/// Assigns a `LineTier` to each continuation row of a captured diagnostic block.
pub(in super::super) fn classify_trace_tiers(
    kind: BlockKind,
    trace_lines: &[&str],
) -> Vec<LineTier> {
    match kind {
        BlockKind::Traceback | BlockKind::TracebackDone => classify_traceback(trace_lines),
        BlockKind::Rustc | BlockKind::RustcNote => classify_rustc(trace_lines),
        BlockKind::PanicHeader | BlockKind::Assert => classify_panic_assert(trace_lines),
        BlockKind::PytestError => classify_pytest(trace_lines),
        BlockKind::JsTestFailure => classify_js_test(trace_lines),
        BlockKind::Idle | BlockKind::Generic => classify_generic(trace_lines),
    }
}

fn classify_traceback(trace_lines: &[&str]) -> Vec<LineTier> {
    let mut tiers = vec![LineTier::Context; trace_lines.len()];
    let last_non_empty = trace_lines.iter().rposition(|l| !l.trim().is_empty());
    let first_file = trace_lines
        .iter()
        .position(|l| l.trim_start().starts_with("File \""));
    let last_file = trace_lines
        .iter()
        .rposition(|l| l.trim_start().starts_with("File \""));

    if let Some(term) = last_non_empty {
        set_tier(&mut tiers, term, LineTier::Decisive);
    }
    if let Some(lf) = last_file {
        set_tier(&mut tiers, lf, LineTier::Decisive);
        if lf + 1 < trace_lines.len() && Some(lf + 1) != last_non_empty {
            set_tier(&mut tiers, lf + 1, LineTier::Decisive);
        }
        if let Some(caret) = trace_lines.get(lf + 2)
            && is_caret_only(caret.trim())
        {
            set_tier(&mut tiers, lf + 2, LineTier::Proof);
        }
    }
    if let Some(ff) = first_file
        && Some(ff) != last_file
    {
        set_tier(&mut tiers, ff, LineTier::Proof);
        if ff + 1 < trace_lines.len() && Some(ff + 1) != last_file {
            set_tier(&mut tiers, ff + 1, LineTier::Proof);
        }
    }
    for (idx, &line) in trace_lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("Caused by:") || trimmed.starts_with("During handling of ") {
            set_tier(&mut tiers, idx, LineTier::Decisive);
        } else if is_caret_only(trimmed) && tiers.get(idx) == Some(&LineTier::Context) {
            set_tier(&mut tiers, idx, LineTier::Boilerplate);
        }
    }
    tiers
}

#[derive(Default)]
enum RustcFollow {
    #[default]
    Idle,
    AfterNote(usize),
    AfterHelp,
}

#[derive(Default)]
struct RustcScan {
    locs: usize,
    carets: usize,
    notes: usize,
    helps: usize,
    follow: RustcFollow,
}

fn classify_rustc(trace_lines: &[&str]) -> Vec<LineTier> {
    let mut tiers = vec![LineTier::Context; trace_lines.len()];
    let mut scan = RustcScan::default();
    for (idx, &line) in trace_lines.iter().enumerate() {
        let tier = classify_rustc_row(line, &mut scan);
        set_tier(&mut tiers, idx, tier);
        if is_rustc_caret_line(line.trim())
            && idx > 0
            && trace_lines
                .get(idx - 1)
                .is_some_and(|prev| is_numbered_gutter(prev.trim()))
        {
            promote_tier(&mut tiers, idx - 1, LineTier::Proof);
        }
    }
    tiers
}

fn classify_rustc_row(line: &str, scan: &mut RustcScan) -> LineTier {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed == "|" || trimmed == "..." || is_backtrace_hint(trimmed) {
        return LineTier::Boilerplate;
    }
    if trimmed.starts_with("--> ") {
        scan.follow = RustcFollow::Idle;
        return take_primary(&mut scan.locs);
    }
    if trimmed.starts_with("::: ") {
        scan.follow = RustcFollow::Idle;
        return LineTier::Proof;
    }
    if trimmed.starts_with("= note:") || trimmed.starts_with("note:") {
        scan.follow = RustcFollow::AfterNote(2);
        return take_primary(&mut scan.notes);
    }
    if trimmed.starts_with("= help:") || trimmed.starts_with("help:") {
        scan.follow = RustcFollow::AfterHelp;
        return take_primary(&mut scan.helps);
    }
    if is_rustc_caret_line(trimmed) {
        scan.follow = RustcFollow::Idle;
        if scan.carets < 2 {
            scan.carets += 1;
            return LineTier::Decisive;
        }
        return LineTier::Proof;
    }
    if is_rustc_label_underline(trimmed) {
        return LineTier::Proof;
    }
    match scan.follow {
        RustcFollow::AfterNote(rem) if rem > 0 && (line.starts_with("  ") || line.starts_with('\t')) => {
            scan.follow = if rem > 1 {
                RustcFollow::AfterNote(rem - 1)
            } else {
                RustcFollow::Idle
            };
            return if trimmed.starts_with("found ") || trimmed.starts_with("expected ") {
                LineTier::Decisive
            } else {
                LineTier::Proof
            };
        }
        RustcFollow::AfterHelp if is_numbered_gutter(trimmed) || trimmed.contains("+ ") => {
            scan.follow = RustcFollow::Idle;
            return LineTier::Proof;
        }
        RustcFollow::Idle | RustcFollow::AfterNote(_) | RustcFollow::AfterHelp => {}
    }
    if is_rustc_plus_only(trimmed) {
        return LineTier::Boilerplate;
    }
    LineTier::Context
}

fn take_primary(count: &mut usize) -> LineTier {
    let tier = if *count == 0 {
        LineTier::Decisive
    } else {
        LineTier::Proof
    };
    *count += 1;
    tier
}

fn classify_panic_assert(trace_lines: &[&str]) -> Vec<LineTier> {
    let mut tiers = vec![LineTier::Context; trace_lines.len()];
    let mut message_seen = false;
    let mut frame_seen = false;
    for (idx, &line) in trace_lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || is_backtrace_hint(trimmed)
            || trimmed.starts_with("successes:")
            || trimmed.starts_with("local rejects:")
            || trimmed.starts_with("global rejects:")
        {
            set_tier(&mut tiers, idx, LineTier::Boilerplate);
            continue;
        }
        if !message_seen {
            message_seen = true;
            set_tier(&mut tiers, idx, LineTier::Decisive);
            continue;
        }
        if is_assert_continuation(line)
            || trimmed.starts_with("minimal failing input:")
            || trimmed.starts_with("Test failed:")
            || trimmed.starts_with("Caused by:")
        {
            set_tier(&mut tiers, idx, LineTier::Decisive);
            continue;
        }
        if !frame_seen && (trimmed.starts_with("at ") || trimmed.contains(".rs:")) {
            frame_seen = true;
            set_tier(&mut tiers, idx, LineTier::Proof);
        }
    }
    tiers
}

fn classify_pytest(trace_lines: &[&str]) -> Vec<LineTier> {
    let mut tiers = vec![LineTier::Context; trace_lines.len()];
    if let Some(i) = trace_lines.iter().position(|l| is_pytest_error_line(l)) {
        set_tier(&mut tiers, i, LineTier::Decisive);
    }
    if let Some(i) = trace_lines.iter().rposition(|l| is_pytest_error_line(l)) {
        set_tier(&mut tiers, i, LineTier::Decisive);
    }
    let mut proof_errs = 0usize;
    for (idx, &line) in trace_lines.iter().enumerate() {
        if is_pytest_footer_location(line.trim()) {
            set_tier(&mut tiers, idx, LineTier::Decisive);
        } else if is_pytest_error_line(line)
            && tiers.get(idx) == Some(&LineTier::Context)
            && proof_errs < 3
        {
            set_tier(&mut tiers, idx, LineTier::Proof);
            proof_errs += 1;
        }
    }
    tiers
}

fn classify_js_test(trace_lines: &[&str]) -> Vec<LineTier> {
    let mut tiers = vec![LineTier::Context; trace_lines.len()];
    let mut at_seen = false;
    for (idx, &line) in trace_lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "|" || is_caret_gutter(trimmed) {
            set_tier(&mut tiers, idx, LineTier::Boilerplate);
        } else if is_js_decisive_prefix(trimmed) {
            set_tier(&mut tiers, idx, LineTier::Decisive);
        } else if trimmed.starts_with("at ") && !at_seen && !trimmed.contains("node_modules") {
            at_seen = true;
            set_tier(&mut tiers, idx, LineTier::Decisive);
        } else if trimmed.starts_with("● ")
            || trimmed.starts_with("× ")
            || trimmed.starts_with("✕ ")
            || trimmed.starts_with("> ")
        {
            set_tier(&mut tiers, idx, LineTier::Proof);
        }
    }
    if !at_seen
        && let Some(idx) = trace_lines.iter().position(|l| l.trim().starts_with("at "))
    {
        set_tier(&mut tiers, idx, LineTier::Decisive);
    }
    tiers
}

fn classify_generic(trace_lines: &[&str]) -> Vec<LineTier> {
    let mut tiers = vec![LineTier::Context; trace_lines.len()];
    let mut first_seen = false;
    let mut last_caused = None;
    for (idx, &line) in trace_lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || is_backtrace_hint(trimmed) {
            set_tier(&mut tiers, idx, LineTier::Boilerplate);
            continue;
        }
        if !first_seen {
            first_seen = true;
            set_tier(&mut tiers, idx, LineTier::Decisive);
        }
        if trimmed.starts_with("Caused by:") {
            last_caused = Some(idx);
            set_tier(&mut tiers, idx, LineTier::Proof);
        } else if trimmed.starts_with("--> ")
            || trimmed.starts_with("::: ")
            || is_assert_continuation(line)
            || trimmed.starts_with("minimal failing input:")
            || trimmed.starts_with("Test failed:")
        {
            set_tier(&mut tiers, idx, LineTier::Decisive);
        }
    }
    if let Some(idx) = last_caused {
        set_tier(&mut tiers, idx, LineTier::Decisive);
    }
    tiers
}

fn is_js_decisive_prefix(trimmed: &str) -> bool {
    [
        "Expected:", "Received:", "Expected substring:", "Expected value:",
        "- Expected", "+ Received", "AssertionError", "expect(",
    ]
    .iter()
    .any(|p| trimmed.starts_with(p))
}

fn set_tier(tiers: &mut [LineTier], idx: usize, tier: LineTier) {
    if let Some(slot) = tiers.get_mut(idx) { *slot = tier; }
}

fn promote_tier(tiers: &mut [LineTier], idx: usize, tier: LineTier) {
    if let Some(slot) = tiers.get_mut(idx) && tier < *slot { *slot = tier; }
}

fn is_backtrace_hint(trimmed: &str) -> bool {
    trimmed.starts_with("note: run with `RUST_BACKTRACE=1`")
}

fn is_caret_only(trimmed: &str) -> bool {
    !trimmed.is_empty() && trimmed.bytes().all(|b| matches!(b, b'^' | b'~' | b' '))
}

fn is_caret_gutter(trimmed: &str) -> bool {
    trimmed.strip_prefix('|').is_some_and(|r| is_caret_only(r.trim()))
}

fn is_rustc_caret_line(trimmed: &str) -> bool {
    trimmed.strip_prefix('|').is_some_and(|r| r.contains('^'))
}

fn is_rustc_label_underline(trimmed: &str) -> bool {
    trimmed.strip_prefix('|').is_some_and(|r| r.contains("--") && r.bytes().any(|b| b.is_ascii_alphabetic()))
}

fn is_rustc_plus_only(trimmed: &str) -> bool {
    trimmed.strip_prefix('|').is_some_and(|r| {
        !r.trim().is_empty() && r.bytes().all(|b| matches!(b, b'+' | b'-' | b' '))
    })
}

fn is_numbered_gutter(trimmed: &str) -> bool {
    let digits = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    let after = trimmed.get(digits..).unwrap_or("").trim_start_matches(' ');
    digits > 0 && (after.starts_with("| ") || after.starts_with("+ ") || after.starts_with("- "))
}
