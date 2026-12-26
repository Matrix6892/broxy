//! The normal presentation and the recovery copy must agree on completeness.
//! Only the recovery copy has a second, stricter excerpt and path policy.

use std::collections::BTreeSet;

use super::{
    ClosedTriageFrame, FrameCategory, MAX_FRAMES, WireTriageReport,
    rules::{is_safe_repo_path, is_valid_code, is_valid_excerpt},
};

pub(super) fn verified_frames(
    wire: WireTriageReport,
    max_lines: Option<usize>,
    scan_excerpts: Option<bool>,
) -> Option<Vec<ClosedTriageFrame>> {
    let capped = wire.unique_frames > MAX_FRAMES;
    let drill_required = capped
        || wire.truncated == Some(true)
        || wire.partial == Some(true)
        || (wire.outcome != "ok" && wire.unique_frames == 0);
    if max_lines.is_some_and(|limit| wire.total_lines > limit)
        || wire.error_lines > wire.total_lines
        || wire.unclassified_errors > wire.error_lines
        || wire.frames.len() != wire.unique_frames.min(MAX_FRAMES)
        || (drill_required && !wire.drill_needed)
    {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut classified = 0usize;
    let mut unclassified = 0usize;
    for frame in &wire.frames {
        if frame.count == 0
            || frame.count > wire.error_lines
            || !is_valid_code(frame.category, &frame.code)
            || frame.line == Some(0)
            || frame.col == Some(0)
            || (frame.col.is_some() && frame.line.is_none())
            || !seen.insert((
                frame.category,
                &frame.code,
                &frame.file,
                frame.line,
                frame.col,
                &frame.excerpt,
            ))
        {
            return None;
        }
        if let Some(scan) = scan_excerpts
            && (frame.file.as_deref().is_some_and(|path| !is_safe_repo_path(path))
                || !is_valid_excerpt(frame.category, frame.excerpt.as_deref(), scan))
        {
            return None;
        }
        if frame.category == FrameCategory::Unclassified {
            unclassified = unclassified.checked_add(frame.count)?;
        } else {
            classified = classified.checked_add(frame.count)?;
        }
    }
    // One source line may have several distinct codes, but every classified
    // error must contribute at least once when the entire set is present.
    if unclassified > wire.unclassified_errors
        || (unclassified < wire.unclassified_errors && !wire.drill_needed)
        || (!capped && classified < wire.error_lines.checked_sub(wire.unclassified_errors)?)
    {
        return None;
    }
    Some(wire.frames.into_iter().map(|frame| ClosedTriageFrame {
        category: frame.category,
        code: frame.code,
        file: frame.file,
        line: frame.line,
        col: frame.col,
        excerpt: frame.excerpt,
        count: frame.count,
    }).collect())
}
