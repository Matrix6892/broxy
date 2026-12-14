use super::{DetectedSpan, RefKind, TaintLevel};

/// Ordered difference of a byte interval and sorted, disjoint occupied intervals.
pub(in crate::domain) fn gaps(
    range: std::ops::Range<usize>,
    occupied: &[(usize, usize)],
) -> impl Iterator<Item = std::ops::Range<usize>> + '_ {
    let mut cursor = range.start;
    let end = range.end;
    let first = occupied.partition_point(|&(_, e)| e <= cursor);
    occupied
        .split_at(first)
        .1
        .iter()
        .copied()
        .take_while(move |&(s, _)| s < end)
        .chain(std::iter::once((end, end)))
        .filter_map(move |(s, e)| {
            let gap = cursor..s;
            cursor = cursor.max(e);
            (!gap.is_empty()).then_some(gap)
        })
}

pub(in crate::domain) fn resolve_overlaps(
    mut candidates: Vec<DetectedSpan>,
    protected: &[(usize, usize)],
) -> Vec<DetectedSpan> {
    candidates.retain(|span| span.start < span.end);
    if protected.is_empty() {
        candidates.sort_by_key(|s| s.start);
        if candidates.array_windows().all(|[a, b]| a.end <= b.start) {
            return candidates;
        }
    }
    candidates.sort_by(|a, b| {
        priority_rank(b.kind)
            .cmp(&priority_rank(a.kind))
            .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
            .then_with(|| a.start.cmp(&b.start))
    });

    // Preserve existing `{{ref:...}}` handles as protected intervals, and resolve intersections
    // via interval subtraction for tainted candidates so a higher-priority span (e.g. PEM) or
    // an embedded protected handle can NEVER cancel redaction of surrounding sensitive bytes.
    let mut occupied: std::collections::BTreeMap<usize, usize> = protected.iter().copied().collect();
    let mut chosen = Vec::with_capacity(candidates.len());
    for cand in candidates {
        let left = occupied.range(..=cand.start).next_back();
        let overlap_left = left.filter(|&(_, &end)| end > cand.start);
        if cand.kind.taint() == TaintLevel::Clean {
            if overlap_left.is_none() && occupied.range(cand.start..cand.end).next().is_none() {
                chosen.push(cand);
                occupied.insert(cand.start, cand.end);
            }
            continue;
        }
        let (start, mut cursor) = overlap_left.map_or((cand.start, cand.start), |(&s, &e)| (s, e));
        if cursor >= cand.end {
            continue;
        }
        // All intersecting occupied ranges become one union interval. Each removed tree
        // entry is charged to its original insertion, even for deeply nested candidates.
        for (s, e) in occupied.extract_if(start..cand.end, |_, _| true) {
            if cursor < s {
                chosen.push(DetectedSpan {
                    start: cursor,
                    end: s,
                    ..cand
                });
            }
            cursor = cursor.max(e);
        }
        if cursor < cand.end {
            chosen.push(DetectedSpan {
                start: cursor,
                ..cand
            });
        }
        occupied.insert(start, cand.end.max(cursor));
    }
    chosen.sort_by_key(|s| s.start);
    chosen
}

const fn priority_rank(kind: RefKind) -> u8 {
    match kind.taint() {
        TaintLevel::Tainted => match kind {
            RefKind::Pem => 100,
            RefKind::Jwt => 90,
            RefKind::Secret => 80,
            RefKind::Sha256 | RefKind::Hash | RefKind::Uuid | RefKind::Log | RefKind::Env => 50,
        },
        TaintLevel::Clean => match kind {
            RefKind::Sha256 => 40,
            RefKind::Hash => 35,
            RefKind::Uuid => 30,
            // A hash-shaped directory name must not expose the surrounding private path.
            RefKind::Env => 45,
            RefKind::Log => 10,
            RefKind::Secret | RefKind::Pem | RefKind::Jwt => 50,
        },
    }
}
