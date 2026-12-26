//! Salience-tiered water-filling budget allocator for bounded `ReportMode::Agent` digests.
//!
//! Guarantees total output stays within `budget` (16 KiB) including header, sections, errors,
//! tail, repeats, and dense stderr while admitting root-cause blocks and decisive lines first
//! and disclosing every omitted span with exact `LineMap` coordinates.

use std::collections::HashMap;

use super::super::window::LineMap;
use super::causal::ErrorBlock;
use super::salience::LineTier;
use super::DigestConfig;

mod plan;
mod secondary;
use plan::BlockPlan;
use secondary::{build_bounded_repeats, build_bounded_stderr, build_bounded_tail};

/// Soft byte threshold up to which secondary `Context` lines are included in Agent digests.
const SOFT_CONTEXT_BUDGET: usize = 4 * 1024;
/// Maximum bytes spent on uncovered trailing stderr lines in Agent mode.
const AGENT_STDERR_CAP: usize = 4 * 1024;

/// Owned configuration for one bounded `Agent` digest pass (P5: no borrowed fields).
#[derive(Clone, Copy)]
pub(super) struct AgentSpec {
    pub boundary: usize,
    pub has_stderr: bool,
    pub is_failure: bool,
    pub tail_window: usize,
    pub raw_chars: usize,
    pub index_at: usize,
    pub budget: usize,
    pub config: DigestConfig,
}

/// Populates the body of an `Agent` digest in `out` (after header at `spec.index_at`) without
/// exceeding `spec.budget`.
pub(super) fn render_agent_body(
    spec: &AgentSpec,
    map: &LineMap,
    lines: &[&str],
    error_rows: &[bool],
    errors: &[ErrorBlock],
    sections: Option<&str>,
    out: &mut String,
) {
    let mut plans: Vec<BlockPlan> = errors
        .iter()
        .filter_map(|b| BlockPlan::from_block(b, map, lines, spec.config.max_line_chars))
        .collect();
    let order = priority_order(&plans);

    // For opaque non-zero failures (`unique_errors == 0`), prioritize `[TAIL]` before repeats/stderr.
    let opaque_tail = if plans.is_empty() && spec.is_failure {
        let cap = spec.budget.saturating_sub(out.len());
        build_bounded_tail(map, lines, spec.tail_window, spec.config.max_line_chars, cap)
    } else {
        String::new()
    };

    let mut used = out.len() + opaque_tail.len();
    let max_line = map.source(lines.len()).max(1);
    let mut omitted_notice = String::new();
    if !plans.is_empty() && used + "[ERRORS]\n".len() <= spec.budget {
        used += "[ERRORS]\n".len();
        used = admit_tier_zero(&mut plans, &order, map, max_line, used, spec.budget);
        omitted_notice = build_omitted_blocks_notice(&plans);
        used += omitted_notice.len();
        used = water_fill_tier(&mut plans, &order, map, LineTier::Proof, used, spec.budget);
        if omitted_notice.is_empty() {
            let soft_cap = SOFT_CONTEXT_BUDGET.min(spec.budget);
            let _ = water_fill_tier(&mut plans, &order, map, LineTier::Context, used, soft_cap);
        }
        out.push_str("[ERRORS]\n");
        for plan in &plans {
            if plan.admitted {
                plan.render(map, out);
            }
        }
        out.push_str(&omitted_notice);
    }

    if !opaque_tail.is_empty() {
        out.push_str(&opaque_tail);
    }
    if let Some(sec) = sections
        && out.len() + sec.len() <= spec.budget
        && out.len() + sec.len() < spec.raw_chars
    {
        out.insert_str(spec.index_at, sec);
    }
    if opaque_tail.is_empty() {
        let cap = spec.budget.saturating_sub(out.len());
        // A diagnosed stderr failure must not inherit the end of a different stdout test.
        // Opaque failures retain their wider search for evidence above.
        let window = if spec.is_failure && errors.iter().any(|e| e.rows.start >= spec.boundary) {
            spec.tail_window.min(lines.len().saturating_sub(spec.boundary))
        } else {
            spec.tail_window
        };
        let tail = build_bounded_tail(map, lines, window, spec.config.max_line_chars, cap);
        out.push_str(&tail);
    }
    if omitted_notice.is_empty() {
        let cap = spec.budget.saturating_sub(out.len());
        let repeats = build_bounded_repeats(map, lines, error_rows, &spec.config, cap);
        out.push_str(&repeats);
    }
    if spec.is_failure && spec.has_stderr {
        let remaining = spec.budget.saturating_sub(out.len());
        let stderr_cap = remaining.min(AGENT_STDERR_CAP);
        let excerpt = build_bounded_stderr(
            map,
            lines,
            errors,
            spec.boundary,
            spec.config.max_line_chars,
            stderr_cap,
        );
        out.push_str(&excerpt);
    }
}

fn priority_order(plans: &[BlockPlan]) -> Vec<usize> {
    let mut family_counts: HashMap<(u8, String), usize> = HashMap::new();
    let mut keys: Vec<(u8, usize, usize)> = Vec::with_capacity(plans.len());
    for (idx, plan) in plans.iter().enumerate() {
        let entry = family_counts
            .entry((plan.priority, plan.family.clone()))
            .or_insert(0);
        let occ = *entry;
        *entry += 1;
        keys.push((plan.priority, occ, idx));
    }
    keys.sort_unstable();
    keys.into_iter().map(|(_, _, idx)| idx).collect()
}

fn admit_tier_zero(
    plans: &mut [BlockPlan],
    order: &[usize],
    map: &LineMap,
    max_line: usize,
    mut used: usize,
    budget: usize,
) -> usize {
    let total = plans.len();
    let max_notice = format!("... (+{total} omitted error blocks, L{max_line}..{max_line})\n").len();
    let mut admitted_count = 0usize;
    for &idx in order {
        let reserve = if admitted_count + 1 < total {
            max_notice
        } else {
            0
        };
        let Some(plan) = plans.get_mut(idx) else {
            continue;
        };
        plan.select_tier(LineTier::Decisive);
        let cost = plan.measure(map);
        if used + cost + reserve <= budget {
            plan.admitted = true;
            admitted_count += 1;
            used += cost;
            continue;
        }
        plan.select_minimal_spine();
        let min_cost = plan.measure(map);
        if used + min_cost + reserve <= budget {
            plan.admitted = true;
            admitted_count += 1;
            used += min_cost;
        }
    }
    used
}

fn water_fill_tier(
    plans: &mut [BlockPlan],
    order: &[usize],
    map: &LineMap,
    tier: LineTier,
    mut used: usize,
    cap: usize,
) -> usize {
    loop {
        let mut progressed = false;
        for &idx in order {
            let Some(plan) = plans.get_mut(idx) else {
                continue;
            };
            if !plan.admitted {
                continue;
            }
            let Some(slot) = plan.next_unkept_for_tier(tier) else {
                continue;
            };
            let before = plan.measure(map);
            plan.set_slot(slot, true);
            let after = plan.measure(map);
            let next_used = used.saturating_sub(before).saturating_add(after);
            if next_used <= cap {
                used = next_used;
                progressed = true;
            } else {
                plan.set_slot(slot, false);
            }
        }
        if !progressed {
            break;
        }
    }
    used
}

fn build_omitted_blocks_notice(plans: &[BlockPlan]) -> String {
    let mut count = 0usize;
    let mut first = usize::MAX;
    let mut last = 0usize;
    for plan in plans {
        if !plan.admitted {
            count += 1;
            first = first.min(plan.source_line);
            last = last.max(plan.source_line);
        }
    }
    if count == 0 {
        return String::new();
    }
    let unit = if count == 1 { "block" } else { "blocks" };
    if first == last {
        format!("... (+{count} omitted error {unit}, L{first})\n")
    } else {
        format!("... (+{count} omitted error {unit}, L{first}..{last})\n")
    }
}
