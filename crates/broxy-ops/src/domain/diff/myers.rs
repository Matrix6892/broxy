//! Bounded linear-space Myers divide-and-conquer edit script (Myers 1986 §4b).
//!
//! Two reusable frontier buffers of length at most `2 * (MAX_D / 2) + 1`
//! (`~32 KiB` total on 64-bit) compute shortest edit scripts up to edit
//! distance `MAX_D`. Inputs exceeding the budget fall back safely to
//! whole-range delete + insert, preserving exact unified patch round-trips.

use super::Edit;

/// Maximum edit distance (`removed + added`) solved before falling back to
/// whole-range delete + insert. Must be even so `MAX_D == 2 * (MAX_D / 2)`.
const MAX_D: usize = 2_048;

/// Sentinel for an unreachable diagonal (`x <= slice.len() < usize::MAX`).
const UNREACHABLE: usize = usize::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeltaParity {
    Even,
    Odd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Dims {
    n: usize,
    m: usize,
}

/// Optimal middle snake splitting `(0, 0)..(n, m)` into left `(d_left)`,
/// kept diagonal `(x_start, y_start)..(x_end, y_end)`, and right `(d_right)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MiddleSnake {
    x_start: usize,
    y_start: usize,
    x_end: usize,
    y_end: usize,
    d_left: usize,
    d_right: usize,
}

/// Reusable forward (`vf`, furthest `x`) and backward (`vb`, furthest `rx = n - x`)
/// frontier buffers indexed by `offset + k` (and `offset + r`).
struct Frontier {
    offset: usize,
    vf: Vec<usize>,
    vb: Vec<usize>,
}

pub(super) fn edit_script(old: &[&str], new: &[&str]) -> Vec<Edit> {
    let mut edits = Vec::with_capacity(old.len().saturating_add(new.len()));
    let Some(max_budget) = initial_budget(old, new) else {
        push_fallback(&mut edits, old.len(), new.len());
        return edits;
    };
    let mut frontier = Frontier::new(max_budget);
    conquer(old, new, max_budget, &mut frontier, &mut edits);
    edits
}

fn initial_budget(old: &[&str], new: &[&str]) -> Option<usize> {
    if old.is_empty() || new.is_empty() || old.len().abs_diff(new.len()) > MAX_D {
        return None;
    }
    Some(MAX_D.min(old.len().saturating_add(new.len())))
}

fn push_fallback(edits: &mut Vec<Edit>, removed: usize, added: usize) {
    edits.extend(std::iter::repeat_n(Edit::Delete, removed));
    edits.extend(std::iter::repeat_n(Edit::Insert, added));
}

fn trim_common<'a>(
    mut old: &'a [&'a str],
    mut new: &'a [&'a str],
) -> (usize, &'a [&'a str], &'a [&'a str], usize) {
    let (mut prefix, mut suffix) = (0, 0);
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
        suffix += 1;
    }
    (prefix, old, new, suffix)
}

fn conquer(
    old: &[&str],
    new: &[&str],
    budget: usize,
    frontier: &mut Frontier,
    edits: &mut Vec<Edit>,
) {
    let (prefix, old, new, suffix) = trim_common(old, new);
    edits.extend(std::iter::repeat_n(Edit::Keep, prefix));
    if old.is_empty() || new.is_empty() || old.len().abs_diff(new.len()) > budget {
        push_fallback(edits, old.len(), new.len());
    } else if let Some(s) = frontier.find_middle_snake(old, new, budget) {
        if let (Some(lo), Some(ln), Some(ro), Some(rn)) = (
            old.get(..s.x_start),
            new.get(..s.y_start),
            old.get(s.x_end..),
            new.get(s.y_end..),
        ) {
            conquer(lo, ln, s.d_left, frontier, edits);
            edits.extend(std::iter::repeat_n(Edit::Keep, s.x_end - s.x_start));
            conquer(ro, rn, s.d_right, frontier, edits);
        } else {
            push_fallback(edits, old.len(), new.len());
        }
    } else {
        push_fallback(edits, old.len(), new.len());
    }
    edits.extend(std::iter::repeat_n(Edit::Keep, suffix));
}

impl Frontier {
    fn new(max_budget: usize) -> Self {
        let offset = max_budget.div_ceil(2);
        let len = 2 * offset + 1;
        Self { offset, vf: vec![UNREACHABLE; len], vb: vec![UNREACHABLE; len] }
    }

    fn find_middle_snake(&mut self, old: &[&str], new: &[&str], budget: usize) -> Option<MiddleSnake> {
        let dims = Dims { n: old.len(), m: new.len() };
        let parity = delta_parity(dims);
        let max_d = max_half_steps(budget, parity).min(self.offset);
        *self.vf.get_mut(self.offset)? = extend_forward_snake(old, new, 0, 0);
        *self.vb.get_mut(self.offset)? = extend_backward_snake(old, new, 0, 0);
        for d in 1..=max_d {
            if let Some(snake) = self.forward_step(old, new, d, parity) {
                return Some(snake);
            }
            if parity == DeltaParity::Odd && d == max_d {
                break;
            }
            if let Some(snake) = self.backward_step(old, new, d, parity) {
                return Some(snake);
            }
        }
        None
    }

    fn forward_step(
        &mut self,
        old: &[&str],
        new: &[&str],
        d: usize,
        parity: DeltaParity,
    ) -> Option<MiddleSnake> {
        let dims = Dims { n: old.len(), m: new.len() };
        let lo = self.offset - d;
        // Visit diagonals from highest k down to lowest so deletions break ties before insertions.
        for step in (0..=d).rev() {
            let idx = lo + 2 * step;
            let slot = if let Some((xs, ys)) = step_start(&self.vf, self.offset, idx, d, dims) {
                let xe = extend_forward_snake(old, new, xs, ys);
                let ye = ys + (xe - xs);
                if parity == DeltaParity::Odd
                    && overlaps(&self.vb, self.offset, idx, xe, dims, d - 1)
                {
                    return Some(MiddleSnake {
                        x_start: xs, y_start: ys, x_end: xe, y_end: ye,
                        d_left: d, d_right: d - 1,
                    });
                }
                xe
            } else {
                UNREACHABLE
            };
            if let Some(cell) = self.vf.get_mut(idx) {
                *cell = slot;
            }
        }
        None
    }

    fn backward_step(
        &mut self,
        old: &[&str],
        new: &[&str],
        d: usize,
        parity: DeltaParity,
    ) -> Option<MiddleSnake> {
        let dims = Dims { n: old.len(), m: new.len() };
        let lo = self.offset - d;
        // Visit reverse diagonals from lowest r up to highest (= highest k down to lowest)
        // so deletions break ties before insertions.
        for step in 0..=d {
            let idx = lo + 2 * step;
            let slot = if let Some((rxs, rys)) = step_start(&self.vb, self.offset, idx, d, dims) {
                let rxe = extend_backward_snake(old, new, rxs, rys);
                let rye = rys + (rxe - rxs);
                if parity == DeltaParity::Even
                    && overlaps(&self.vf, self.offset, idx, rxe, dims, d)
                {
                    return Some(MiddleSnake {
                        x_start: dims.n - rxe, y_start: dims.m - rye,
                        x_end: dims.n - rxs, y_end: dims.m - rys,
                        d_left: d, d_right: d,
                    });
                }
                rxe
            } else {
                UNREACHABLE
            };
            if let Some(cell) = self.vb.get_mut(idx) {
                *cell = slot;
            }
        }
        None
    }
}

fn overlaps(
    other: &[usize],
    offset: usize,
    idx: usize,
    reach: usize,
    dims: Dims,
    other_d: usize,
) -> bool {
    let Some(other_idx) = mirror_diag(idx, offset, dims, other_d) else {
        return false;
    };
    let Some(&other_reach) = other.get(other_idx) else {
        return false;
    };
    other_reach != UNREACHABLE && reach.saturating_add(other_reach) >= dims.n
}

fn delta_parity(dims: Dims) -> DeltaParity {
    if dims.n.abs_diff(dims.m).is_multiple_of(2) {
        DeltaParity::Even
    } else {
        DeltaParity::Odd
    }
}

fn max_half_steps(budget: usize, parity: DeltaParity) -> usize {
    match parity {
        DeltaParity::Odd => budget.div_ceil(2),
        DeltaParity::Even => budget / 2,
    }
}

fn diag_y(x: usize, offset: usize, idx: usize) -> Option<usize> {
    if idx >= offset {
        x.checked_sub(idx - offset)
    } else {
        x.checked_add(offset - idx)
    }
}

fn mirror_diag(idx: usize, offset: usize, dims: Dims, other_d: usize) -> Option<usize> {
    let two_offset = offset.checked_mul(2)?;
    let target = if dims.n >= dims.m {
        two_offset.checked_add(dims.n - dims.m)?.checked_sub(idx)?
    } else {
        two_offset.checked_sub(dims.m - dims.n)?.checked_sub(idx)?
    };
    let (lo, hi) = (offset - other_d, offset + other_d);
    (lo..=hi).contains(&target).then_some(target)
}

fn step_start(
    frontier: &[usize],
    offset: usize,
    idx: usize,
    d: usize,
    dims: Dims,
) -> Option<(usize, usize)> {
    let from_delete = if idx > offset - d {
        frontier
            .get(idx - 1)
            .and_then(|&prev| (prev < dims.n).then(|| prev + 1))
    } else {
        None
    };
    let from_insert = if idx < offset + d {
        frontier.get(idx + 1).and_then(|&prev| {
            let valid = prev <= dims.n && diag_y(prev, offset, idx).is_some_and(|y| y <= dims.m);
            valid.then_some(prev)
        })
    } else {
        None
    };
    let x = match (from_delete, from_insert) {
        (Some(a), Some(b)) => a.max(b),
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => return None,
    };
    let y = diag_y(x, offset, idx)?;
    (y <= dims.m).then_some((x, y))
}

fn extend_forward_snake(old: &[&str], new: &[&str], x: usize, y: usize) -> usize {
    let (Some(a), Some(b)) = (old.get(x..), new.get(y..)) else {
        return x;
    };
    x + a.iter().zip(b).take_while(|(l, r)| l == r).count()
}

fn extend_backward_snake(old: &[&str], new: &[&str], rx: usize, ry: usize) -> usize {
    let (Some(a_end), Some(b_end)) = (old.len().checked_sub(rx), new.len().checked_sub(ry)) else {
        return rx;
    };
    let (Some(a), Some(b)) = (old.get(..a_end), new.get(..b_end)) else {
        return rx;
    };
    let (a_rev, b_rev) = (a.iter().rev(), b.iter().rev());
    rx + a_rev.zip(b_rev).take_while(|(l, r)| l == r).count()
}
