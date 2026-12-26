//! Support-candidate preparation, Theorem 6 dominance pruning, MRV ordering, and leaf pools.

use std::cmp::Reverse;

use super::interval::{Bound, Interval};
use super::layer1::{AxisDemands, CallPool, fixed_sum};
use super::sources::AxisSource;

pub(super) const MAX_SOURCES: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SupportShape {
    AtomicExact,
    Splittable,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct PreparedSource {
    pub(super) src: AxisSource,
    pub(super) fixed_mask: u8,
    pub(super) cands: [u8; 16],
    pub(super) cand_len: u8,
    pub(super) shape: SupportShape,
}

const fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

pub(super) fn get_at<T: Copy, const N: usize>(arr: &[T; N], idx: usize, default: T) -> T {
    arr.get(idx).copied().unwrap_or(default)
}

pub(super) fn set_at<T, const N: usize>(arr: &mut [T; N], idx: usize, val: T) {
    if let Some(slot) = arr.get_mut(idx) {
        *slot = val;
    }
}

pub(super) fn live_mask_of(rem_max: [Bound; 4], count: u8) -> u8 {
    (0u8..count).fold(0u8, |m, j| {
        if !get_at(&rem_max, usize::from(j), Bound::Exact(0)).is_zero() {
            m | (1u8 << j)
        } else {
            m
        }
    })
}

fn fixed_mask_of(fixed: [u128; 4], count: u8) -> u8 {
    (0u8..count).fold(0u8, |m, j| {
        if get_at(&fixed, usize::from(j), 0) > 0 { m | (1u8 << j) } else { m }
    })
}

fn candidate_valid(
    src: AxisSource,
    demands: &AxisDemands,
    fixed_mask: u8,
    live_flex: u8,
    mask: u8,
) -> bool {
    let act = mask & !fixed_mask;
    let fixed_in = fixed_sum(src.fixed, mask);
    let max_in = if (mask & live_flex) != 0 {
        Bound::Exact(fixed_in).add(src.flex.max)
    } else {
        Bound::Exact(fixed_in)
    };
    let cross_ok = mask == 0
        || get_at(&src.cross_byte_caps, usize::from(mask), Bound::Unbounded).covers(src.bytes.min);
    (mask & !(fixed_mask | live_flex)) == 0
        && src.complete.max.covers(u128::from(mask.count_ones()))
        && (act & !live_flex) == 0
        && src.flex.max.covers(u128::from(act.count_ones()))
        && max_in.covers(src.complete.min)
        && demands.for_mask(mask).bytes.max.covers(src.bytes.min)
        && cross_ok
}

fn collect_raw(src: AxisSource, demands: &AxisDemands, fixed_mask: u8, live_flex: u8) -> ([u8; 16], usize) {
    let start = if src.bytes.min == 0 && src.complete.min == 0 { 0u8 } else { 1u8 };
    let mut raw = [0u8; 16];
    let mut len = 0usize;
    for mask in start..demands.mask_end {
        if candidate_valid(src, demands, fixed_mask, live_flex, mask) {
            set_at(&mut raw, len, mask);
            len += 1;
        }
    }
    (raw, len)
}

pub(super) fn build_candidates(
    src: AxisSource,
    demands: &AxisDemands,
    live_buckets: u8,
) -> Option<PreparedSource> {
    let fixed_mask = fixed_mask_of(src.fixed, demands.bucket_count);
    let live_flex = if src.flex.max.is_zero() { 0 } else { src.flex_mask & live_buckets };
    let (raw, raw_len) = collect_raw(src, demands, fixed_mask, live_flex);

    // Theorem 6 dominance: discard `a` if a strict superset `b` has identical activation cost.
    let mut cands = [0u8; 16];
    let mut cand_len = 0usize;
    let mut max_ones = 0u32;
    for i in 0..raw_len {
        let a = get_at(&raw, i, 0);
        let act_a = a & !fixed_mask;
        let dominated = (0..raw_len).any(|j| {
            let b = get_at(&raw, j, 0);
            b != a && (a & b) == a && (b & !fixed_mask) == act_a
        });
        if !dominated {
            set_at(&mut cands, cand_len, a);
            cand_len += 1;
            max_ones = max_ones.max(a.count_ones());
        }
    }
    if cand_len == 0 {
        return None;
    }
    if let Some(slice) = cands.get_mut(..cand_len) {
        slice.sort_unstable_by(|a, b| b.count_ones().cmp(&a.count_ones()).then_with(|| a.cmp(b)));
    }
    let shape = if max_ones <= 1 && src.bytes.is_exact() {
        SupportShape::AtomicExact
    } else {
        SupportShape::Splittable
    };
    Some(PreparedSource {
        src,
        fixed_mask,
        cands,
        cand_len: u8::try_from(cand_len).unwrap_or(0),
        shape,
    })
}

pub(super) fn source_sort_key(
    ps: &PreparedSource,
) -> (u8, Reverse<u128>, Bound, Interval, u8, [u128; 4]) {
    (
        ps.cand_len,
        Reverse(ps.src.bytes.min),
        ps.src.bytes.max,
        ps.src.complete,
        ps.src.flex_mask,
        ps.src.fixed,
    )
}

pub(super) fn compute_base_rem(
    sources: &[AxisSource],
    demands: &AxisDemands,
) -> Option<([u128; 4], [Bound; 4])> {
    let mut rem_min = [0u128; 4];
    let mut rem_max = [Bound::Exact(0); 4];
    for j in 0u8..demands.bucket_count {
        let idx = usize::from(j);
        let fixed_j: u128 = sources.iter().map(|s| get_at(&s.fixed, idx, 0)).sum();
        let bd = demands.bucket(j);
        set_at(&mut rem_max, idx, bd.calls.max.checked_sub(fixed_j)?);
        set_at(&mut rem_min, idx, bd.calls.min.saturating_sub(fixed_j));
    }
    Some((rem_min, rem_max))
}

pub(super) fn build_suffix_meta(pos: &[PreparedSource]) -> (u16, [u128; MAX_SOURCES + 1]) {
    let n = pos.len().min(MAX_SOURCES);
    let mut same_mask = 0u16;
    for i in 1..n {
        if let (Some(prev), Some(curr)) = (pos.get(i - 1), pos.get(i))
            && prev.src == curr.src
            && let Ok(shift) = u32::try_from(i)
            && let Some(bit) = 1u16.checked_shl(shift)
        {
            same_mask |= bit;
        }
    }
    let mut gcds = [0u128; MAX_SOURCES + 1];
    for i in (0..n).rev() {
        if let Some(ps) = pos.get(i) {
            let next_g = get_at(&gcds, i + 1, 0);
            let g = match ps.shape {
                SupportShape::AtomicExact if next_g != 1 => gcd(next_g, ps.src.bytes.min),
                SupportShape::AtomicExact | SupportShape::Splittable => 1,
            };
            set_at(&mut gcds, i, g);
        }
    }
    (same_mask, gcds)
}

pub(super) fn push_source_pools(ps: &PreparedSource, chosen: u8, pools: &mut Vec<CallPool>) -> bool {
    let act_cnt = u128::from((chosen & !ps.fixed_mask).count_ones());
    let Some(rf_max) = ps.src.flex.max.checked_sub(act_cnt) else {
        return false;
    };
    let rf_min = ps.src.flex.min.saturating_sub(act_cnt);
    let need_in = ps.src.complete.min.saturating_sub(fixed_sum(ps.src.fixed, chosen) + act_cnt);
    if need_in > 0 {
        let in_mask = ps.src.flex_mask & chosen;
        let Some(rem_max) = rf_max.checked_sub(need_in) else {
            return false;
        };
        if in_mask == 0 {
            return false;
        }
        pools.push(CallPool { mask: in_mask, calls: Interval::exact(need_in) });
        if !rem_max.is_zero() {
            pools.push(CallPool {
                mask: ps.src.flex_mask,
                calls: Interval { min: rf_min.saturating_sub(need_in), max: rem_max },
            });
        }
    } else if !rf_max.is_zero() {
        pools.push(CallPool { mask: ps.src.flex_mask, calls: Interval { min: rf_min, max: rf_max } });
    }
    true
}
