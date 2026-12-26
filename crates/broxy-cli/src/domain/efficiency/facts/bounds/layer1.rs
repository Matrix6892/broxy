//! Exact polynomial Layer 1 subset bounds and shared Hoffman bipartite circulation checker.
//!
//! Eliminates single-call budget double-counting ("one remaining call paying for two outputs")
//! via Top-E call-budgeted byte maxima, dual minimum forced bytes, shared-budget complete caps,
//! and exact integral bipartite circulation checks over all 2^m bucket subsets.

use super::interval::{Bound, Interval};
use super::sources::AxisSource;
use crate::domain::efficiency::totals::Volume;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct BucketDemand {
    pub(super) calls: Interval,
    pub(super) bytes: Interval,
}

impl BucketDemand {
    pub(super) const fn empty() -> Self {
        Self { calls: Interval::exact(0), bytes: Interval::exact(0) }
    }

    pub(super) const fn unbounded() -> Self {
        Self { calls: Interval::unbounded(), bytes: Interval::unbounded() }
    }

    pub(super) fn add_volume(&mut self, vol: Volume) {
        self.calls = self.calls.add(Interval::from_u64(vol.calls));
        self.bytes = self.bytes.add(Interval::from_u64(vol.output_bytes));
    }

    const fn add(self, other: Self) -> Self {
        Self { calls: self.calls.add(other.calls), bytes: self.bytes.add(other.bytes) }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct AxisDemands {
    buckets: [BucketDemand; 4],
    by_mask: [BucketDemand; 16],
    pub(super) bucket_count: u8,
    pub(super) mask_end: u8,
}

impl AxisDemands {
    pub(super) fn new(buckets: [BucketDemand; 4], bucket_count: u8) -> Self {
        let mask_end = 1u8 << bucket_count;
        let mut by_mask = [BucketDemand::empty(); 16];
        for mask in 1u8..mask_end {
            let mut sum = BucketDemand::empty();
            for j in 0u8..bucket_count {
                if (mask & (1u8 << j)) != 0
                    && let Some(&bd) = buckets.get(usize::from(j))
                {
                    sum = sum.add(bd);
                }
            }
            if let Some(slot) = by_mask.get_mut(usize::from(mask)) {
                *slot = sum;
            }
        }
        Self { buckets, by_mask, bucket_count, mask_end }
    }

    pub(super) fn bucket(&self, idx: u8) -> BucketDemand {
        self.buckets.get(usize::from(idx)).copied().unwrap_or(BucketDemand::empty())
    }

    pub(super) fn for_mask(&self, mask: u8) -> BucketDemand {
        self.by_mask.get(usize::from(mask)).copied().unwrap_or(BucketDemand::empty())
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct CallPool {
    pub(super) mask: u8,
    pub(super) calls: Interval,
}

pub(super) const fn fixed_sum(fixed: [u128; 4], mask: u8) -> u128 {
    let [f0, f1, f2, f3] = fixed;
    let b0 = if (mask & 1) != 0 { f0 } else { 0 };
    let b1 = if (mask & 2) != 0 { f1 } else { 0 };
    let b2 = if (mask & 4) != 0 { f2 } else { 0 };
    let b3 = if (mask & 8) != 0 { f3 } else { 0 };
    b0 + b1 + b2 + b3
}

const fn bound_sum_4(vals: [Bound; 4], mask: u8) -> Bound {
    let [v0, v1, v2, v3] = vals;
    let b0 = if (mask & 1) != 0 { v0 } else { Bound::Exact(0) };
    let b1 = if (mask & 2) != 0 { v1 } else { Bound::Exact(0) };
    let b2 = if (mask & 4) != 0 { v2 } else { Bound::Exact(0) };
    let b3 = if (mask & 8) != 0 { v3 } else { Bound::Exact(0) };
    b0.add(b1).add(b2).add(b3)
}

/// Exact Hoffman integral circulation check for bipartite call pools -> buckets (`m <= 4`).
pub(super) fn hoffman_fits(
    pools: &[CallPool],
    rem_min: [u128; 4],
    rem_max: [Bound; 4],
    mask_end: u8,
) -> bool {
    if pools.iter().any(|p| p.mask == 0 && p.calls.min > 0) {
        return false;
    }
    for mask in 1u8..mask_end {
        let need_min = fixed_sum(rem_min, mask);
        let need_max = bound_sum_4(rem_max, mask);
        let mut forced_supply = 0u128;
        let mut cap_supply = Bound::Exact(0);
        for &pool in pools {
            if pool.mask != 0 && (pool.mask & !mask) == 0 {
                forced_supply += pool.calls.min;
            }
            if (pool.mask & mask) != 0 {
                cap_supply = cap_supply.add(pool.calls.max);
            }
        }
        if !need_max.covers(forced_supply) || !cap_supply.covers(need_min) {
            return false;
        }
    }
    true
}

fn forced_in_mask(src: AxisSource, mask: u8, comp_mask: u8) -> (u128, Bound) {
    let fixed_in = fixed_sum(src.fixed, mask);
    let flex_in = (src.flex_mask & mask) != 0;
    let flex_out = (src.flex_mask & comp_mask) != 0;
    if flex_in && !flex_out {
        let opt = src.flex.max.checked_sub(src.flex.min).unwrap_or(Bound::Exact(0));
        (fixed_in + src.flex.min, opt)
    } else if flex_in {
        (fixed_in, src.flex.max)
    } else {
        (fixed_in, Bound::Exact(0))
    }
}

fn forced_complete_in(src: AxisSource, fc_in: u128, all_mask: u8) -> u128 {
    let fixed_all = fixed_sum(src.fixed, all_mask);
    match Bound::Exact(fixed_all).add(src.flex.max) {
        Bound::Exact(c_max) => fc_in.saturating_sub(c_max.saturating_sub(src.complete.min)),
        Bound::Unbounded => 0,
    }
}

fn single_bucket_complete_needs(sources: &[AxisSource], demands: &AxisDemands) -> [u128; 4] {
    let all_mask = demands.mask_end - 1;
    let mut needs = [0u128; 4];
    for j in 0u8..demands.bucket_count {
        let bit = 1u8 << j;
        let comp = all_mask & !bit;
        let forced_k: u128 = sources
            .iter()
            .map(|&s| forced_complete_in(s, forced_in_mask(s, bit, comp).0, all_mask))
            .sum();
        let min_k = u128::from(demands.bucket(j).bytes.min > 0);
        if let Some(slot) = needs.get_mut(usize::from(j)) {
            *slot = forced_k.max(min_k);
        }
    }
    needs
}

fn budget_cap(limit: Bound, len: usize) -> usize {
    match limit {
        Bound::Exact(e) => usize::try_from(e).unwrap_or(len).min(len),
        Bound::Unbounded => len,
    }
}

struct MaskAccum {
    sum_fc_in: u128,
    sum_fc_out: u128,
    sum_forced_k: u128,
    max_c: Bound,
    sum_base_k: Bound,
    sum_full_k: Bound,
    free_bytes: Bound,
    paid_bytes: Vec<Bound>,
    always_forced_b: u128,
    escapable_b: Vec<u128>,
}

impl MaskAccum {
    fn add_source(&mut self, src: AxisSource, mask: u8, all_mask: u8) {
        let comp_mask = all_mask & !mask;
        let (fc_in, flex_opt_in) = forced_in_mask(src, mask, comp_mask);
        let (fc_out, _) = forced_in_mask(src, comp_mask, mask);
        self.sum_fc_in += fc_in;
        self.sum_fc_out += fc_out;
        self.sum_forced_k += forced_complete_in(src, fc_in, all_mask);
        let sc_full = Bound::Exact(fc_in).add(flex_opt_in);
        self.max_c = self.max_c.add(sc_full);
        self.sum_base_k = self.sum_base_k.add(src.complete.max.min_with(Bound::Exact(fc_in)));
        self.sum_full_k = self.sum_full_k.add(src.complete.max.min_with(sc_full));
        if !src.complete.max.is_zero() && !src.bytes.max.is_zero() {
            if fc_in > 0 {
                self.free_bytes = self.free_bytes.add(src.bytes.max);
            } else if !flex_opt_in.is_zero() {
                self.paid_bytes.push(src.bytes.max);
            }
        }
        if src.bytes.min > 0 && fc_out == 0 {
            if (src.flex_mask & comp_mask) == 0 || src.flex.max.is_zero() {
                self.always_forced_b += src.bytes.min;
            } else {
                self.escapable_b.push(src.bytes.min);
            }
        }
    }

    fn collect(sources: &[AxisSource], mask: u8, all_mask: u8) -> Self {
        let mut acc = Self {
            sum_fc_in: 0,
            sum_fc_out: 0,
            sum_forced_k: 0,
            max_c: Bound::Exact(0),
            sum_base_k: Bound::Exact(0),
            sum_full_k: Bound::Exact(0),
            free_bytes: Bound::Exact(0),
            paid_bytes: Vec::with_capacity(sources.len()),
            always_forced_b: 0,
            escapable_b: Vec::with_capacity(sources.len()),
        };
        for &src in sources {
            acc.add_source(src, mask, all_mask);
        }
        acc
    }
}

fn check_mask_layer1(
    sources: &[AxisSource],
    demands: &AxisDemands,
    mask: u8,
    single_needs: [u128; 4],
) -> bool {
    let all_mask = demands.mask_end - 1;
    let comp_mask = all_mask & !mask;
    let dem = demands.for_mask(mask);
    let mut acc = MaskAccum::collect(sources, mask, all_mask);

    let Some(extra_in) = dem.calls.max.checked_sub(acc.sum_fc_in) else {
        return false;
    };
    if !acc.max_c.covers(dem.calls.min) {
        return false;
    }
    let take = budget_cap(extra_in, acc.paid_bytes.len());
    acc.paid_bytes.sort_unstable_by(|a, b| b.cmp(a));
    let max_b = acc.paid_bytes.iter().take(take).fold(acc.free_bytes, |sum, &b| sum.add(b));
    let max_k = acc.sum_base_k.add(extra_in).min_with(acc.sum_full_k);
    if !max_b.covers(dem.bytes.min) || !max_k.covers(acc.sum_forced_k.max(fixed_sum(single_needs, mask))) {
        return false;
    }

    let extra_out = if comp_mask == 0 {
        Bound::Exact(0)
    } else {
        let Some(rem) = demands.for_mask(comp_mask).calls.max.checked_sub(acc.sum_fc_out) else {
            return false;
        };
        rem
    };
    let must_stay = acc.escapable_b.len() - budget_cap(extra_out, acc.escapable_b.len());
    if must_stay > 0 {
        acc.escapable_b.sort_unstable();
        acc.always_forced_b += acc.escapable_b.iter().take(must_stay).sum::<u128>();
    }
    dem.bytes.max.covers(acc.always_forced_b)
}

pub(super) fn check_layer1(sources: &[AxisSource], demands: &AxisDemands) -> bool {
    let single_needs = single_bucket_complete_needs(sources, demands);
    (1u8..demands.mask_end).all(|mask| check_mask_layer1(sources, demands, mask, single_needs))
}
