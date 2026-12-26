//! Bounded search for possible allocations after checking subset bounds.
//!
//! Resolves indivisible complete outputs (`complete == 1`), cross-bucket call competition,
//! and multi-source subset-sum constraints within a fixed search budget.

use super::super::LogViewStatus;
use super::candidates::{
    MAX_SOURCES, PreparedSource, SupportShape, build_candidates, build_suffix_meta,
    compute_base_rem, get_at, live_mask_of, push_source_pools, set_at, source_sort_key,
};
use super::interval::Bound;
use super::layer1::{AxisDemands, CallPool, check_layer1, hoffman_fits};
use super::sources::AxisSource;

const MAX_SEARCH_NODES: u32 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SearchOutcome {
    Feasible,
    Infeasible,
    BudgetExhausted,
}

#[derive(Clone, Copy)]
struct SearchState {
    rem_c_max: [Bound; 4],
    act_count: [u128; 4],
    forced_b: [u128; 16],
    cap_b: [Bound; 16],
    chosen: [u8; MAX_SOURCES],
    chosen_idx: [u8; MAX_SOURCES],
    shape: SupportShape,
}

struct Solver {
    demands: AxisDemands,
    base_rem_min: [u128; 4],
    base_pools: Vec<CallPool>,
    sources: Vec<PreparedSource>,
    same_as_prev_mask: u16,
    suffix_gcd: [u128; MAX_SOURCES + 1],
}

impl Solver {
    fn build(sources: &[AxisSource], demands: &AxisDemands) -> Option<(Self, [Bound; 4])> {
        let (base_rem_min, base_rem_max) = compute_base_rem(sources, demands)?;
        let live = live_mask_of(base_rem_max, demands.bucket_count);
        let mut base_pools = Vec::with_capacity(sources.len());
        let mut pos = Vec::with_capacity(sources.len());
        for &src in sources {
            if src.bytes.max.is_zero() {
                if !src.flex.max.is_zero() || src.flex.min > 0 {
                    base_pools.push(CallPool { mask: src.flex_mask, calls: src.flex });
                }
            } else {
                pos.push(build_candidates(src, demands, live)?);
            }
        }
        pos.sort_unstable_by_key(source_sort_key);
        let (same_as_prev_mask, suffix_gcd) = build_suffix_meta(&pos);
        let solver = Self {
            demands: *demands,
            base_rem_min,
            base_pools,
            sources: pos,
            same_as_prev_mask,
            suffix_gcd,
        };
        Some((solver, base_rem_max))
    }

    fn verify_leaf(&self, state: &SearchState) -> bool {
        let mut pools = Vec::with_capacity(self.base_pools.len() + self.sources.len() * 2);
        pools.extend_from_slice(&self.base_pools);
        for (i, ps) in self.sources.iter().enumerate() {
            if !push_source_pools(ps, get_at(&state.chosen, i, 0), &mut pools) {
                return false;
            }
        }
        let mut cur_min = [0u128; 4];
        for j in 0u8..self.demands.bucket_count {
            let idx = usize::from(j);
            let rem = get_at(&self.base_rem_min, idx, 0)
                .saturating_sub(get_at(&state.act_count, idx, 0));
            set_at(&mut cur_min, idx, rem);
        }
        hoffman_fits(&pools, cur_min, state.rem_c_max, self.demands.mask_end)
    }

    fn forward_cuts_ok(&self, idx: usize, state: &SearchState) -> bool {
        let live_act = live_mask_of(state.rem_c_max, self.demands.bucket_count);
        let mut dyn_opt = [Bound::Exact(0); 16];
        let mut dyn_must = [0u128; 16];
        for ps in self.sources.iter().skip(idx) {
            let mut has_cand = false;
            let mut union_m = 0u8;
            for &cand in ps.cands.iter().take(usize::from(ps.cand_len)) {
                if ((cand & !ps.fixed_mask) & !live_act) == 0 {
                    has_cand = true;
                    union_m |= cand;
                }
            }
            if !has_cand {
                return false;
            }
            for mask in 1u8..self.demands.mask_end {
                let m = usize::from(mask);
                if (union_m & mask) != 0 {
                    let prev = get_at(&dyn_opt, m, Bound::Exact(0));
                    set_at(&mut dyn_opt, m, prev.add(ps.src.bytes.max));
                }
                if ps.src.bytes.min > 0 && (union_m & !mask) == 0 {
                    let updated = get_at(&dyn_must, m, 0) + ps.src.bytes.min;
                    set_at(&mut dyn_must, m, updated);
                }
            }
        }
        (1u8..self.demands.mask_end).all(|mask| {
            let m = usize::from(mask);
            let dem = self.demands.for_mask(mask);
            let forced = get_at(&state.forced_b, m, 0) + get_at(&dyn_must, m, 0);
            let cap = get_at(&state.cap_b, m, Bound::Exact(0))
                .add(get_at(&dyn_opt, m, Bound::Exact(0)));
            dem.bytes.max.covers(forced) && cap.covers(dem.bytes.min)
        })
    }

    fn gcd_ok(&self, idx: usize, state: &SearchState) -> bool {
        if matches!(state.shape, SupportShape::Splittable) {
            return true;
        }
        let g = get_at(&self.suffix_gcd, idx, 0);
        if g <= 1 {
            return true;
        }
        (0u8..self.demands.bucket_count).all(|j| {
            let bd = self.demands.bucket(j);
            if !bd.bytes.is_exact() {
                return true;
            }
            let assigned = get_at(&state.forced_b, usize::from(1u8 << j), 0);
            bd.bytes.min.checked_sub(assigned).is_some_and(|rem| rem.is_multiple_of(g))
        })
    }

    fn apply_choice(
        &self,
        idx: usize,
        ps: &PreparedSource,
        ci: u8,
        cand: u8,
        state: &SearchState,
    ) -> Option<SearchState> {
        let mut next = *state;
        let act = cand & !ps.fixed_mask;
        for j in 0u8..self.demands.bucket_count {
            if (act & (1u8 << j)) != 0 {
                let b = usize::from(j);
                let dec = get_at(&next.rem_c_max, b, Bound::Exact(0)).checked_sub(1)?;
                set_at(&mut next.rem_c_max, b, dec);
                let activated = get_at(&next.act_count, b, 0) + 1;
                set_at(&mut next.act_count, b, activated);
            }
        }
        for mask in 1u8..self.demands.mask_end {
            let m = usize::from(mask);
            if cand != 0 && (cand & !mask) == 0 {
                let updated = get_at(&next.forced_b, m, 0) + ps.src.bytes.min;
                if !self.demands.for_mask(mask).bytes.max.covers(updated) {
                    return None;
                }
                set_at(&mut next.forced_b, m, updated);
            }
            if (cand & mask) != 0 {
                let prev = get_at(&next.cap_b, m, Bound::Exact(0));
                set_at(&mut next.cap_b, m, prev.add(ps.src.bytes.max));
            }
        }
        set_at(&mut next.chosen, idx, cand);
        set_at(&mut next.chosen_idx, idx, ci);
        if cand.count_ones() > 1 || !ps.src.bytes.is_exact() {
            next.shape = SupportShape::Splittable;
        }
        Some(next)
    }

    fn same_as_prev(&self, idx: usize) -> bool {
        u32::try_from(idx)
            .ok()
            .and_then(|shift| 1u16.checked_shl(shift))
            .is_some_and(|bit| (self.same_as_prev_mask & bit) != 0)
    }

    fn dfs(&self, idx: usize, state: &SearchState, nodes_left: &mut u32) -> SearchOutcome {
        if !self.forward_cuts_ok(idx, state) || !self.gcd_ok(idx, state) {
            return SearchOutcome::Infeasible;
        }
        if idx == self.sources.len() {
            return if self.verify_leaf(state) {
                SearchOutcome::Feasible
            } else {
                SearchOutcome::Infeasible
            };
        }
        if *nodes_left == 0 {
            return SearchOutcome::BudgetExhausted;
        }
        *nodes_left -= 1;
        let Some(ps) = self.sources.get(idx) else {
            return SearchOutcome::Infeasible;
        };
        let start_ci = if idx > 0 && self.same_as_prev(idx) {
            get_at(&state.chosen_idx, idx - 1, 0)
        } else {
            0
        };
        for ci in start_ci..ps.cand_len {
            let cand = get_at(&ps.cands, usize::from(ci), 0);
            let Some(next) = self.apply_choice(idx, ps, ci, cand, state) else {
                continue;
            };
            match self.dfs(idx + 1, &next, nodes_left) {
                SearchOutcome::Feasible => return SearchOutcome::Feasible,
                SearchOutcome::BudgetExhausted => return SearchOutcome::BudgetExhausted,
                SearchOutcome::Infeasible => (),
            }
        }
        SearchOutcome::Infeasible
    }
}

pub(super) fn solve_with_budget(
    sources: &[AxisSource],
    demands: &AxisDemands,
    budget: u32,
) -> (Result<(), LogViewStatus>, u32) {
    if !check_layer1(sources, demands) {
        return (Err(LogViewStatus::Inconsistent), 0);
    }
    let Some((solver, base_rem_max)) = Solver::build(sources, demands) else {
        return (Err(LogViewStatus::Inconsistent), 0);
    };
    if solver.sources.len() > MAX_SOURCES {
        return (Err(LogViewStatus::Unavailable), 0);
    }
    let init = SearchState {
        rem_c_max: base_rem_max,
        act_count: [0; 4],
        forced_b: [0; 16],
        cap_b: [Bound::Exact(0); 16],
        chosen: [0; MAX_SOURCES],
        chosen_idx: [0; MAX_SOURCES],
        shape: SupportShape::AtomicExact,
    };
    let mut left = budget;
    let ok = match solver.dfs(0, &init, &mut left) {
        SearchOutcome::Feasible => Ok(()),
        SearchOutcome::Infeasible => Err(LogViewStatus::Inconsistent),
        SearchOutcome::BudgetExhausted => Err(LogViewStatus::Unavailable),
    };
    (ok, budget - left)
}

pub(super) fn check_axis_feasible(
    sources: &[AxisSource],
    demands: &AxisDemands,
) -> Result<(), LogViewStatus> {
    solve_with_budget(sources, demands, MAX_SEARCH_NODES).0
}
