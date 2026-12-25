//! Mixed-level covering arrays and a deterministic MAP-Elites archive.
//! Caps apply to groups of columns, interaction flags, output cells and
//! evaluation work. Exceeding a cap returns an error without partial output.

use std::cmp::Reverse;
use std::collections::BTreeMap;

const LIMIT: &str = "covering array resource limit exceeded";
const MAX_GROUPS: usize = 65_536;
const MAX_INTERACTIONS: usize = 1_000_000;
const MAX_CELLS: usize = 1_000_000;
const MAX_WORK: usize = 32_000_000;

type Checked<T> = Result<T, &'static str>;
type Axis = (usize, usize); // Original column and cardinality in traversal order.

fn at<T>(items: &[T], index: usize) -> Checked<&T> {
    items.get(index).ok_or("missing covering array entry")
}

fn slot<T>(items: &mut [T], index: usize) -> Checked<&mut T> {
    items.get_mut(index).ok_or("missing covering array entry")
}

struct Random(u64);

impl Random {
    // SplitMix64. Callers sample only nonempty ranges.
    fn index(&mut self, bound: usize) -> Checked<usize> {
        let modulus = u64::try_from(bound).map_err(|_| LIMIT)?;
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        usize::try_from((z ^ (z >> 31)) % modulus).map_err(|_| LIMIT)
    }
}

fn validate_sizes(sizes: &[usize]) -> Checked<()> {
    if sizes.len() > MAX_GROUPS {
        return Err(LIMIT);
    }
    if sizes.is_empty() || sizes.contains(&0) {
        return Err("expected nonempty axes with positive cardinalities");
    }
    Ok(())
}

fn validate_row(sizes: &[usize], row: &[usize]) -> Checked<()> {
    if row.len() != sizes.len() || row.iter().zip(sizes).any(|(v, size)| v >= size) {
        return Err("row does not fit the axis sizes");
    }
    Ok(())
}

// One flag per mixed-radix tuple. Only this group's product must fit.
struct Group {
    axes: Vec<Axis>,
    seen: Vec<bool>,
}

impl Group {
    fn index(&self, row: &[usize]) -> Checked<usize> {
        let mut id = 0;
        for &(axis, size) in &self.axes {
            id = id * size + at(row, axis)?;
        }
        Ok(id)
    }

    fn decode(&self, width: usize, mut index: usize) -> Checked<Vec<usize>> {
        let mut row = vec![0; width];
        for &(axis, size) in self.axes.iter().rev() {
            *slot(&mut row, axis)? = index % size;
            index /= size;
        }
        Ok(row)
    }
}

struct Layout {
    order: Vec<Axis>,
    groups: Vec<Group>,
    total: usize,
}

impl Layout {
    fn new(sizes: &[usize], strength: usize) -> Checked<Self> {
        validate_sizes(sizes)?;
        if !(2..=4).contains(&strength) || strength > sizes.len() {
            return Err("strength must be 2, 3 or 4 and fit the axis count");
        }
        let mut order: Vec<_> = sizes.iter().copied().enumerate().collect();
        order.sort_by_key(|&(_, size)| Reverse(size));
        let mut layout = Self {
            order,
            groups: Vec::new(),
            total: 0,
        };
        layout.extend(&mut Vec::new(), 0, strength, 1)?;
        layout.groups.sort_by_key(|g| Reverse(g.seen.len()));
        Ok(layout)
    }

    fn extend(
        &mut self,
        axes: &mut Vec<Axis>,
        start: usize,
        left: usize,
        count: usize,
    ) -> Checked<()> {
        if left == 0 {
            self.total = self.total.saturating_add(count);
            if self.total > MAX_INTERACTIONS || self.groups.len() >= MAX_GROUPS {
                return Err(LIMIT);
            }
            self.groups.push(Group {
                axes: axes.to_vec(),
                seen: vec![false; count],
            });
            return Ok(());
        }
        for i in start..=self.order.len() - left {
            let &(axis, size) = at(&self.order, i)?;
            axes.push((axis, size));
            self.extend(axes, i + 1, left - 1, count.saturating_mul(size))?;
            axes.pop();
        }
        Ok(())
    }

    fn mark(&mut self, row: &[usize]) -> Checked<()> {
        for group in &mut self.groups {
            let id = group.index(row)?;
            *slot(&mut group.seen, id)? = true;
        }
        Ok(())
    }

    // Score a group exactly once, when its last free axis is assigned.
    fn finishing(&self, fixed: &Group) -> Checked<Vec<Vec<usize>>> {
        let mut lists = vec![Vec::new(); self.order.len()];
        for (i, group) in self.groups.iter().enumerate() {
            if let Some(&(axis, _)) = group.axes.iter().rev().find(|a| !fixed.axes.contains(a)) {
                slot(&mut lists, axis)?.push(i);
            }
        }
        Ok(lists)
    }

    fn score(&self, row: &[usize], list: &[usize]) -> Checked<usize> {
        let mut gain = 0;
        for &i in list {
            let group = at(&self.groups, i)?;
            gain += usize::from(!*at(&group.seen, group.index(row)?)?);
        }
        Ok(gain)
    }

    fn complete(
        &self,
        row: &mut [usize],
        lists: &[Vec<usize>],
        random: &mut Random,
    ) -> Checked<()> {
        for &(axis, n) in &self.order {
            let list = at(lists, axis)?;
            if list.is_empty() {
                continue;
            }
            let start = random.index(n)?;
            let mut best = (0, start);
            for i in 0..n {
                let value = (start + i) % n;
                *slot(row, axis)? = value;
                let gain = self.score(row, list)?;
                if gain > best.0 {
                    best = (gain, value);
                }
            }
            *slot(row, axis)? = best.1;
        }
        Ok(())
    }

    fn generate(mut self, sizes: &[usize], seed: u64) -> Checked<Vec<Vec<usize>>> {
        let mut random = Random(seed);
        let mut rows = Vec::new();
        let mut work = MAX_WORK;
        for i in 0..self.groups.len() {
            let group = at(&self.groups, i)?;
            let needed = group.seen.iter().filter(|&&hit| !hit).count();
            if needed == 0 {
                continue;
            }
            // Each row covers exactly one tuple of this fixed group.
            if rows.len() + needed > MAX_CELLS / sizes.len() {
                return Err(LIMIT);
            }
            let lists = self.finishing(group)?;
            let columns = lists.iter().zip(sizes);
            let scores: usize = columns.map(|(list, n)| list.len() * n).sum();
            let cost = scores + self.groups.len() + sizes.len();
            work = work.checked_sub(cost.saturating_mul(needed)).ok_or(LIMIT)?;
            let count = group.seen.len();
            let start = random.index(count)?;
            for offset in 0..count {
                let id = (start + offset) % count;
                let fixed = at(&self.groups, i)?;
                if *at(&fixed.seen, id)? {
                    continue;
                }
                let mut row = fixed.decode(sizes.len(), id)?;
                self.complete(&mut row, &lists, &mut random)?;
                self.mark(&row)?;
                rows.push(row);
            }
        }
        Ok(rows)
    }
}

/// Cover every combination on every set of 2, 3 or 4 axes, largest groups
/// first. The seed rotates tuple traversal and breaks ties when filling rows.
pub fn schedule(
    sizes: &[usize],
    strength: usize,
    seed: u64,
) -> Result<Vec<Vec<usize>>, &'static str> {
    let rows = Layout::new(sizes, strength)?.generate(sizes, seed)?;
    let (covered, total) = coverage(sizes, strength, &rows)?;
    if covered != total {
        return Err("incomplete covering array");
    }
    Ok(rows)
}

/// Count distinct interactions hit and required. Reject any malformed row.
pub fn coverage(
    sizes: &[usize],
    strength: usize,
    rows: &[Vec<usize>],
) -> Result<(usize, usize), &'static str> {
    let mut layout = Layout::new(sizes, strength)?;
    let work_per_row = layout.groups.len().max(sizes.len());
    if rows.len() > MAX_WORK / work_per_row {
        return Err(LIMIT);
    }
    for row in rows {
        validate_row(sizes, row)?;
        layout.mark(row)?;
    }
    let mut covered = 0;
    for group in layout.groups {
        covered += group.seen.iter().filter(|&&hit| hit).count();
    }
    Ok((covered, layout.total))
}

struct Elite {
    genes: Vec<usize>,
    fitness: u32,
}

impl Elite {
    fn mutate(&self, axes: &mut [Axis], random: &mut Random) -> Checked<Vec<usize>> {
        let mut child = self.genes.to_vec();
        for i in 0..axes.len().min(2) {
            let next = i + random.index(axes.len() - i)?;
            axes.swap(i, next);
            let &(axis, size) = at(axes, i)?;
            let value = random.index(size - 1)?;
            let gene = slot(&mut child, axis)?;
            *gene = value + usize::from(value >= *gene);
        }
        Ok(child)
    }
}

/// One highest-fitness genome per descriptor, ordered for seed replay.
#[derive(Default)]
pub struct Archive {
    cells: BTreeMap<Vec<usize>, Elite>,
}

impl Archive {
    /// A descriptor owns one elite. The first observation wins fitness ties.
    pub fn observe(&mut self, descriptor: Vec<usize>, genes: Vec<usize>, fitness: u32) {
        if let Some(current) = self.cells.get(&descriptor)
            && current.fitness >= fitness
        {
            return;
        }
        self.cells.insert(descriptor, Elite { genes, fitness });
    }

    /// Cycle through elites from a seeded start and change two distinct
    /// mutable axes (one if necessary). Without parents or mutable axes,
    /// return no children. Validate elite dimensions before sampling.
    pub fn offspring(
        &self,
        sizes: &[usize],
        seed: u64,
        budget: usize,
    ) -> Result<Vec<Vec<usize>>, &'static str> {
        validate_sizes(sizes)?;
        if budget > MAX_CELLS / sizes.len() || self.len() > MAX_WORK / sizes.len() {
            return Err(LIMIT);
        }
        for elite in self.cells.values() {
            validate_row(sizes, &elite.genes)?;
        }
        let columns = sizes.iter().copied().enumerate();
        let mut axes: Vec<_> = columns.filter(|&(_, size)| size > 1).collect();
        if self.is_empty() || axes.is_empty() || budget == 0 {
            return Ok(Vec::new());
        }
        let mut random = Random(seed);
        let start = random.index(self.len())?;
        let parents = self.cells.values().cycle().skip(start).take(budget);
        parents.map(|p| p.mutate(&mut axes, &mut random)).collect()
    }

    pub fn len(&self) -> usize {
        self.cells.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cells.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::{Checked, Layout, validate_row};

    #[test]
    fn mixed_radices_round_trip_in_original_columns() -> Checked<()> {
        let sizes = [2, 4, 1, 3];
        for group in Layout::new(&sizes, 3)?.groups {
            for id in 0..group.seen.len() {
                let row = group.decode(sizes.len(), id)?;
                validate_row(&sizes, &row)?;
                assert_eq!(group.index(&row)?, id);
            }
        }
        Ok(())
    }
}
