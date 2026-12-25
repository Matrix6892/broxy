use std::collections::BTreeSet;

use broxy_adversary::domain::coverage::{Archive, coverage, schedule};

type TestResult = Result<(), &'static str>;
const SIZES: [usize; 6] = [5, 2, 3, 3, 2, 2];

// Independent oracle for small cases: enumerate subsets by bit mask, then
// compare distinct tuples directly with the product of the selected sizes.
fn check_projections(sizes: &[usize], strength: usize, rows: &[Vec<usize>]) -> usize {
    for row in rows {
        assert_eq!(row.len(), sizes.len());
        assert!(row.iter().zip(sizes).all(|(v, n)| v < n));
    }
    assert_eq!(rows.iter().collect::<BTreeSet<_>>().len(), rows.len());
    let mut total = 0;
    for subset in 1usize..(1 << sizes.len()) {
        if usize::try_from(subset.count_ones()) != Ok(strength) {
            continue;
        }
        let select = |values: &[usize]| {
            let mut projected = Vec::new();
            for (i, &v) in values.iter().enumerate() {
                if subset & (1 << i) != 0 {
                    projected.push(v);
                }
            }
            projected
        };
        let expected: usize = select(sizes).iter().product();
        let mut tuples = BTreeSet::new();
        for row in rows {
            tuples.insert(select(row));
        }
        assert_eq!(tuples.len(), expected, "subset {subset:b}");
        total += expected;
    }
    total
}

#[test]
fn mixed_levels_are_compact_complete_and_reproducible() -> TestResult {
    for (t, total, max_rows) in [(2, 117, 30), (3, 419, 90), (4, 826, 180)] {
        for seed in [0, 42, u64::MAX] {
            let rows = schedule(&SIZES, t, seed)?;
            assert_eq!(check_projections(&SIZES, t, &rows), total);
            assert_eq!(coverage(&SIZES, t, &rows)?, (total, total));
            assert!(rows.len() <= max_rows, "t={t}, {} rows", rows.len());
            assert_eq!(schedule(&SIZES, t, seed)?, rows);
        }
        assert_ne!(schedule(&SIZES, t, 1)?, schedule(&SIZES, t, 2)?);
    }
    Ok(())
}

#[test]
fn added_axes_singletons_and_full_strength() -> TestResult {
    for sizes in [
        [1, 1, 1, 1].as_slice(),
        &[1, 3, 2, 4],
        &[2, 5, 3, 3, 2, 2, 1, 4],
    ] {
        for t in 2..=4 {
            let rows = schedule(sizes, t, 7)?;
            let expected = check_projections(sizes, t, &rows);
            assert_eq!(coverage(sizes, t, &rows)?, (expected, expected));
        }
    }
    assert_eq!(schedule(&[2, 3], 2, 7)?.len(), 6);
    assert_eq!(schedule(&[1; 8], 4, 7)?, vec![vec![0; 8]]);
    Ok(())
}

#[test]
fn pairwise_coverage_does_not_require_the_cartesian_product_to_fit() -> TestResult {
    let sizes = [2; 65];
    let rows = schedule(&sizes, 2, 0)?;
    assert_eq!(coverage(&sizes, 2, &rows)?, (8320, 8320));
    assert!(rows.len() < 64);
    Ok(())
}

#[test]
fn coverage_counts_distinct_interactions_and_validates_every_row() -> TestResult {
    let sizes = [2, 2, 3];
    let rows = [vec![0, 0, 0], vec![0, 0, 0], vec![0, 1, 0]];
    assert_eq!(coverage(&sizes, 2, &[])?, (0, 16));
    assert_eq!(coverage(&sizes, 2, &rows)?, (5, 16));
    assert_eq!(coverage(&sizes, 3, &rows)?, (2, 12));
    for invalid in [vec![0, 0], vec![0, 0, 0, 0], vec![0, 0, 3]] {
        let mut complete = schedule(&sizes, 2, 0)?;
        complete.push(invalid);
        assert!(coverage(&sizes, 2, &complete).is_err());
    }
    Ok(())
}

#[test]
fn rejects_invalid_or_unbounded_requests() {
    for (sizes, t) in [
        ([].as_slice(), 2),
        (&[2], 2),
        (&[1, 1, 1], 4),
        (&[2, 3], 0),
        (&[2, 3], 1),
        (&[2; 5], 5),
        (&[2, 0, 3], 2),
        (&[usize::MAX, 2], 2),
        (&[100; 4], 4),
        (&[2; 100], 4),
    ] {
        assert!(schedule(sizes, t, 0).is_err());
        assert!(coverage(sizes, t, &[]).is_err());
    }
}

#[test]
fn schedule_rejects_excessive_rows_or_work_even_when_tuples_fit() -> TestResult {
    for sizes in [[1000, 1000].as_slice(), &[500, 500, 100]] {
        let (covered, total) = coverage(sizes, 2, &[])?;
        assert_eq!(covered, 0);
        assert!(total > 0);
        assert!(schedule(sizes, 2, 0).is_err());
    }
    Ok(())
}

#[test]
fn archive_keeps_the_first_best_and_mutates_distinct_axes() -> TestResult {
    let mut archive = Archive::default();
    assert!(archive.is_empty());
    assert!(archive.offspring(&SIZES, 7, 10)?.is_empty());
    archive.observe(vec![1], vec![1, 0, 1], 1);
    archive.observe(vec![1], vec![0, 0, 0], 2);
    archive.observe(vec![1], vec![1, 0, 1], 2);
    archive.observe(vec![1], vec![1, 0, 1], 0);
    assert_eq!(archive.len(), 1);
    assert_eq!(archive.offspring(&[2, 1, 2], 0, 1)?, vec![vec![1, 0, 1]]);
    assert_eq!(archive.offspring(&[2, 1, 1], 0, 1)?, vec![vec![1, 0, 0]]);
    assert!(archive.offspring(&[1; 3], 0, 1)?.is_empty());
    assert!(archive.offspring(&[2; 3], 0, 0)?.is_empty());
    Ok(())
}

#[test]
fn offspring_replays_across_descriptor_insertion_orders() -> TestResult {
    let mut first = Archive::default();
    let mut second = Archive::default();
    for i in 0..2 {
        first.observe(vec![i], vec![i; 6], 1);
        second.observe(vec![1 - i], vec![1 - i; 6], 1);
    }
    let rows = first.offspring(&SIZES, 42, 32)?;
    assert_eq!(first.len(), 2);
    assert_eq!(rows.len(), 32);
    assert_eq!(second.offspring(&SIZES, 42, 32)?, rows);
    assert_ne!(first.offspring(&SIZES, 123, 32)?, rows);
    let mut zeros = 0;
    for row in rows {
        assert_eq!(row.len(), SIZES.len());
        assert!(row.iter().zip(&SIZES).all(|(v, n)| v < n));
        let distance = |parent| row.iter().filter(|&&v| v != parent).count();
        if distance(0) == 2 {
            zeros += 1;
        } else {
            assert_eq!(distance(1), 2);
        }
    }
    assert_eq!(zeros, 16);
    Ok(())
}

#[test]
fn offspring_rejects_invalid_elites_and_extreme_budgets() {
    let mut archive = Archive::default();
    archive.observe(vec![0], vec![0, 2], u32::MAX);
    for sizes in [[].as_slice(), &[2], &[3, 0], &[2, 2], &[3, 3, 3]] {
        assert!(archive.offspring(sizes, 1, 1).is_err());
    }
    assert!(archive.offspring(&[2, 3], 0, usize::MAX).is_err());
}
