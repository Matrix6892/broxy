//! Binary Cleanlab confident_learning filter. See tools/gate2_lab/quality4/README.md.
use super::{
    Cause, Group, Issue,
    model::{Forecast, Prediction},
};
use broxy_gate2d::{domain::corpus::Case, shell::Result};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const EPS: f64 = 1e-6;

#[derive(Serialize, Debug)]
pub(super) struct Summary {
    pub thresholds: [f64; 2],
    pub raw_confident_counts: [[usize; 2]; 2],
    pub off_diagonal_indices: Vec<usize>,
    pub suspicious_indices: Vec<usize>,
    pub obvious_indices: Vec<usize>,
}

fn thresholds(rows: &[Prediction]) -> Result<[f64; 2]> {
    let mut sums = [0.0_f64; 2];
    let mut counts = [0_u32; 2];
    for row in rows {
        let p = row.probs.get(row.y).ok_or("invalid class")?;
        *sums.get_mut(row.y).ok_or("invalid class")? += p;
        *counts.get_mut(row.y).ok_or("invalid class")? += 1;
    }
    for (threshold, count) in sums.iter_mut().zip(counts) {
        *threshold = if count == 0 {
            2.0
        } else {
            (*threshold / f64::from(count)).max(2.0 * EPS)
        };
    }
    Ok(sums)
}

fn assigned([p0, p1]: [f64; 2], [t0, t1]: [f64; 2]) -> Option<usize> {
    match (p0 >= t0 - EPS, p1 >= t1 - EPS) {
        (false, false) => None,
        (true, false) => Some(0),
        (false, true) => Some(1),
        (true, true) => Some(usize::from(p1 > p0)),
    }
}

pub(super) fn summarize(rows: &[Prediction]) -> Result<Summary> {
    let thresholds = thresholds(rows)?;
    let mut counts = [[0; 2]; 2];
    let mut off_diagonal_indices = Vec::new();
    let mut suspicious_indices = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let Some(label) = assigned(row.probs, thresholds) else {
            continue;
        };
        let bins = counts.get_mut(row.y).ok_or("invalid class")?;
        *bins.get_mut(label).ok_or("invalid bin")? += 1;
        if label != row.y {
            off_diagonal_indices.push(i);
            // Cleanlab filter._reduce_issues biases near ties toward the given class.
            let mut adjusted = row.probs;
            *adjusted.get_mut(row.y).ok_or("invalid class")? += EPS;
            let [p0, p1] = adjusted;
            if usize::from(p1 > p0) != row.y {
                suspicious_indices.push(i);
            }
        }
    }
    Ok(Summary {
        thresholds,
        raw_confident_counts: counts,
        off_diagonal_indices,
        suspicious_indices,
        obvious_indices: Vec::new(),
    })
}

fn corroborated(case: &Case, fold: usize, samples: &[(usize, &Case)], folds: &[usize]) -> bool {
    if !case.must_preserve.is_empty() {
        return false;
    }
    let mut seen = BTreeMap::<&str, BTreeSet<usize>>::new();
    for (&(group, example), &training_fold) in samples.iter().zip(folds) {
        if training_fold == fold {
            continue;
        }
        for hit in &example.gold_spans {
            let span = hit.substring.as_str();
            if span.split_whitespace().nth(1).is_none() {
                continue;
            }
            let occurs = case.text.match_indices(span).any(|(start, _)| {
                let before = case.text.get(..start).and_then(|s| s.chars().next_back());
                let after = case
                    .text
                    .get(start + span.len()..)
                    .and_then(|s| s.chars().next());
                !before.is_some_and(char::is_alphanumeric)
                    && !after.is_some_and(char::is_alphanumeric)
            });
            if occurs {
                let groups = seen.entry(span).or_default();
                groups.insert(group);
                if groups.len() >= 3 {
                    return true;
                }
            }
        }
    }
    false
}

pub(super) fn review(samples: &[(usize, &Case)], forecast: &Forecast) -> Result<Summary> {
    let mut summary = summarize(&forecast.rows)?;
    for &i in &summary.suspicious_indices {
        let row = forecast.rows.get(i).ok_or("missing prediction")?;
        let [_, sensitive] = row.probs;
        if row.y != 0 || sensitive < 0.99 {
            continue;
        }
        let (_, case) = samples.get(i).ok_or("missing case")?;
        let fold = forecast.folds.get(i).ok_or("missing fold")?;
        if corroborated(case, *fold, samples, &forecast.folds) {
            summary.obvious_indices.push(i);
        }
    }
    Ok(summary)
}

pub(super) fn apply(groups: &mut [Group], summary: &Summary) {
    let mut i = 0;
    for group in groups {
        if group.issue.is_some() {
            continue;
        }
        for row in &group.rows {
            if summary.obvious_indices.binary_search(&i).is_ok() {
                group.issue = Some(Issue {
                    cause: Cause::MissingGold,
                    trigger_line: row.line,
                    detail: format!(
                        "prediction {i}, p1 >= 0.99 and matching multiword gold in >=3 training groups"
                    ),
                });
            }
            i += 1;
        }
    }
}
