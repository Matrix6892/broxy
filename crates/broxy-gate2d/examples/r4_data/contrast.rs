use super::{Case, Result};
pub(super) fn generate(count: usize) -> Result<Vec<[Case; 2]>> {
    use broxy_gate2d::domain::corpus::{synth, validate};
    if !(1..=64).contains(&count) {
        return Err("contrast count".into());
    }
    let mut result = Vec::new();
    for (i, line) in include_str!("../../../../tools/gate2_lab/contrast4.tsv")
        .lines()
        .enumerate()
    {
        let (sensitive, safe) = line.split_once('\t').ok_or("contrast columns")?;
        for j in 0..count {
            let base = 6_413_000 + 349 * i + 17 * j;
            let left = synth(sensitive, format!("pair-{i}-{j}-private"), base)?;
            let right = synth(safe, format!("pair-{i}-{j}-public"), base)?;
            if left.gold_spans.len() != 1 || !right.gold_spans.is_empty() {
                return Err("contrast labels".into());
            }
            validate(&left)?;
            validate(&right)?;
            result.push([left, right]);
        }
    }
    Ok(result)
}

pub(super) fn controls(count: usize) -> Result<Vec<Case>> {
    use broxy_gate2d::domain::corpus::{synth, validate};
    if !(1..=80).contains(&count) {
        return Err("control count".into());
    }
    let mut rows = Vec::new();
    for (i, line) in include_str!("../../../../tools/gate2_lab/controls4.txt")
        .lines()
        .enumerate()
    {
        for j in 0..count {
            let row = synth(
                line,
                format!("control-{i}-{j}"),
                1_700_000 + i * 199 + j * 37,
            )?;
            if !row.gold_spans.is_empty() {
                return Err("sensitive control".into());
            }
            validate(&row)?;
            rows.push(row);
        }
    }
    Ok(rows)
}
