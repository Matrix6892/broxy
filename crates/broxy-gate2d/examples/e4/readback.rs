//! Reopen the serialized cases using the r3 consumer and match source offsets.
use super::{Case, Result, Summary, decode, input, kind, validate};
use std::{collections::BTreeMap, fs, path::Path};

pub(super) fn compare(row: &Case, source: input::Record, summary: &mut Summary) -> Result<()> {
    if row.id != source.id || row.text != source.text {
        return Err("readback changed source".into());
    }
    // Exactly as r3: a literal expands to every match in the original UTF-8 text.
    let mut actual = Vec::new();
    for hit in &row.gold_spans {
        for (start, literal) in row.text.match_indices(&hit.substring) {
            actual.push((start, start + literal.len(), hit.kind));
        }
    }
    let mut expected = Vec::new();
    for span in &source.spans {
        if source.text.get(span.start..span.end) != Some(span.text.as_str()) {
            return Err("readback source offsets".into());
        }
        expected.push((span.start, span.end, kind(&span.label)?));
    }
    actual.sort_by_key(|x| x.0);
    expected.sort_by_key(|x| x.0);
    if actual != expected || actual.len() != row.gold_spans.len() {
        return Err("literal coverage".into());
    }
    let provider = if row.id.starts_with("e4-red-") {
        "redmadrobot"
    } else {
        "hivetrace"
    };
    let counts = summary
        .labels_by_source
        .entry(provider.to_owned())
        .or_default();
    for span in source.spans {
        *counts.entry(span.label).or_default() += 1;
    }
    summary.literal_rows += 1;
    summary.literal_spans += actual.len();
    Ok(())
}
pub(super) fn audit(path: &Path, inputs: &Path, summary: &mut Summary) -> Result<()> {
    let mut cases = BTreeMap::new();
    for line in fs::read_to_string(path)?.lines() {
        let row = decode(line)?;
        validate(&row)?;
        if cases.insert(row.id.to_owned(), row).is_some() {
            return Err("duplicate E4 id".into());
        }
    }
    for (split, count) in [("domain", 900), ("entity", 910)] {
        for source in input::hive(inputs, split, count)? {
            if let Some(row) = cases.remove(&source.id) {
                compare(&row, source, summary)?;
            }
        }
    }
    input::csv(&inputs.join("test.csv"), 2841, |i, fields| {
        for class in ["pii", "clean"] {
            if let Some(row) = cases.remove(&format!("e4-red-{class}-{i}")) {
                return compare(&row, input::red(i, fields)?, summary);
            }
        }
        Ok(())
    })?;
    if !cases.is_empty()
        || summary.literal_rows != summary.positive + summary.negative
        || summary.literal_spans != summary.spans
    {
        return Err("missing E4 source row or annotation".into());
    }
    Ok(())
}
