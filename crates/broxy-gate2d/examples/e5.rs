//! Offline, read-only comparison with all three NEREL splits and the frozen corpus catalogue.
#[path = "e4/exclude.rs"]
mod exclude;
#[path = "e4/input.rs"]
mod input;
use broxy_gate2d::{domain::corpus::Case, shell::Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
type Keys = BTreeSet<String>;
#[derive(Default)]
struct Summary {
    protected_rows: BTreeMap<String, usize>,
    empty_controls: BTreeMap<String, usize>,
    shared_keys: BTreeMap<String, usize>,
}
fn select(rows: Vec<Case>, mut denied: Keys) -> Result<Vec<Case>> {
    let mut accepted = Vec::new();
    for row in rows {
        broxy_gate2d::domain::corpus::validate(&row)?;
        let grams = exclude::keys(&row.text);
        if grams.is_disjoint(&denied) {
            denied.extend(grams);
            accepted.push(row);
        }
    }
    Ok(accepted)
}
fn block_sources(root: &Path, wanted: &Keys, denied: &mut Keys) -> Result<()> {
    let mut visit = |doc: &str| {
        denied.extend(
            exclude::keys(doc)
                .into_iter()
                .filter(|k| wanted.contains(k)),
        )
    };
    for (split, n) in [("domain", 900), ("entity", 910)] {
        for row in input::hive(root, split, n)? {
            if row.id.is_empty() || row.group.is_empty() {
                return Err("incomplete source".into());
            }
            visit(&row.text);
        }
    }
    input::csv(&root.join("test.csv"), 2841, |i, cols| {
        let [text, ..] = &cols;
        visit(text);
        if let Ok(record) = input::red(i, cols) {
            for tag in record.spans {
                if tag.start >= tag.end || tag.label.is_empty() || tag.text.is_empty() {
                    return Err("incomplete annotation".into());
                }
            }
        }
        Ok(())
    })
}
fn main() -> Result<()> {
    use std::{fs, io::Write};
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [src, dst, nerel, files @ ..] = args.as_slice() else {
        return Err("input output NEREL exclusions...".into());
    };
    if files.is_empty() {
        return Err("empty exclusions".into());
    }
    let mut rows = Vec::new();
    let mut ids = BTreeSet::new();
    let mut keys = Keys::new();
    for line in fs::read_to_string(src)?.lines() {
        let row: Case = serde_json::from_str(line).map_err(|_| "invalid candidate")?;
        if !ids.insert(row.id.to_owned()) {
            return Err("duplicate id".into());
        }
        keys.extend(exclude::keys(&row.text));
        rows.push(row);
    }
    let n = rows.len();
    let inputs = Path::new(nerel)
        .parent()
        .ok_or("missing parent")?
        .join("inputs");
    let base = inputs.as_path();
    let mut stats = Summary::default();
    let mut denied = exclude::protected(base, Path::new(nerel), files, &keys, &mut stats)?;
    block_sources(base, &keys, &mut denied)?;
    let keep = select(rows, denied)?;
    let clean = keep.iter().filter(|r| r.gold_spans.is_empty()).count();
    if clean == 0 || clean == keep.len() {
        return Err("need both labels".into());
    }
    let mut out = fs::File::create_new(dst)?;
    for row in &keep {
        serde_json::to_writer(&mut out, row)?;
        writeln!(out)?;
    }
    out.sync_all()?;
    println!(
        "{}",
        serde_json::json!({"before":n,"rows":keep.len(),"safe":clean,"sensitive":keep.len()-clean,"removed":n-keep.len(),"reference_counts":stats.protected_rows,"shared_before":stats.shared_keys,"remaining_overlaps":0})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn words_are_normalized_and_whole_rows_excluded() -> Result<()> {
        let old = exclude::keys("У озера открылась новая лодочная станция");
        let make = |text: &str| Case {
            id: text.into(),
            text: text.into(),
            gold_spans: vec![],
            must_preserve: vec![],
        };
        let fresh = "Ветер развернул флюгер к западу сегодня.";
        let rows = vec![
            make("у озера открылась НОВАЯ лодочная мастерская"),
            make(fresh),
            make("Ветер развернул флюгер к западу опять."),
            make(fresh),
        ];
        let chosen = select(rows, old)?;
        assert_eq!(chosen.len(), 1);
        assert!(chosen.first().is_some_and(|row| row.text == fresh));
        Ok(())
    }
}
