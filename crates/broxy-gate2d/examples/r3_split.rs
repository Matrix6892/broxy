//! Local split guard. Print counts only and never expose an external row.
use broxy_gate2d::{domain::audit::grams, shell::Result};
use serde::Deserialize;
use std::{collections::BTreeSet, fs, io::Write, path::Path};

type Index = BTreeSet<String>;
#[derive(Deserialize)]
struct Row {
    text: String,
}
fn keys(text: &str) -> Index {
    let mut words = grams(text);
    words.insert(format!(
        "row/{}",
        text.trim().to_lowercase().replace('ё', "е")
    ));
    words
}
fn index(path: &Path) -> Result<Index> {
    let mut result = Index::new();
    for line in fs::read_to_string(path)?.lines() {
        let row: Row = serde_json::from_str(line).map_err(|_| "bad split")?;
        result.extend(keys(&row.text));
    }
    if result.is_empty() {
        return Err("empty split".into());
    }
    Ok(result)
}
fn calibration(input: &Path, out: &Path, mut excluded: Index) -> Result<()> {
    let mut lines = Vec::new();
    let mut positive = 0;
    let mut vetoed = 0;
    for line in fs::read_to_string(input)?.lines() {
        let (label, value) = line.split_once('\t').ok_or("missing label")?;
        let words = keys(value);
        if !words.is_disjoint(&excluded) {
            vetoed += 1;
            continue;
        }
        excluded.extend(words);
        match label {
            "1" => positive += 1,
            "0" => {}
            _ => return Err("unknown class".into()),
        }
        lines.push(line.to_owned());
    }
    println!(
        "calibration={} positive={positive} filtered={vetoed}",
        lines.len()
    );
    if positive < 300 || positive == lines.len() {
        return Err("insufficient calibration".into());
    }
    let mut output = fs::File::create_new(out)?;
    for line in lines {
        writeln!(output, "{line}")?;
    }
    output.sync_all()?;
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os()
        .skip(1)
        .map(std::path::PathBuf::from)
        .collect();
    let (root, data, source, output) = match args.as_slice() {
        [root, data, source] => (root, data, source, root.join("calibration.tsv")),
        [root, data, source, output] => (root, data, source, output.to_path_buf()),
        _ => return Err("root data calibration [output]".into()),
    };
    let mut training = index(&data.join("train.jsonl"))?;
    training.extend(index(&data.join("val.jsonl"))?);
    for path in [
        "names/e3.jsonl",
        "public/medical.jsonl",
        "public/offers.jsonl",
    ] {
        let rows = index(&root.join(path))?;
        let shared = training.intersection(&rows).count();
        println!("{path} shared={shared}");
        if shared > 0 {
            return Err("external overlap".into());
        }
    }
    for path in [
        "names/e3.jsonl",
        "public/medical.jsonl",
        "public/offers.jsonl",
        "names/local.jsonl",
    ] {
        training.extend(index(&root.join(path))?);
    }
    calibration(source, &output, training)
}
