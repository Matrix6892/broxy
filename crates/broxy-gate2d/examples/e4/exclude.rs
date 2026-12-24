//! Compare complete documents, including boundaries between lines.
use super::{Keys, Summary, input};
use broxy_adversary::domain::coverage::schedule;
use broxy_gate2d::{
    domain::{
        audit::grams,
        stress::{Hint, Plan, Side},
    },
    shell::Result,
};
use serde::Deserialize;
use std::{
    fs,
    io::{BufRead, BufReader},
    path::Path,
};

#[derive(Deserialize)]
struct Text {
    text: String,
}
pub(super) fn keys(text: &str) -> Keys {
    let mut keys = grams(text);
    let folded = text.to_lowercase().replace('ё', "е");
    let words: Vec<_> = folded
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    keys.insert(format!("doc/{}", words.join(" ")));
    keys
}
fn diagonal(mut visit: impl FnMut(&str)) -> Result<()> {
    let plan: Plan = toml::from_str(&fs::read_to_string("tools/gate2_lab/attack.toml")?)?;
    let seed = plan.seed.checked_add(4).ok_or("seed overflow")?;
    for row in schedule(&plan.sizes()?, 4, seed)? {
        for hint in [Hint::With, Hint::Without] {
            for side in [Side::Private, Side::Public] {
                visit(&plan.scenario(&row, side, hint)?.sample.text);
            }
        }
    }
    Ok(())
}
fn read(path: &Path, mut visit: impl FnMut(&str)) -> Result<()> {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .ok_or("missing format")?;
    if matches!(ext, "os" | "sql" | "ru" | "txt") {
        let document = fs::read_to_string(path)?;
        visit(&document);
        for line in document.lines().filter(|s| !s.trim().is_empty()) {
            visit(line);
        }
        return Ok(());
    }
    for source in BufReader::new(fs::File::open(path)?).lines() {
        let line = source?;
        let text = match ext {
            "jsonl" => {
                serde_json::from_str::<Text>(&line)
                    .map_err(|_| "invalid comparison JSON")?
                    .text
            }
            "tsv" => line
                .split_once('\t')
                .ok_or("missing TSV value")?
                .1
                .to_owned(),
            _ => return Err("unknown comparison format".into()),
        };
        if text.trim().is_empty()
            && !path.ends_with("exp_gate_pareto/fixtures/dirty_gray_zone_100.jsonl")
        {
            return Err("empty comparison".into());
        }
        visit(&text);
    }
    Ok(())
}
pub(super) fn protected(
    inputs: &Path,
    corpus: &Path,
    paths: &[String],
    candidates: &Keys,
    stats: &mut Summary,
) -> Result<Keys> {
    let mut banned = Keys::new();
    for name in
        paths
            .iter()
            .map(String::as_str)
            .chain(["pii_train", "diagonal", "dev", "test", "train"])
    {
        let mut n = 0;
        let mut shared = Keys::new();
        let mut visit = |text: &str| {
            n += 1;
            // Keep even blank controls in the index. Their normalized document key is "doc/".
            if text.trim().is_empty() {
                *stats.empty_controls.entry(name.to_owned()).or_default() += 1;
            }
            shared.extend(keys(text).into_iter().filter(|k| candidates.contains(k)));
        };
        match name {
            "pii_train" => input::csv(&inputs.join("train.csv"), 17137, |_, [text, ..]| {
                visit(&text);
                Ok(())
            })?,
            "diagonal" => diagonal(visit)?,
            "dev" | "test" | "train" => {
                for file in fs::read_dir(corpus.join(name))? {
                    let path = file?.path();
                    if path.extension().is_some_and(|ext| ext == "txt") {
                        visit(&fs::read_to_string(path)?);
                    }
                }
                if !matches!((name, n), ("dev", 94) | ("test", 93) | ("train", 746)) {
                    return Err("partial NEREL split".into());
                }
            }
            _ => read(Path::new(name), visit).map_err(|err| format!("{name}: {err}"))?,
        }
        if n == 0 || stats.protected_rows.insert(name.to_owned(), n).is_some() {
            return Err("invalid comparison manifest".into());
        }
        stats.shared_keys.insert(name.to_owned(), shared.len());
        banned.extend(shared);
    }
    Ok(banned)
}
