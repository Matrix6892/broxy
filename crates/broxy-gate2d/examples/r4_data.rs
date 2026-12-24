//! Synthetic-only assembly. Frozen corpora supply exclusion keys, never examples.
use broxy_gate2d::{
    domain::{
        audit::grams,
        corpus::{Case, validate},
    },
    shell::Result,
};
use serde::Deserialize;
use serde_json::json;
use std::{collections::BTreeSet, fs, io::Write, path::Path};
type Keys = BTreeSet<String>;
#[derive(Deserialize)]
struct Config {
    replay_variants: usize,
    distill_variants: usize,
    control_variants: usize,
    contrast_variants: usize,
}
#[derive(Deserialize)]
struct Replay {
    variants: usize,
    paired_from: usize,
}
#[derive(Deserialize)]
struct Row {
    text: String,
}
#[path = "distill4/catalogue.rs"]
mod catalogue;
#[path = "r4_data/contrast.rs"]
mod contrast;
fn keys(text: &str) -> Keys {
    let mut result = grams(text);
    let folded = text.to_lowercase().replace('ё', "е");
    let words: Vec<_> = folded
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    result.insert(format!("row/{}", words.join(" ")));
    result
}
fn diagonal(plan: &str) -> Result<Keys> {
    use broxy_adversary::domain::coverage::schedule;
    use broxy_gate2d::domain::stress::{Hint, Plan, Side};
    let mut index = Keys::new();
    let spec: Plan = toml::from_str(plan)?;
    let seed = spec.seed.checked_add(4).ok_or("seed overflow")?;
    for row in schedule(&spec.sizes()?, 4, seed)? {
        for hint in [Hint::With, Hint::Without] {
            for side in [Side::Private, Side::Public] {
                index.extend(keys(&spec.scenario(&row, side, hint)?.sample.text));
            }
        }
    }
    Ok(index)
}
fn public_split(input: &str, excluded: Keys) -> Result<(String, String, usize)> {
    let mut seen = excluded;
    let (mut train, mut test, mut dropped) = (String::new(), String::new(), 0);
    for (i, line) in input.lines().enumerate() {
        let row: Case = serde_json::from_str(line).map_err(|_| "invalid public row")?;
        if !row.gold_spans.is_empty()
            || row.text.trim().is_empty()
            || row.text.contains(['\n', '\t', '\r'])
        {
            return Err("unsafe calibration row".into());
        }
        let grams = keys(&row.text);
        if !grams.is_disjoint(&seen) {
            dropped += 1;
            continue;
        }
        seen.extend(grams);
        if i.is_multiple_of(5) {
            train.push_str("0\t");
            train.push_str(&row.text);
            train.push('\n');
        } else {
            test.push_str(line);
            test.push('\n');
        }
    }
    if train.is_empty() || test.is_empty() {
        return Err("empty local split".into());
    }
    Ok((train, test, dropped))
}
fn protect(paths: &[std::path::PathBuf]) -> Result<Keys> {
    if paths.is_empty() {
        return Err("missing protected inputs".into());
    }
    let mut index = Keys::new();
    for path in paths {
        let data = fs::read_to_string(path)?;
        if data.trim().is_empty() {
            return Err("empty protected split".into());
        }
        if path.extension().is_some_and(|s| s == "toml") {
            index.extend(diagonal(&data)?);
            continue;
        }
        for line in data.lines() {
            let row: Row = serde_json::from_str(line).map_err(|_| "bad exclusion")?;
            index.extend(keys(&row.text));
        }
    }
    Ok(index)
}
type Groups = (Vec<Case>, Vec<[Case; 2]>);
fn replay(root: &Path, n: usize) -> Result<Groups> {
    let spec: Replay = toml::from_str(&fs::read_to_string(root.join("assembled.toml"))?)?;
    let v = spec.variants;
    if n == 0 || n > v || v > 100 {
        return Err("old variant count".into());
    }
    let raw = fs::read_to_string(root.join("train.jsonl"))?;
    let mut iter = raw.lines().enumerate().map(|(i, line)| -> Result<Case> {
        let item: Case = serde_json::from_str(line)?;
        if item.id != format!("train-{}-{}", i / v, i % v) {
            return Err("old row order".into());
        }
        Ok(item)
    });
    let mut singles = Vec::new();
    for i in 0..spec.paired_from.checked_mul(v).ok_or("pair start")? {
        let row = iter.next().ok_or("missing row")??;
        if i % v < n {
            singles.push(row);
        }
    }
    let mut pairs = Vec::new();
    loop {
        let first = iter.by_ref().take(v).collect::<Result<Vec<_>>>()?;
        if first.is_empty() {
            break;
        }
        let second = iter.by_ref().take(v).collect::<Result<Vec<_>>>()?;
        if first.len() != v || second.len() != v {
            return Err("incomplete block".into());
        }
        pairs.extend(first.into_iter().zip(second).take(n).map(|(a, b)| [a, b]));
    }
    Ok((singles, pairs))
}
fn replace_slot(row: &mut Case, old: &str, new: &str, prefix: &str) -> Result<()> {
    if old.is_empty() {
        return Err("empty slot".into());
    }
    row.text = format!("{prefix}{}", row.text.replace(old, new));
    for hit in &mut row.gold_spans {
        if hit.substring != old {
            return Err("inconsistent gold".into());
        }
        hit.substring = new.to_owned();
    }
    // Each preserved snippet remains literal, including in the public counterfactual.
    for keep in &mut row.must_preserve {
        *keep = keep.replace(old, new);
    }
    validate(row)?;
    Ok(())
}
fn candidates(input: &Path, variants: usize) -> Result<Vec<[Case; 2]>> {
    use broxy_gate2d::domain::synthetic::expand;
    const PREFIXES: [&str; 8] = [
        "",
        "Сводка за {date}. ",
        "{date} | ",
        "Заметка от {date}. ",
        "Проверено {date}. ",
        "{date} — ",
        "Входящее, {date}. ",
        "Выпуск от {date}. ",
    ];
    if !(1..=8).contains(&variants) {
        return Err("new variants must be in 1..8".into());
    }
    let mut pairs = Vec::new();
    let raw = fs::read_to_string(input)?;
    let mut lines = raw.lines();
    while let Some(first) = lines.next() {
        let second = lines.next().ok_or("unpaired")?;
        for (j, pattern) in PREFIXES.iter().take(variants).enumerate() {
            let mut a: Case = serde_json::from_str(first)?;
            let mut b: Case = serde_json::from_str(second)?;
            let id: usize =
                a.id.strip_prefix("pair-")
                    .and_then(|s| s.strip_suffix("-private"))
                    .ok_or("pair key")?
                    .parse()?;
            if id >= 768
                || b.id != format!("pair-{id}-public")
                || a.gold_spans.len() != 1
                || !b.gold_spans.is_empty()
            {
                return Err("invalid pair".into());
            }
            // The pilot audit found one recurring public clause in 45/47 commercial controls.
            if j >= 2 && b.text.to_lowercase().contains("для всех") {
                break;
            }
            let task = catalogue::task(id)?;
            let base = 472888 + id * 113;
            let original = expand(task.slot, base)?;
            if a.gold_spans
                .first()
                .is_none_or(|h| h.substring != original || json!(h.kind) != task.kind)
            {
                return Err("wrong slot".into());
            }
            let n = base + 157 * j;
            let new = expand(task.slot, n)?;
            let prefix = expand(pattern, n)?;
            replace_slot(&mut a, &original, &new, &prefix)?;
            replace_slot(&mut b, &original, &new, &prefix)?;
            pairs.push([a, b]);
        }
    }
    Ok(pairs)
}
fn draft(cfg: Config, dir: &Path, extra: &Path) -> Result<()> {
    let root = Path::new(".broxy/gate2-round3/data1");
    let (mut singles, mut pairs) = replay(root, cfg.replay_variants)?;
    pairs.extend(candidates(extra, cfg.distill_variants)?);
    pairs.extend(contrast::generate(cfg.contrast_variants)?);
    singles.extend(contrast::controls(cfg.control_variants)?);
    let mut writer = fs::File::create_new(dir.join("draft.jsonl"))?;
    fs::write(dir.join("start.txt"), singles.len().to_string())?;
    for row in singles.into_iter().chain(pairs.into_iter().flatten()) {
        validate(&row)?;
        serde_json::to_writer(&mut writer, &row)?;
        writeln!(writer)?;
    }
    writer.sync_all()?;
    Ok(())
}
fn finish(dir: &Path, ban: Keys) -> Result<()> {
    let split: usize = fs::read_to_string(dir.join("start.txt"))?.parse()?;
    let blocked = fs::read_to_string(dir.join("exclude.txt"))?
        .lines()
        .map(str::parse::<usize>)
        .collect::<std::result::Result<BTreeSet<_>, _>>()?;
    let raw = fs::read_to_string(dir.join("draft.jsonl"))?;
    let mut lines = raw.lines().enumerate().peekable();
    let mut seen = Keys::new();
    let mut singles = 0;
    let mut n = 0;
    let mut drop = 0;
    let mut clean = 0;
    let mut writer = fs::File::create_new(dir.join("train.jsonl"))?;
    while let Some(&(i, _)) = lines.peek() {
        let width = if i < split { 1 } else { 2 };
        let mut group = Vec::new();
        let mut reject = false;
        for (j, (ix, line)) in lines.by_ref().take(width).enumerate() {
            let row: Case = serde_json::from_str(line)?;
            if width == 2 && row.gold_spans.is_empty() != (j == 1) {
                return Err("pair order".into());
            }
            reject |= blocked.contains(&(ix + 1))
                || !keys(&row.text).is_disjoint(&ban)
                || seen.contains(&row.text);
            group.push(row);
        }
        if group.len() != width {
            return Err("missing paired negative".into());
        }
        if reject {
            drop += width;
            continue;
        }
        if width == 1 {
            singles += 1;
        }
        for mut row in group {
            row.id = format!("train-{n}-0");
            validate(&row)?;
            clean += usize::from(row.gold_spans.is_empty());
            serde_json::to_writer(&mut writer, &row)?;
            writeln!(writer)?;
            if !seen.insert(row.text) {
                return Err("duplicate inside pair".into());
            }
            n += 1;
        }
    }
    writer.sync_all()?;
    if n < 500 || n <= singles {
        return Err("incomplete training".into());
    }
    println!(
        "{}",
        json!({"train":n,"clean":clean,"paired_from":singles,"excluded":drop,"pairs":(n-singles)/2})
    );
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os()
        .skip(1)
        .map(std::path::PathBuf::from)
        .collect();
    match args.as_slice() {
        [action, cfg, dir, extra] if action == Path::new("draft") => {
            draft(toml::from_str(&fs::read_to_string(cfg)?)?, dir, extra)
        }
        [action, dir, input, inputs @ ..] if action == Path::new("public") => {
            let (train, test, dropped) =
                public_split(&fs::read_to_string(input)?, protect(inputs)?)?;
            println!(
                "{}",
                json!({"train":train.lines().count(),"eval":test.lines().count(),"dropped":dropped})
            );
            fs::write(dir.join("additional.tsv"), train)?;
            fs::write(dir.join("local.jsonl"), test)?;
            Ok(())
        }
        [action, dir, inputs @ ..] if action == Path::new("finish") => {
            finish(dir, protect(inputs)?)
        }
        _ => Err("draft cfg scratch accepted | finish scratch exclusions...".into()),
    }
}
#[cfg(test)]
#[path = "r4_data/tests.rs"]
mod tests;
