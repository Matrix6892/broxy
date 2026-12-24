//! Fixed, local E4 holdout. No model, service or training channel.
#[path = "e4/exclude.rs"]
mod exclude;
#[path = "e4/input.rs"]
mod input;
#[path = "e4/readback.rs"]
mod readback;
#[cfg(test)]
#[path = "e4/tests.rs"]
mod tests;
use broxy_gate2d::{
    domain::{
        corpus::{Case, decode, validate},
        wire::{Hit, Kind},
    },
    shell::Result,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::Path,
};

type Counts = BTreeMap<String, usize>;
type Keys = BTreeSet<String>;
struct Candidate {
    case: Case,
    labels: Vec<String>,
    group: String,
    keys: Keys,
}
#[derive(Default, Serialize)]
struct Summary {
    source_rows: Counts,
    invalid: Counts,
    too_short: Counts,
    excluded: Counts,
    protected_rows: Counts,
    empty_controls: Counts,
    shared_keys: Counts,
    eligible: Counts,
    selected: Counts,
    labels: Counts,
    spans: usize,
    positive: usize,
    negative: usize,
    final_overlaps: usize,
    literal_rows: usize,
    literal_spans: usize,
    labels_by_source: BTreeMap<String, Counts>,
}

fn kind(label: &str) -> Result<Kind> {
    match label {
        "ADDRESS" | "COUNTRY" | "REGION" | "DISTRICT" | "CITY" | "STREET" | "HOUSE" => {
            Ok(Kind::Address)
        }
        "TOKEN" => Ok(Kind::CommercialSecret),
        "NAME" | "FIRST_NAME" | "MIDDLE_NAME" | "LAST_NAME" | "PHONE" | "PHONE_NUMBER"
        | "EMAIL" | "URL" | "IP_ADDRESS" | "PASSPORT" | "PASSPORT_NUMBER" | "INN" | "KPP"
        | "OGRN" | "OGRNIP" | "SNILS" | "CVC" | "BANK_CARD_NUMBER" | "CREDIT_CARD" | "OMS"
        | "DRIVER_LICENSE" | "MILITARY_ID" | "BIRTH_CERTIFICATE" => Ok(Kind::Person),
        _ => Err("unknown source class".into()),
    }
}
fn candidate(
    id: String,
    text: String,
    spans: Vec<input::Entity>,
    group: String,
) -> Result<Candidate> {
    let mut gold_spans = Vec::new();
    let mut labels = Vec::new();
    for span in spans {
        // r3 resolves every occurrence. Require one exact occurrence at this byte offset.
        let literal = text.get(span.start..span.end).ok_or("source range")?;
        if literal.trim().is_empty()
            || literal != span.text
            || !text
                .match_indices(literal)
                .eq(std::iter::once((span.start, literal)))
        {
            return Err("ambiguous or mismatched literal".into());
        }
        gold_spans.push(Hit {
            substring: span.text,
            kind: kind(&span.label)?,
        });
        labels.push(span.label);
    }
    let keys = exclude::keys(&text);
    let case = Case {
        id,
        text,
        gold_spans,
        must_preserve: Vec::new(),
    };
    validate(&case)?;
    let encoded = serde_json::to_string(&case)?;
    if serde_json::to_string(&decode(&encoded)?)? != encoded {
        return Err("r3 decode changed the row".into());
    }
    Ok(Candidate {
        case,
        labels,
        group,
        keys,
    })
}
fn collect(inputs: &Path, stats: &mut Summary) -> Result<Vec<Candidate>> {
    let mut rows = Vec::new();
    let mut receive = |source: &str, raw: Result<input::Record>| {
        *stats.source_rows.entry(source.to_owned()).or_default() += 1;
        let checked = raw.and_then(|r| candidate(r.id, r.text, r.spans, r.group));
        match checked {
            Err(reason) => {
                *stats
                    .invalid
                    .entry(format!("{source}/{reason}"))
                    .or_default() += 1
            }
            Ok(r) if r.keys.len() <= 1 => {
                *stats.too_short.entry(source.to_owned()).or_default() += 1
            }
            Ok(r) => rows.push(r),
        }
    };
    for (split, count) in [("domain", 900), ("entity", 910)] {
        for raw in input::hive(inputs, split, count)? {
            receive(split, Ok(raw));
        }
    }
    input::csv(&inputs.join("test.csv"), 2841, |i, fields| {
        receive("red", input::red(i, fields));
        Ok(())
    })?;
    rows.sort_by_cached_key(|r| Sha256::digest(r.case.text.as_bytes()));
    Ok(rows)
}
fn quota(group: &str) -> usize {
    match group {
        "red-pii" => 84,
        "red-clean" => 40,
        _ => 4,
    }
}
fn select(rows: Vec<Candidate>, banned: &Keys, stats: &mut Summary) -> Result<Vec<Case>> {
    let mut selected = Vec::new();
    let mut seen = Keys::new();
    for Candidate {
        case,
        labels,
        group,
        keys,
    } in rows
    {
        if !keys.is_disjoint(banned) {
            *stats.excluded.entry(group).or_default() += 1;
            continue;
        }
        *stats.eligible.entry(group.to_owned()).or_default() += 1;
        let n = stats.selected.entry(group.to_owned()).or_default();
        if *n >= quota(&group) || !keys.is_disjoint(&seen) {
            continue;
        }
        *n += 1;
        seen.extend(keys);
        stats.spans += labels.len();
        if labels.is_empty() {
            stats.negative += 1;
        } else {
            stats.positive += 1;
        }
        for label in labels {
            *stats.labels.entry(label).or_default() += 1;
        }
        selected.push(case);
    }
    if stats.selected.len() != 33
        || selected.len() != 248
        || stats.positive != 172
        || stats.negative != 76
    {
        eprintln!("{}", serde_json::to_string(stats)?);
        return Err("E4 cohort incomplete".into());
    }
    Ok(selected)
}
fn write(out: &Path, rows: &[Case], inputs: &Path, stats: &mut Summary) -> Result<()> {
    let mut file = fs::File::create_new(out.join("e4.jsonl"))?;
    for row in rows {
        serde_json::to_writer(&mut file, row)?;
        file.write_all(b"\n")?;
    }
    file.sync_all()?;
    readback::audit(&out.join("e4.jsonl"), inputs, stats)?;
    let mut report = fs::File::create_new(out.join("summary.json"))?;
    serde_json::to_writer_pretty(&mut report, stats)?;
    report.write_all(b"\n")?;
    report.sync_all()?;
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [inputs, corpus, output, paths @ ..] = args.as_slice() else {
        return Err("expected inputs NEREL output exclusions...".into());
    };
    if paths.is_empty() {
        return Err("missing exclusions".into());
    }
    let mut stats = Summary::default();
    let inputs = Path::new(inputs);
    let rows = collect(inputs, &mut stats)?;
    let keys = rows.iter().flat_map(|r| r.keys.iter().cloned()).collect();
    let mut banned = exclude::protected(inputs, Path::new(corpus), paths, &keys, &mut stats)?;
    let selected = select(rows, &banned, &mut stats)?;
    for row in &selected {
        let current = exclude::keys(&row.text);
        stats.final_overlaps += current.intersection(&banned).count();
        banned.extend(current);
    }
    if stats.final_overlaps != 0 {
        return Err("remaining overlap".into());
    }
    write(Path::new(output), &selected, inputs, &mut stats)?;
    println!(
        "E4 positive={} clean={} spans={} overlaps=0",
        stats.positive, stats.negative, stats.spans
    );
    Ok(())
}
