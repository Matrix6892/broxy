//! NEREL v1.1, private Vint only. See tools/gate2_lab/names-r3.sh.
use broxy_gate2d::{
    domain::{
        audit::grams,
        corpus::{Case, validate},
        wire::{Hit, Kind},
    },
    shell::Result,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufRead, BufReader, Write},
    ops::Range,
    path::{Path, PathBuf},
};

const TARGET: usize = 340;
type Keys = BTreeSet<String>;
type Corpus = BTreeMap<String, PathBuf>;

#[derive(Deserialize)]
struct Input {
    text: String,
}

fn keys(text: &str) -> Keys {
    let mut index = grams(text);
    // A separate key also catches a duplicate document shorter than five words.
    let folded = text.to_lowercase().replace('ё', "е");
    let tokens: Vec<_> = folded
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();
    index.insert(format!("doc/{:x}", Sha256::digest(tokens.join(" "))));
    index
}
fn documents(root: &Path, split: &str, expected: usize) -> Result<Corpus> {
    let mut docs = Corpus::new();
    for entry in fs::read_dir(root.join(split))? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "txt") {
            let digest = format!("{:x}", Sha256::digest(fs::read(&path)?));
            if docs.insert(digest, path).is_some() {
                return Err("duplicate source document".into());
            }
        }
    }
    if docs.len() != expected {
        return Err("unexpected NEREL split size".into());
    }
    Ok(docs)
}
fn visit(path: &Path, mut inspect: impl FnMut(&str) -> Result<()>) -> Result<usize> {
    let mut count = 0;
    for line in BufReader::new(fs::File::open(path)?).lines() {
        let row: Input = serde_json::from_str(&line?).map_err(|_| "invalid JSONL row")?;
        if row.text.trim().is_empty() {
            return Err("empty JSONL text".into());
        }
        inspect(&row.text)?;
        count += 1;
    }
    if count == 0 {
        return Err("empty JSONL".into());
    }
    Ok(count)
}
fn labels(text: &str, ann: &str) -> Result<Vec<Range<usize>>> {
    let offsets: Vec<_> = text
        .char_indices()
        .map(|(i, _)| i)
        .chain(std::iter::once(text.len()))
        .collect();
    let pos =
        |n: &str| -> Result<usize> { Ok(*offsets.get(n.parse::<usize>()?).ok_or("BRAT offset")?) };
    let mut spans = Vec::new();
    for entry in ann.lines().filter(|line| line.starts_with('T')) {
        let mut fields = entry.splitn(3, '\t');
        let desc = fields.nth(1).ok_or("BRAT tag")?;
        let Some(range) = desc.strip_prefix("PERSON ") else {
            continue;
        };
        let (a, b) = range.split_once(' ').ok_or("BRAT range")?;
        let span = pos(a)?..pos(b)?;
        if span.is_empty() || text.get(span.clone()) != fields.next() {
            return Err("BRAT PERSON mismatch".into());
        }
        spans.push(span);
    }
    spans.sort_by_key(|r| r.start);
    Ok(spans)
}
fn example(line: &str, start: usize, spans: &[Range<usize>], id: String) -> Result<Option<Case>> {
    if line.chars().count() > 1500 || grams(line).is_empty() {
        return Ok(None);
    }
    let end = start + line.len();
    let mut gold_spans = Vec::new();
    let mut must_preserve = Vec::new();
    let mut cursor = 0;
    for span in spans.iter().filter(|s| s.start < end && start < s.end) {
        if span.start < start + cursor || span.end > end {
            return Ok(None);
        }
        let a = span.start - start;
        let b = span.end - start;
        let context = line.get(cursor..a).ok_or("context boundary")?;
        if context.chars().any(char::is_alphabetic) {
            must_preserve.push(context.to_owned());
        }
        let name = line.get(a..b).ok_or("label boundary")?;
        // Gate2 expands a substring to ALL occurrences. Reject any unintended label.
        for (i, _) in line.char_indices() {
            if line.get(i..).is_some_and(|s| s.starts_with(name))
                && !spans.contains(&(start + i..start + i + name.len()))
            {
                return Ok(None);
            }
        }
        gold_spans.push(Hit {
            substring: name.to_owned(),
            kind: Kind::Person,
        });
        cursor = b;
    }
    if gold_spans.is_empty() {
        return Ok(None);
    }
    let suffix = line.get(cursor..).ok_or("suffix boundary")?;
    if suffix.chars().any(char::is_alphabetic) {
        must_preserve.push(suffix.to_owned());
    }
    let row = Case {
        id,
        text: line.to_owned(),
        gold_spans,
        must_preserve,
    };
    validate(&row)?;
    Ok(Some(row))
}
fn examples(path: &Path, digest: &str, text: &str) -> Result<Vec<Case>> {
    let ann = fs::read_to_string(path.with_extension("ann"))?;
    // A discontinuous BRAT entity cannot be represented as one Gate2 substring.
    // Quarantine its entire source so none of its fragments become negative labels.
    if ann.lines().any(|line| {
        line.split('\t')
            .nth(1)
            .is_some_and(|tag| tag.starts_with("PERSON ") && tag.contains(';'))
    }) {
        return Ok(Vec::new());
    }
    let spans = labels(text, &ann)?;
    let mut rows = Vec::new();
    let mut start = 0;
    for (number, section) in text.split_inclusive('\n').enumerate() {
        let line = section.trim_end_matches(['\n', '\r']);
        if let Some(row) = example(line, start, &spans, format!("local-{digest}-{number}"))? {
            rows.push(row);
        }
        start += section.len();
    }
    Ok(rows)
}
fn write_rows(path: &Path, rows: &[Case]) -> Result<()> {
    let mut file = fs::File::create_new(path)?;
    for row in rows {
        serde_json::to_writer(&mut file, row)?;
        file.write_all(b"\n")?;
    }
    file.sync_all()?;
    Ok(())
}
fn split(corpus: Corpus, mut banned: Keys, out: &Path) -> Result<()> {
    let mut e3 = Vec::new();
    let mut local = Vec::new();
    let mut conflicts = 0;
    let mut empty = 0;
    let mut local_docs = 0;
    // SHA-256 order is independent of filenames, labels and model outputs.
    // Fill E3 first. Ban every word window of each complete source document.
    for (digest, path) in corpus {
        let text = fs::read_to_string(&path)?;
        let full = keys(&text);
        if !full.is_disjoint(&banned) {
            conflicts += 1;
            continue;
        }
        let rows = examples(&path, &digest, &text)?;
        if rows.is_empty() {
            empty += 1;
            continue;
        }
        if e3.len() < TARGET {
            let mut row = rows.into_iter().next().ok_or("missing example")?;
            row.id = format!("e3-{digest}");
            e3.push(row);
            banned.extend(full);
        } else {
            local_docs += 1;
            local.extend(rows);
        }
    }
    println!(
        "conflicts={conflicts} no_example={empty} e3={} local_docs={local_docs} local_rows={}",
        e3.len(),
        local.len()
    );
    if e3.len() != TARGET || local.is_empty() {
        return Err("insufficient independent documents".into());
    }
    write_rows(&out.join("e3.jsonl"), &e3)?;
    write_rows(&out.join("local.jsonl"), &local)
}
fn sealed(corpus: &Corpus, out: &Path, banned: &mut Keys) -> Result<()> {
    let mut count = 0;
    for line in fs::read_to_string(out.join("e3.jsonl"))?.lines() {
        let row: Case = serde_json::from_str(line).map_err(|_| "invalid E3")?;
        let digest = row.id.strip_prefix("e3-").ok_or("E3 id")?;
        let path = corpus.get(digest).ok_or("unknown E3 source")?;
        let text = fs::read_to_string(path)?;
        let full = keys(&text);
        if !full.is_disjoint(banned) || !text.lines().any(|s| s == row.text) {
            return Err("invalid E3 partition".into());
        }
        banned.extend(full);
        count += 1;
    }
    if count != TARGET {
        return Err("incomplete E3".into());
    }
    Ok(())
}
fn check(files: &[String], banned: &Keys) -> Result<()> {
    if files.is_empty() {
        return Err("no JSONL input".into());
    }
    for (index, file) in files.iter().enumerate() {
        let mut collisions = 0;
        let mut row = 0usize;
        let count = visit(Path::new(file), |text| {
            row += 1;
            if !keys(text).is_disjoint(banned) {
                println!("collision_row={row}");
                collisions += 1;
            }
            Ok(())
        })?;
        println!("input={} rows={count} overlaps={collisions}", index + 1);
        if collisions != 0 {
            return Err("protected overlap".into());
        }
    }
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [mode, source, output, files @ ..] = args.as_slice() else {
        return Err("expected split|check source output [files...]".into());
    };
    let root = Path::new(source);
    let out = Path::new(output);
    let mut banned = Keys::new();
    for (split, count) in [("dev", 94), ("test", 93)] {
        for path in documents(root, split, count)?.values() {
            banned.extend(keys(&fs::read_to_string(path)?));
        }
    }
    let corpus = documents(root, "train", 746)?;
    match mode.as_str() {
        "split" if files.is_empty() => {
            for file in ["train.jsonl", "val.jsonl"] {
                visit(&root.join(file), |text| {
                    banned.extend(keys(text));
                    Ok(())
                })?;
            }
            split(corpus, banned, out)
        }
        "check" => {
            sealed(&corpus, out, &mut banned)?;
            check(files, &banned)
        }
        _ => Err("invalid command".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folded_documents_and_punctuation() {
        let blocked = keys("Ёлка, цифра 7: синий лёд.");
        assert!(!blocked.is_disjoint(&keys("одна елка ЦИФРА 7 — синий лед потом")));
        assert!(blocked.is_disjoint(&keys("елка цифра 7 синий")));
        assert!(!keys("три два").is_disjoint(&keys("ТРИ, ДВА.")));
    }

    #[test]
    fn brat_offsets_are_characters_and_all_names_survive() -> Result<()> {
        let text = "😀 Тирвел уточнил график, Шавринт подтвердил.";
        let spans = labels(text, "T1\tPERSON 2 8\tТирвел\nT2\tPERSON 25 32\tШавринт")?;
        let case = example(text, 0, &spans, "id".into())?.ok_or("expected fixture")?;
        assert_eq!(case.gold_spans.len(), 2);
        validate(&case)?;
        assert!(labels(text, "T1\tPERSON 2 7\tТирвел").is_err());
        assert!(labels(text, "T1\tPERSON 2 5;6 8\tТирвел").is_err());
        Ok(())
    }

    #[test]
    fn no_partial_span_or_implicit_substring_labels() -> Result<()> {
        let text = "Ася проверила отчёт вчера перед отъездом.";
        let spans = labels(text, "T1\tPERSON 0 3\tАся")?;
        assert!(example(text, 1, &spans, "id".into())?.is_none());
        let longer = format!("{text} Асянова.");
        assert!(example(&longer, 0, &spans, "id".into())?.is_none());
        assert!(example(text, 0, &[], "id".into())?.is_none());
        Ok(())
    }
}
