//! Local-only decoder. Raw responses and system text never enter training.
use broxy_gate2d::{
    domain::corpus::{Case, synth, validate},
    shell::Result,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{fs, io::Write, path::Path};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    private: String,
    public: String,
}
#[path = "distill4/catalogue.rs"]
mod catalogue;
use catalogue::{Task, task};
fn safe_text(text: &str) -> bool {
    let body = text.replace("СЛОТ", "значение");
    (50..=500).contains(&text.chars().count())
        && body.chars().all(|c| {
            matches!(
                c,
                'А'..='я'
                    | 'ё'
                    | 'Ё'
                    | ' '
                    | '\u{a0}'
                    | ','
                    | '.'
                    | '!'
                    | '?'
                    | '«'
                    | '»'
                    | '"'
                    | '„'
                    | '“'
                    | '”'
                    | '-'
                    | '–'
                    | '—'
                    | '('
                    | ')'
                    | ':'
                    | ';'
                    | '…'
                    | '‑'
            )
        })
        && !body.split_whitespace().any(|w| w.len() > 100)
}
fn decode(response: &Value, id: usize, n: usize) -> Result<[Case; 2]> {
    if response.get("model").and_then(Value::as_str) != Some("deepseek-flash")
        || response
            .pointer("/choices/0/finish_reason")
            .and_then(Value::as_str)
            != Some("stop")
    {
        return Err("incomplete".into());
    }
    let content = response
        .pointer("/choices/0/message/content")
        .and_then(Value::as_str)
        .ok_or("missing body")?;
    let pair: Pair = serde_json::from_str(content).map_err(|_| "format")?;
    let Task { kind, slot } = task(id)?;
    if !safe_text(&pair.private) || !safe_text(&pair.public) {
        return Err("charset_or_size".into());
    }
    let paired = matches!(kind, "patient" | "commercial_secret");
    if pair.private.matches("СЛОТ").count() != 1
        || pair.public.matches("СЛОТ").count() != usize::from(paired)
        || pair.private == pair.public
    {
        return Err("slot_count".into());
    }
    for s in [&pair.private, &pair.public] {
        if let Some((a, b)) = s.split_once("СЛОТ")
            && (a.ends_with(char::is_alphabetic) || b.starts_with(char::is_alphabetic))
        {
            return Err("joined_slot".into());
        }
    }
    let private = pair.private.replace("СЛОТ", &format!("<{kind}|{slot}>"));
    let safe = pair.public.replace("СЛОТ", slot);
    let sensitive = synth(&private, format!("pair-{id}-private"), n)?;
    let control = synth(&safe, format!("pair-{id}-public"), n)?;
    validate(&sensitive)?;
    validate(&control)?;
    if sensitive.text == control.text
        || sensitive.gold_spans.len() != 1
        || !control.gold_spans.is_empty()
    {
        return Err("invalid pair".into());
    }
    Ok([sensitive, control])
}
fn run(root: &Path, out: &Path) -> Result<()> {
    let mut data = fs::File::create_new(out)?;
    let mut reasons = std::collections::BTreeMap::<String, usize>::new();
    let mut topics = std::collections::BTreeMap::<&str, usize>::new();
    let mut lines = 0usize;
    let mut gate_hits = 0usize;
    let gate = broxy_gate2d::shell::audit::actor(None)?;
    let client = gate.client();
    for id in 0..768usize {
        let file = root.join(format!("{id:04}.json"));
        if !file.try_exists()? {
            continue;
        }
        let raw: Value = serde_json::from_slice(&fs::read(file)?).map_err(|_| "envelope")?;
        lines += 1;
        let rows = match decode(&raw, id, 472888 + id * 113) {
            Ok(rows) => rows,
            Err(e) => {
                *reasons.entry(e.to_string()).or_default() += 1;
                continue;
            }
        };
        let before = gate_hits;
        for row in &rows {
            let guarded = client
                .redact_outbound_text(row.text.as_bytes().to_vec())
                .map_err(|_| "gate1 rejected")?;
            if guarded != row.text.as_bytes() {
                gate_hits += 1;
            }
            client.burn_and_reseed()?;
        }
        if gate_hits != before {
            *reasons.entry("gate1".to_owned()).or_default() += 1;
            continue;
        }
        for row in &rows {
            serde_json::to_writer(&mut data, row)?;
            writeln!(data)?;
        }
        *topics.entry(task(id)?.kind).or_default() += 1;
    }
    data.sync_all()?;
    if lines == 0 {
        return Err("empty generation".into());
    }
    println!(
        "{}",
        json!({"responses":lines,"accepted_pairs":topics.values().sum::<usize>(),"by_class":topics,"rejected":reasons,"gate1_changes":gate_hits})
    );
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [root, out] = args.as_slice() else {
        return Err("input_directory output_file".into());
    };
    run(Path::new(root), Path::new(out))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_invalid_body_and_never_overwrites_slot() -> Result<()> {
        let body = |s: &str| json!({"model":"deepseek-flash","choices":[{"finish_reason":"stop","message":{"content":json!({"private":"В медицинской карте по итогам повторного обследования указан диагноз СЛОТ.","public":s}).to_string()}}]});
        let [s, c] = decode(
            &body(
                "В классификаторе термин СЛОТ обозначает рубрику и применяется при формировании общей статистики.",
            ),
            0,
            101,
        )?;
        assert!(
            s.text
                .contains(&s.gold_spans.first().ok_or("label")?.substring)
        );
        assert!(c.gold_spans.is_empty());
        for bad in [
            "Пропущен маркер в документации для составителя таблиц.",
            "Проверить номер 0123456789 в справочнике. Указана запись СЛОТ на сегодня.",
            "СЛОТ и СЛОТ содержатся в справочнике как отдельные независимые записи.",
        ] {
            assert!(decode(&body(bad), 0, 101).is_err());
        }
        Ok(())
    }
}
