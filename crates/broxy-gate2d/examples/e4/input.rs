//! Accept only complete source records. Conversion failures never disclose text.
use broxy_gate2d::shell::Result;
use serde::Deserialize;
use std::{fs, path::Path};

#[derive(Deserialize)]
pub(super) struct Entity {
    pub start: usize,
    pub end: usize,
    pub text: String,
    #[serde(rename = "type")]
    pub label: String,
}
#[derive(Deserialize)]
struct Hive {
    text: String,
    domain: String,
    entities: Vec<Entity>,
}
#[derive(Deserialize)]
struct Row {
    row_idx: usize,
    row: Hive,
    truncated_cells: Vec<String>,
}
#[derive(Deserialize)]
struct Page {
    num_rows_total: usize,
    rows: Vec<Row>,
}
pub(super) struct Record {
    pub id: String,
    pub group: String,
    pub text: String,
    pub spans: Vec<Entity>,
}
fn field(rest: &str) -> Result<(String, &str)> {
    let Some(mut tail) = rest.strip_prefix('"') else {
        let (value, next) = match rest.find(',') {
            Some(index) => rest.split_at(index),
            None => (rest, ""),
        };
        if value.contains('"') {
            return Err("unexpected CSV quote".into());
        }
        return Ok((value.to_owned(), next));
    };
    let mut value = String::new();
    loop {
        let (plain, next) = tail.split_once('"').ok_or("unterminated CSV field")?;
        value.push_str(plain);
        let Some(escaped) = next.strip_prefix('"') else {
            return Ok((value, next));
        };
        value.push('"');
        tail = escaped;
    }
}
pub(super) fn csv(
    path: &Path,
    count: usize,
    mut visit: impl FnMut(usize, [String; 3]) -> Result<()>,
) -> Result<()> {
    let data = fs::read_to_string(path)?;
    let mut lines = data.lines();
    if lines.next() != Some("text,tokens,ner_tags") {
        return Err("CSV schema".into());
    }
    let mut n = 0;
    for line in lines {
        let (text, rest) = field(line)?;
        let (tokens, rest) = field(rest.strip_prefix(',').ok_or("missing tokens")?)?;
        let (tags, rest) = field(rest.strip_prefix(',').ok_or("missing tags")?)?;
        if text.trim().is_empty() || !rest.is_empty() {
            return Err("wrong CSV layout".into());
        }
        visit(n, [text, tokens, tags])?;
        n += 1;
    }
    if n != count {
        return Err("CSV count".into());
    }
    Ok(())
}
fn bio(text: &str, tokens: &str, tags: &str) -> Result<Vec<Entity>> {
    let words: Vec<String> = serde_json::from_str(tokens).map_err(|_| "token array")?;
    let labels: Vec<String> = serde_json::from_str(tags).map_err(|_| "BIO array")?;
    if words.is_empty() || words.len() != labels.len() {
        return Err("token count".into());
    }
    let mut out = Vec::<Entity>::new();
    let mut tail = text;
    let mut open = None;
    for (word, tag) in words.iter().zip(labels) {
        if !tail.starts_with(word) {
            tail = tail.trim_start();
        }
        let start = text.len() - tail.len();
        tail = tail
            .strip_prefix(word)
            .filter(|_| !word.is_empty())
            .ok_or("token mismatch")?;
        let end = text.len() - tail.len();
        if tag == "O" {
            open = None;
        } else if let Some(label) = tag.strip_prefix("B-") {
            open = Some(out.len());
            out.push(Entity {
                start,
                end,
                text: word.to_owned(),
                label: label.to_owned(),
            });
        } else {
            let entity = open.and_then(|idx| out.get_mut(idx)).ok_or("orphan BIO")?;
            if tag.strip_prefix("I-") != Some(entity.label.as_str()) {
                return Err("BIO class change".into());
            }
            entity.end = end;
            entity.text = text.get(entity.start..end).ok_or("BIO range")?.to_owned();
        }
    }
    if !tail.trim().is_empty() {
        return Err("missing suffix".into());
    }
    Ok(out)
}
pub(super) fn red(index: usize, fields: [String; 3]) -> Result<Record> {
    let [text, tokens, tags] = fields;
    let spans = bio(&text, &tokens, &tags)?;
    let group = if spans.is_empty() {
        "red-clean"
    } else {
        "red-pii"
    };
    Ok(Record {
        id: format!("e4-{group}-{index}"),
        group: group.to_owned(),
        text,
        spans,
    })
}
pub(super) fn hive(root: &Path, split: &str, count: usize) -> Result<Vec<Record>> {
    let mut result = Vec::new();
    for offset in (0..count).step_by(100) {
        let raw = fs::read_to_string(root.join(format!("{split}-{offset}.json")))?;
        let page: Page = serde_json::from_str(&raw).map_err(|_| "Hive schema")?;
        if page.num_rows_total != count || page.rows.len() != (count - offset).min(100) {
            return Err("Hive page size".into());
        }
        for Row {
            row_idx,
            row,
            truncated_cells,
        } in page.rows
        {
            if row_idx != result.len() || !truncated_cells.is_empty() {
                return Err("incomplete Hive page".into());
            }
            let Hive {
                text,
                domain,
                mut entities,
            } = row;
            let offsets: Vec<_> = text
                .char_indices()
                .map(|(i, _)| i)
                .chain(std::iter::once(text.len()))
                .collect();
            for span in &mut entities {
                span.start = *offsets.get(span.start).ok_or("Hive start")?;
                span.end = *offsets.get(span.end).ok_or("Hive end")?;
            }
            let side = if entities.is_empty() { "clean" } else { "pii" };
            if domain.is_empty()
                || !domain
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || matches!(c, '-' | '_'))
            {
                return Err("Hive group".into());
            }
            let group = format!("hive-{split}-{side}-{domain}");
            result.push(Record {
                id: format!("e4-{group}-{row_idx}"),
                group,
                text,
                spans: entities,
            });
        }
    }
    Ok(result)
}

#[test]
fn quoted_csv_with_comma_and_quotes() -> Result<()> {
    assert_eq!(
        field(r#""цитата ""а"", б",х"#)?,
        ("цитата \"а\", б".into(), ",х")
    );
    assert_eq!(field("конец")?, ("конец".into(), ""));
    assert!(field("\"начало").is_err());
    Ok(())
}
