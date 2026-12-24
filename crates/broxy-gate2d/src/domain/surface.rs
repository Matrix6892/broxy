//! Expand incomplete name fragments using source characters, never decoded tokens.
use super::wire::{Hit, Kind};
fn title(word: &str) -> bool {
    word.starts_with(char::is_uppercase)
}
fn connective(gap: &str) -> bool {
    if gap.contains(['\n', '\r']) || gap.len() > 16 {
        return false;
    }
    matches!(
        gap.trim(),
        "" | "."
            | "-"
            | "‑"
            | "–"
            | "'"
            | "’"
            | "де"
            | "дель"
            | "фон"
            | "ван"
            | "ибн"
            | "аль"
            | "да"
            | "ди"
    )
}
fn particle(gap: &str) -> bool {
    if gap.contains(['\n', '\r']) || gap.len() > 16 {
        return false;
    }
    let word = gap.trim().trim_matches(['-', '‑', '–', '’', '\'']);
    if !(1..=3).contains(&word.chars().count()) || !word.chars().all(char::is_lowercase) {
        return false;
    }
    !matches!(
        word,
        "в" | "во"
            | "на"
            | "и"
            | "с"
            | "со"
            | "к"
            | "ко"
            | "по"
            | "из"
            | "от"
            | "до"
            | "за"
            | "у"
            | "о"
            | "об"
            | "обо"
            | "для"
            | "при"
            | "под"
            | "над"
            | "без"
            | "про"
            | "как"
            | "что"
            | "где"
            | "или"
            | "но"
            | "а"
            | "же"
            | "ли"
            | "бы"
            | "уже"
            | "еще"
            | "ещё"
            | "так"
            | "был"
            | "его"
            | "ее"
            | "её"
            | "их"
            | "все"
            | "всё"
            | "два"
            | "три"
            | "нет"
            | "вот"
            | "том"
            | "тем"
            | "тут"
            | "там"
            | "кто"
            | "чем"
            | "год"
            | "дня"
            | "раз"
            | "дом"
            | "суд"
    )
}
fn names(text: &str, particles: bool) -> Result<Vec<std::ops::Range<usize>>, &'static str> {
    let mut spans: Vec<std::ops::Range<usize>> = Vec::new();
    let mut start = None;
    for (b, c) in text
        .char_indices()
        .chain(std::iter::once((text.len(), ' ')))
    {
        if c.is_alphabetic() {
            start.get_or_insert(b);
            continue;
        }
        let Some(a) = start.take() else {
            continue;
        };
        let word = text.get(a..b).ok_or("invalid word")?;
        if !title(word) {
            continue;
        }
        if let Some(previous) = spans.last_mut()
            && let Some(gap) = text.get(previous.end..a)
            && (connective(gap) || (particles && particle(gap)))
            && !is_initial_starter_span(text, previous, gap)
        {
            previous.end = b;
        } else {
            spans.push(a..b);
        }
    }
    for span in &mut spans {
        super::adjudicate::extend_trailing_name_suffix(text, span);
    }
    Ok(spans)
}

fn is_initial_starter_span(text: &str, span: &std::ops::Range<usize>, gap: &str) -> bool {
    !gap.contains('.')
        && super::adjudicate::at_sentence_start(text, span.start)
        && text.get(span.clone()).is_some_and(|w| {
            !w.contains(char::is_whitespace) && super::adjudicate::is_non_name_sentence_starter(w)
        })
}
pub fn reinforce(text: &str, hits: &mut Vec<Hit>) -> Result<usize, &'static str> {
    collect(text, hits, false)
}
/// Narrows neural hits to overlapping capitalized name compounds and secondary
/// proper names while preserving sentence-initial common words and institutions.
pub(super) fn overlap_compounds(text: &str, hits: &[Hit]) -> Result<Vec<Hit>, &'static str> {
    let hit_ranges = expand_hit_ranges(text, hits);
    let locked = broxy_proxy::domain::gate2_proto::armored_ranges(text);
    let mut kept_ranges = Vec::new();
    let mut out = Vec::new();
    for mut range in names(text, true)? {
        if text.get(range.end..).is_some_and(|s| s.starts_with('.'))
            && text
                .get(range.clone())
                .and_then(|name| name.rsplit([' ', '.', '\t']).next())
                .is_some_and(|tail| tail.chars().count() == 1)
        {
            range.end += 1;
        }
        if locked
            .iter()
            .any(|r| r.start < range.end && range.start < r.end)
        {
            continue;
        }
        let name = text.get(range.clone()).ok_or("name range")?;
        if name.chars().count() < 2 || !keep_unhit_name(text, &range, name) {
            continue;
        }
        let kind = match overlapping_kind(&range, &hit_ranges) {
            Some(k) => k,
            None => Kind::Person,
        };
        kept_ranges.push(range);
        if out.len() >= 512 {
            return Err("too many names");
        }
        if let Some(existing) = out.iter_mut().find(|h: &&mut Hit| h.substring == name) {
            existing.kind = super::adjudicate::strictest(existing.kind, kind);
        } else {
            out.push(Hit {
                substring: name.to_owned(),
                kind,
            });
        }
    }
    for pred in hits {
        let covered = text.match_indices(&pred.substring).all(|(a, s)| {
            let b = a + s.len();
            kept_ranges.iter().any(|r| r.start < b && a < r.end)
        });
        if (pred.kind == Kind::Address || !pred.substring.contains(char::is_uppercase) || !covered)
            && !out.iter().any(|h| h.substring.contains(&pred.substring))
        {
            out.push(Hit {
                kind: pred.kind,
                substring: pred.substring.to_owned(),
            });
        }
    }
    Ok(out)
}
fn keep_unhit_name(text: &str, range: &std::ops::Range<usize>, name: &str) -> bool {
    let words: Vec<&str> = name.split_whitespace().collect();
    if words.is_empty()
        || words
            .iter()
            .all(|w| super::adjudicate::is_institutional_cap(w))
    {
        return false;
    }
    if words.len() >= 2 || name.contains('.') {
        return true;
    }
    if super::adjudicate::at_sentence_start(text, range.start) {
        return !super::adjudicate::is_non_name_sentence_starter(name);
    }
    name.chars().count() >= 2
}
fn expand_hit_ranges(text: &str, hits: &[Hit]) -> Vec<(std::ops::Range<usize>, Kind)> {
    let mut out = Vec::new();
    for h in hits {
        if h.substring.is_empty() {
            continue;
        }
        for (a, s) in text.match_indices(&h.substring) {
            out.push((a..a + s.len(), h.kind));
        }
    }
    out
}
fn overlapping_kind(
    range: &std::ops::Range<usize>,
    hit_ranges: &[(std::ops::Range<usize>, Kind)],
) -> Option<Kind> {
    hit_ranges
        .iter()
        .filter(|(hr, _)| hr.start < range.end && range.start < hr.end)
        .map(|(_, k)| *k)
        .reduce(super::adjudicate::strictest)
}
pub(super) fn compound(text: &str, hits: &mut Vec<Hit>) -> Result<usize, &'static str> {
    collect(text, hits, true)
}
fn collect(text: &str, hits: &mut Vec<Hit>, particles: bool) -> Result<usize, &'static str> {
    let locked = broxy_proxy::domain::gate2_proto::armored_ranges(text);
    let mut n = 0;
    for mut range in names(text, particles)? {
        if particles
            && text.get(range.end..).is_some_and(|s| s.starts_with('.'))
            && text
                .get(range.clone())
                .and_then(|name| name.rsplit([' ', '.', '\t']).next())
                .is_some_and(|tail| tail.chars().count() == 1)
        {
            range.end += 1;
        }
        if locked
            .iter()
            .any(|r| r.start < range.end && range.start < r.end)
        {
            continue;
        }
        let name = text.get(range.clone()).ok_or("name range")?;
        if name.chars().count() < 2 || (!particles && !keep_unhit_name(text, &range, name)) {
            continue;
        }
        n += 1;
        if hits.len() >= 512 {
            return Err("too many names");
        }
        hits.push(Hit {
            substring: name.to_owned(),
            kind: Kind::Person,
        });
    }
    Ok(n)
}
pub fn residual_evidence(text: &str) -> bool {
    text.contains(|c: char| {
        c.is_numeric() || c.is_uppercase() || matches!(c, '@' | '#' | '%' | '=' | ':' | '{' | '}')
    })
}

// A syntactic prior for 1C declarations. Any literal, comment, free text,
// numeric default or malformed name sends the entire row to normal review.
fn identifier(word: &str) -> bool {
    let mut chars = word.chars();
    if !chars.next().is_some_and(|c| c == '_' || c.is_alphabetic())
        || !chars.all(|c| c == '_' || c.is_alphabetic())
    {
        return false;
    }
    word.chars().filter(|c| c.is_uppercase()).count() >= 2
        || ![
            "ов", "ев", "ич", "ова", "ева", "овна", "евна", "ская", "ский", "енко",
        ]
        .iter()
        .any(|ending| word.ends_with(ending))
}
fn parameter(s: &str) -> bool {
    let arg = s
        .trim()
        .strip_prefix("знач ")
        .or_else(|| s.trim().strip_prefix("Знач "))
        .map_or(s.trim(), str::trim_start);
    match arg.split_once('=') {
        None => identifier(arg),
        Some((key, default)) => {
            identifier(key.trim_end())
                && matches!(
                    default.trim().to_lowercase().as_str(),
                    "неопределено" | "истина" | "ложь" | "null"
                )
        }
    }
}
pub fn declaration(text: &str) -> bool {
    if text.contains(['\n', '\r']) {
        return false;
    }
    let Some((keyword, tail)) = text.trim().split_once(' ') else {
        return false;
    };
    if !matches!(keyword.to_lowercase().as_str(), "функция" | "процедура") {
        return false;
    }
    let Some((name, params)) = tail.split_once('(') else {
        return false;
    };
    if !identifier(name.trim()) {
        return false;
    }
    let params = match params.split_once(')') {
        Some((params, suffix))
            if matches!(suffix.trim().to_lowercase().as_str(), "" | "экспорт") =>
        {
            params
        }
        Some(_) => return false,
        None => match params.strip_suffix(',') {
            Some(body) if !body.trim().is_empty() => body,
            None | Some(_) => return false,
        },
    };
    params.trim().is_empty() || params.split(',').all(parameter)
}
