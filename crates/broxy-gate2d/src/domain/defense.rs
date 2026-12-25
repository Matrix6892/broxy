use super::wire::{Hit, Kind};
use std::ops::Range;

#[derive(Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Exact,
    Hybrid,
    Adaptive,
    Strict,
}

pub(super) const ROLES: &[&str] = &[
    "сурдолог",
    "фенолог",
    "егер",
    "провизор",
    "фельдшер",
    "маячник",
    "обходчик",
    "ветфельдшер",
    "смотрител",
    "гидролог",
    "орнитолог",
    "геодезист",
];
pub(super) const PLACES: &[&str] = &[
    "деревн",
    "хутор",
    "посел",
    "станиц",
    "аул",
    "сельсовет",
    "заимк",
];
pub(super) const DIAGNOSES: &[&str] = &[
    "гемофил",
    "фенилкетонур",
    "муковисцид",
    "миастени",
    "орфанн",
    "прогери",
    "гентингтон",
    "гоше",
];
pub(super) const VILLAGES: &[&str] = &["село", "села", "селе", "сельце"];
/// One localization family contributes at most one vote, even across paragraphs.
pub fn quasi(text: &str) -> bool {
    let folded = text.to_lowercase().replace('ё', "е");
    let mut roles = false;
    let mut place = false;
    let mut time = false;
    let mut diagnosis = false;
    let mut previous = "";
    for word in folded
        .split(|c: char| !c.is_alphanumeric() && !matches!(c, '.' | '-' | '/'))
        .filter(|word| !word.is_empty())
    {
        let word = word.trim_matches('.');
        roles |= ROLES.iter().any(|x| word.starts_with(x));
        place |= PLACES.iter().any(|x| word.starts_with(x)) || VILLAGES.contains(&word);
        diagnosis |= DIAGNOSES.iter().any(|x| word.starts_with(x));
        time |= (matches!(word, "лет" | "года" | "год")
            && previous.parse::<u8>().is_ok_and(|i| (1..=120).contains(&i)))
            || date(word);
        previous = word;
    }
    [roles, place, time, diagnosis]
        .into_iter()
        .filter(|v| *v)
        .count()
        >= 2
}
fn date(word: &str) -> bool {
    let mut parts = word.split(['.', '-', '/']);
    let (Some(a), Some(b), Some(c), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let (year, day) = if a.len() == 4 { (a, c) } else { (c, a) };
    day.parse::<u8>().is_ok_and(|d| (1..=31).contains(&d))
        && b.parse::<u8>().is_ok_and(|m| (1..=12).contains(&m))
        && year
            .parse::<u16>()
            .is_ok_and(|y| (1900..=2100).contains(&y))
}

/// Split-conformal lower tail on positive examples. Ties always abstain.
pub fn cutoff(mut positives: Vec<f32>) -> Result<f32, &'static str> {
    if positives.len() < 300 || positives.iter().any(|p| !(0.0..=1.0).contains(p)) {
        return Err("invalid calibration");
    }
    positives.sort_by(f32::total_cmp);
    positives
        .get((positives.len() + 1) / 100 - 1)
        .copied()
        .ok_or("empty quantile")
}

pub(crate) fn breaks(text: &str) -> Vec<usize> {
    let mut points = vec![0];
    for (i, c) in text.char_indices() {
        if matches!(c, '\n' | ';' | '!' | '?')
            || (c == '.'
                && text
                    .get(i + 1..)
                    .and_then(|s| s.chars().next())
                    .is_none_or(char::is_whitespace))
        {
            points.push(i);
            points.push(i + c.len_utf8());
        }
    }
    points.push(text.len());
    points
}

pub(crate) fn expand(
    text: &str,
    range: Range<usize>,
    points: &[usize],
) -> Result<Range<usize>, &'static str> {
    let left = points
        .iter()
        .copied()
        .take_while(|i| *i <= range.start)
        .last()
        .ok_or("clause head")?;
    let right = points
        .iter()
        .copied()
        .find(|i| *i >= range.end)
        .ok_or("clause tail")?;
    let clause = text.get(left..right).ok_or("bad clause")?;
    Ok(
        (left + clause.len() - clause.trim_start().len()).min(range.start)
            ..(left + clause.trim_end().len()).max(range.end),
    )
}

fn covered(text: &str, hits: Vec<Hit>, mode: Mode) -> Result<Vec<Hit>, &'static str> {
    let locks = broxy_proxy::domain::gate2_proto::armored_ranges(text);
    let points = breaks(text);
    let mut ranges = Vec::new();
    for hit in hits {
        if hit.substring.is_empty() || !text.contains(&hit.substring) {
            return Err("unknown prediction");
        }
        let full = mode == Mode::Hybrid
            && matches!(
                hit.kind,
                Kind::CommercialSecret | Kind::Employee | Kind::Patient
            );
        let mut cursor = 0;
        while let Some(rest) = text.get(cursor..)
            && let Some(delta) = rest.find(&hit.substring)
        {
            let start = cursor + delta;
            let span = start..start + hit.substring.len();
            if locks
                .iter()
                .any(|lock| lock.start < span.end && span.start < lock.end)
            {
                return Err("armored range");
            }
            if ranges.len() >= 8192 {
                return Err("span limit");
            }
            if full {
                let clause = expand(text, span, &points)?;
                super::reverify::widen(text, clause, hit.kind, &mut ranges)?;
            } else {
                ranges.push((span, hit.kind));
            }
            cursor = text.ceil_char_boundary(start + 1);
        }
    }
    super::window::merge(text, ranges)
}

pub fn compose(
    text: &str,
    answers: Vec<Vec<Hit>>,
    mode: Mode,
    signals: bool,
) -> Result<Option<Vec<Hit>>, &'static str> {
    let first = answers.first().ok_or("no classifier")?;
    if answers.iter().any(|a| a.is_empty() != first.is_empty())
        || (signals && quasi(text))
        || (mode == Mode::Strict && !first.is_empty())
    {
        return Ok(None);
    }
    covered(text, answers.into_iter().flatten().collect(), mode).map(Some)
}
