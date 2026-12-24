use super::wire::{Hit, Kind};
/// Logit order is part of the export contract in train.py.
const LABELS: [Option<Kind>; 6] = [
    None,
    Some(Kind::Person),
    Some(Kind::Address),
    Some(Kind::Patient),
    Some(Kind::Employee),
    Some(Kind::CommercialSecret),
];
pub fn tag(
    text: &str,
    offsets: &[(usize, usize)],
    scores: &[f32],
) -> Result<Vec<Hit>, &'static str> {
    if scores.len() != offsets.len() * LABELS.len() || scores.iter().any(|x| !x.is_finite()) {
        return Err("invalid logits");
    }
    let mut regions: Vec<(Kind, usize, usize)> = Vec::new();
    let mut previous = 0;
    for (&(start, end), row) in offsets.iter().zip(scores.as_chunks::<{ LABELS.len() }>().0) {
        if start == end && end == 0 {
            continue;
        }
        if start >= end || start < previous || text.get(start..end).is_none() {
            return Err("bad token offset");
        }
        previous = end;
        let (i, _) = row
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1))
            .ok_or("no logits")?;
        let Some(kind) = *LABELS.get(i).ok_or("unknown label")? else {
            continue;
        };
        if let Some((last, _, tail)) = regions.last_mut()
            && *last == kind
            && text
                .get(*tail..start)
                .is_some_and(|s| s.chars().all(char::is_whitespace))
        {
            *tail = end;
        } else {
            regions.push((kind, start, end));
        }
    }
    let mut hits = Vec::new();
    for (kind, start, end) in regions {
        let substring = text.get(start..end).ok_or("bad span")?.to_owned();
        hits.push(Hit { substring, kind });
    }
    Ok(hits)
}

#[derive(serde::Deserialize)]
struct Calibration {
    safe_below: f32,
}
#[derive(serde::Deserialize)]
struct RawPolicy {
    conformal: Option<Calibration>,
    format: String,
    classes: Vec<String>,
    max_len: usize,
    threshold: f32,
    margin: f32,
}
pub struct Policy {
    safe_below: Option<f32>,
    max_len: usize,
    threshold: f32,
    margin: f32,
}
impl Policy {
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let p: RawPolicy = serde_json::from_slice(bytes).map_err(|_| "invalid policy")?;
        if p.format != "bio-v2"
            || p.classes
                != [
                    "outside",
                    "person",
                    "address",
                    "patient",
                    "employee",
                    "commercial_secret",
                ]
            || !(512..=1024).contains(&p.max_len)
            || !(0.05..=0.95).contains(&p.threshold)
            || !(0.01..=0.05).contains(&p.margin)
        {
            return Err("incompatible classifier");
        }
        Ok(Self {
            safe_below: p.conformal.map(|c| c.safe_below),
            max_len: p.max_len,
            threshold: p.threshold,
            margin: p.margin,
        })
    }
    pub fn at(&self, threshold: f32) -> Result<Self, &'static str> {
        if !(0.05..=0.95).contains(&threshold) {
            return Err("invalid threshold");
        }
        Ok(Self {
            threshold,
            safe_below: self.safe_below,
            max_len: self.max_len,
            margin: self.margin,
        })
    }
    pub fn max_len(&self) -> usize {
        self.max_len
    }
    pub fn calibrated(
        &self,
        text: &str,
        offsets: &[(usize, usize)],
        scores: &[f32],
        risk: &[f32],
    ) -> Result<Vec<Hit>, &'static str> {
        let [clean, positive] = risk else {
            return Err("bad risk");
        };
        let cutoff = self.safe_below.ok_or("no calibration")?;
        if !(0.0..=1.0).contains(&cutoff) || !clean.is_finite() || !positive.is_finite() {
            return Err("invalid calibration");
        }
        let hits = regions(text, offsets, scores)?;
        if hits.is_empty() && 1.0 / (1.0 + (clean - positive).exp()) >= cutoff {
            return Err("uncertain risk");
        }
        Ok(hits)
    }
    pub fn decode(
        &self,
        text: &str,
        offsets: &[(usize, usize)],
        scores: &[f32],
        risk: &[f32],
    ) -> Result<Vec<Hit>, &'static str> {
        let [clean, positive] = risk else {
            return Err("invalid risk output");
        };
        if !clean.is_finite() || !positive.is_finite() {
            return Err("nonfinite risk");
        }
        let probability = 1.0 / (1.0 + (clean - positive).exp());
        let hits = regions(text, offsets, scores)?;
        if (probability - self.threshold).abs() <= self.margin {
            return Err("risk margin");
        }
        if (probability > self.threshold) == hits.is_empty() {
            return Err(if hits.is_empty() {
                "risk without span"
            } else {
                "span without risk"
            });
        }
        Ok(hits)
    }
}
pub(crate) fn regions(
    text: &str,
    offsets: &[(usize, usize)],
    scores: &[f32],
) -> Result<Vec<Hit>, &'static str> {
    if offsets.len() * 11 != scores.len() || scores.iter().any(|s| !s.is_finite()) {
        return Err("invalid BIO shape");
    }
    let mut spans: Vec<(Kind, usize, usize)> = Vec::new();
    let mut previous = 0;
    for (&(a, b), values) in offsets.iter().zip(scores.as_chunks::<11>().0) {
        let token = text.get(a..b).ok_or("bad byte range")?;
        if token.trim().is_empty() {
            continue;
        }
        // A byte-level BPE join may start inside the last Unicode scalar of the
        // previous token. Count that scalar once, even if the piece extends further.
        let mut start = a + token.len() - token.trim_start().len();
        let end = a + token.trim_end().len();
        let (label, _) = values
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1))
            .ok_or("empty prediction")?;
        let prediction = LABELS
            .get(label.div_ceil(2))
            .copied()
            .ok_or("invalid label")?;
        if start < previous {
            let shared = text.get(start..previous).ok_or("bad overlap")?;
            if end < previous || shared.is_ascii() || shared.chars().count() != 1 {
                return Err("token ordering");
            }
            if let Some((prior, _, tail)) = spans.last_mut()
                && *tail == previous
            {
                if let Some(kind) = prediction {
                    *prior = super::adjudicate::strictest(*prior, kind);
                }
                if end == previous {
                    continue;
                }
                start = previous;
            }
        }
        previous = end;
        let Some(kind) = prediction else {
            continue;
        };
        if label.is_multiple_of(2)
            && let Some((last, head, tail)) = spans.last_mut()
            && *last == kind
            && text.get(*tail..start).is_some_and(|s| s.trim().is_empty())
        {
            if kind != Kind::Person || !trailing_preposition(text, *head, *tail, start, end) {
                *tail = end;
            }
        } else {
            spans.push((kind, start, end));
        }
    }
    let mut hits = Vec::new();
    for (kind, start, end) in spans {
        hits.push(Hit {
            kind,
            substring: text.get(start..end).ok_or("span bounds")?.to_owned(),
        });
    }
    Ok(hits)
}

// Only peel a separate lower-case function word after a full patronymic.
fn trailing_preposition(text: &str, head: usize, tail: usize, start: usize, end: usize) -> bool {
    if tail >= start
        || !matches!(
            text.get(start..end),
            Some("до" | "из" | "по" | "от" | "для" | "при" | "после" | "без")
        )
        || !text
            .get(end..)
            .is_some_and(|s| s.starts_with(char::is_whitespace))
    {
        return false;
    }
    let Some(name) = text.get(head..tail) else {
        return false;
    };
    let words: Vec<_> = name.split_whitespace().collect();
    let [_, _, last] = words.as_slice() else {
        return false;
    };
    words.iter().all(|s| s.starts_with(char::is_uppercase))
        && ["ович", "евич", "овна", "евна", "ична"]
            .iter()
            .any(|suffix| last.ends_with(suffix))
}

/// SentencePiece can map its virtual prefix and the first real piece to the
/// same source byte. Only drop the standalone boundary marker in that case.
pub fn content_offsets(
    pieces: &[String],
    offsets: &[(usize, usize)],
) -> Result<Vec<(usize, usize)>, &'static str> {
    if pieces.len() != offsets.len() {
        return Err("token count mismatch");
    }
    let mut out = offsets.to_vec();
    for (i, (piece, pos)) in pieces.iter().zip(&mut out).enumerate() {
        if piece == "▁"
            && pos.0 < pos.1
            && offsets
                .get(i + 1)
                .is_some_and(|&(a, b)| a == pos.0 && b >= pos.1)
        {
            *pos = (0, 0);
        }
    }
    Ok(out)
}
