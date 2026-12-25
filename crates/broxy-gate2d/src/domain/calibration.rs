//! Temperature scaling for each model and a regularized logistic stacker.
use super::adjudicate::{Anchor, Context, Genre};
use super::wire::{Hit, Kind};
use serde::{Deserialize, Serialize};
#[derive(Clone, Copy)]
pub struct Observation {
    pub ctx: Context,
    pub peaks: [f32; 2],
    pub kinds: [Option<Kind>; 2],
}
#[derive(Serialize, Deserialize)]
#[serde(try_from = "Unchecked")]
pub struct Calibration {
    temperature: [f32; 2],
    weights: [f32; 18],
    cuts: [[f32; 6]; 4],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Unchecked {
    temperature: [f32; 2],
    weights: [f32; 18],
    cuts: [[f32; 6]; 4],
}
impl TryFrom<Unchecked> for Calibration {
    type Error = &'static str;
    fn try_from(value: Unchecked) -> Result<Self, Self::Error> {
        let Unchecked {
            temperature,
            weights,
            cuts,
        } = value;
        let model = Self {
            temperature,
            weights,
            cuts,
        };
        model.validate()?;
        Ok(model)
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Safe,
    Exact,
    Clause,
    Block,
}
fn sigmoid(value: f32) -> f32 {
    1. / (1. + (-value).exp())
}
fn scale(p: f32, t: f32) -> f32 {
    let p = p.clamp(1e-6, 1. - 1e-6);
    sigmoid((p / (1. - p)).ln() / t)
}
fn entropy(p: f32) -> f32 {
    let q = p.clamp(1e-6, 1. - 1e-6);
    -q * q.ln() - (1. - q) * (1. - q).ln()
}
fn group(row: Observation) -> (usize, usize) {
    let genre = match row.ctx.genre {
        Genre::Business => 0,
        Genre::Code => 1,
        Genre::Public => 2,
        Genre::Medical => 3,
    };
    let kind = match row
        .kinds
        .into_iter()
        .flatten()
        .reduce(super::adjudicate::strictest)
    {
        None => 0,
        Some(Kind::Person) => 1,
        Some(Kind::Address) => 2,
        Some(Kind::Employee) => 3,
        Some(Kind::CommercialSecret) => 4,
        Some(Kind::Patient) => 5,
    };
    (genre, kind)
}
fn inputs(row: Observation, temperature: [f32; 2]) -> [f32; 18] {
    let [a, b] = row.peaks;
    let [ta, tb] = temperature;
    let x = scale(a, ta);
    let y = scale(b, tb);
    let mut f = [0.; 18];
    f[..8].copy_from_slice(&[
        1.,
        x,
        y,
        entropy(x),
        entropy(y),
        (x - y).abs(),
        f32::from(row.ctx.anchor != Anchor::Absent),
        f32::from(row.ctx.refs > 0),
    ]);
    let (g, k) = group(row);
    for (i, entry) in f.iter_mut().enumerate().skip(8) {
        *entry = f32::from(i == 8 + g || i == 12 + k);
    }
    f
}
fn likelihood(x: &[f32; 18], w: &[f32; 18]) -> f32 {
    sigmoid(x.iter().zip(w).map(|(a, b)| a * b).sum())
}
fn optimize(data: &[(Observation, bool)], peak: fn([f32; 2]) -> f32) -> Result<f32, &'static str> {
    let loss = |t: f32| -> f32 {
        data.iter()
            .map(|(row, target)| {
                let p = scale(peak(row.peaks), t);
                -if *target { p } else { 1. - p }.max(1e-6).ln()
            })
            .sum()
    };
    (1u16..=80)
        .map(|n| f32::from(n) / 8.)
        .min_by(|a, b| loss(*a).total_cmp(&loss(*b)))
        .ok_or("temperature")
}
impl Calibration {
    pub fn fit(samples: &[(Observation, bool)]) -> Result<Self, &'static str> {
        let mut train = Vec::new();
        let mut hold = Vec::new();
        let mut counts = [0u16; 2];
        for &(row, positive) in samples {
            if !row.peaks.iter().all(|p| (0.0..=1.).contains(p)) {
                return Err("nonfinite probability");
            }
            let n = counts.get_mut(usize::from(positive)).ok_or("class")?;
            *n = n.checked_add(1).ok_or("calibration limit")?;
            if (*n).is_multiple_of(4) {
                hold.push((row, positive));
            } else {
                train.push((row, positive));
            }
        }
        if counts.iter().any(|n| *n < 200) {
            return Err("insufficient controls");
        }
        let temperature = [optimize(&train, |[x, _]| x)?, optimize(&train, |[_, y]| y)?];
        let rows: Vec<_> = train
            .into_iter()
            .map(|(x, y)| (inputs(x, temperature), f32::from(y)))
            .collect();
        let mut weights = [0.; 18];
        let step = 0.75 / f32::from(u16::try_from(rows.len()).map_err(|_| "too many rows")?);
        for _ in 0..600 {
            let mut gradient = weights.map(|w| 0.3 * w);
            for (x, label) in &rows {
                let diff = likelihood(x, &weights) - label;
                for (g, value) in gradient.iter_mut().zip(x) {
                    *g += value * diff;
                }
            }
            for (w, g) in weights.iter_mut().zip(gradient) {
                *w -= g * step;
            }
        }
        let mut policy = Self {
            weights,
            temperature,
            cuts: [[0.; 6]; 4],
        };
        policy.thresholds(&hold)?;
        policy.validate()?;
        Ok(policy)
    }
    // Per-genre and class lower tails. Shrink sparse cells toward the pooled
    // positive tail. The cut equality belongs to the higher-risk side.
    fn thresholds(&mut self, hold: &[(Observation, bool)]) -> Result<(), &'static str> {
        let mut genres = [1f32; 4];
        let mut kinds = [1f32; 6];
        let mut min = 1f32;
        let mut cells = [[1f32; 6]; 4];
        for &(row, y) in hold {
            if !y {
                continue;
            }
            let p = self.score(row);
            let (g, k) = group(row);
            for value in [
                genres.get_mut(g),
                kinds.get_mut(k),
                cells.get_mut(g).and_then(|r| r.get_mut(k)),
            ] {
                let item = value.ok_or("invalid group")?;
                *item = item.min(p);
            }
            min = min.min(p);
        }
        for ((group, cuts), genre) in cells.iter().zip(&mut self.cuts).zip(genres) {
            for ((cell, cut), kind) in group.iter().zip(cuts).zip(kinds) {
                *cut = cell.min((min * 2. + genre + kind) / 4.).min(0.5);
            }
        }
        Ok(())
    }
    fn score(&self, row: Observation) -> f32 {
        likelihood(&inputs(row, self.temperature), &self.weights)
    }
    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.weights.iter().all(|w| w.is_finite() && w.abs() < 100.)
            || !self.temperature.iter().all(|x| (0.125..=10.).contains(x))
            || !self.cuts.iter().flatten().all(|x| (0.0..=0.5).contains(x))
        {
            return Err("invalid stacker");
        }
        Ok(())
    }
    pub fn predict(&self, row: Observation) -> Decision {
        if !row.peaks.iter().all(|p| (0.0..=1.).contains(p)) {
            return Decision::Block;
        }
        let (g, k) = group(row);
        let risk = self.score(row);
        let cut = self
            .cuts
            .get(g)
            .and_then(|r| r.get(k))
            .copied()
            .unwrap_or(0.);
        if row.ctx.anchor == Anchor::Absent && risk < cut && (row.ctx.evidence > 0 || k == 0) {
            return Decision::Safe;
        }
        if k == 0
            && !row.ctx.explicit_anchor
            && !row.ctx.has_person_name
            && row.ctx.evidence > 0
            && row.peaks.iter().all(|p| *p < 0.25)
            && risk < cut.max(0.25)
        {
            return Decision::Safe;
        }
        if k == 0 {
            return Decision::Block;
        }
        if matches!(row.ctx.anchor, Anchor::Quasi | Anchor::Confidential) {
            return Decision::Clause;
        }
        Decision::Exact
    }
}

/// Evaluates the guarded/precision arbitration decision from context priors, model hits,
/// and calibrated risk without dropping lowercase `Person` hits inside code literals or comments.
#[must_use]
pub fn decide_guarded_or_precision(
    text: &str,
    row: Observation,
    hits: &[Hit],
    calibration: &Calibration,
) -> Decision {
    let code_text_person =
        row.ctx.genre == Genre::Code && super::adjudicate::has_code_text_person_hit(text, hits);
    let concrete_address = hits
        .iter()
        .any(|h| h.kind == Kind::Address && h.substring.contains(char::is_numeric));
    let public = !row.ctx.explicit_anchor
        && !row.ctx.has_person_name
        && row.ctx.evidence > 0
        && matches!(row.ctx.genre, Genre::Medical | Genre::Public | Genre::Code);
    let hits_non_personal = !concrete_address
        && hits.iter().all(|h| {
            !h.substring.contains(char::is_uppercase)
                || h.substring
                    .split(|c: char| !c.is_alphabetic())
                    .filter(|w| !w.is_empty())
                    .all(|w| {
                        !w.starts_with(char::is_uppercase)
                            || super::adjudicate::is_non_name_sentence_starter(w)
                    })
        });
    if public
        && hits_non_personal
        && !code_text_person
        && (row.kinds.iter().any(Option::is_none) || row.kinds[0] != row.kinds[1])
    {
        return Decision::Safe;
    }
    if row.ctx.refs > 0
        && row.kinds.iter().all(Option::is_none)
        && row.peaks.iter().all(|p| *p < 0.25)
        && row.ctx.anchor == Anchor::Individual
        && !row.ctx.has_multi_word_name
        && !super::adjudicate::has_ru_identity_document(text)
    {
        return Decision::Safe;
    }
    let vote = calibration.predict(row);
    if (code_text_person || concrete_address) && vote == Decision::Safe {
        return Decision::Exact;
    }
    vote
}
