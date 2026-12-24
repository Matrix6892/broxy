//! Deterministic grouped out-of-fold logistic regression on text only.
use super::similarity::{hash, mix, words};
use broxy_gate2d::{domain::corpus::Case, shell::Result};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize, Debug)]
pub(crate) struct Prediction {
    pub id: String,
    pub y: usize,
    pub probs: [f64; 2],
}

pub(super) struct Forecast {
    pub rows: Vec<Prediction>,
    pub folds: Vec<usize>,
    pub neutral_folds: Vec<usize>,
}

struct Features {
    indices: Vec<usize>,
    scale: f64,
    target: u8,
    fold: usize,
}

struct Classifier {
    weights: Vec<f64>,
    bias: f64,
}

fn template(case: &Case) -> String {
    // Markup is used for fold isolation only. The classifier sees the original text.
    let mut masked = case.text.to_owned();
    for hit in &case.gold_spans {
        masked = masked.replace(&hit.substring, " # ");
    }
    let mut keys = Vec::new();
    for word in masked.split(|c: char| !c.is_alphanumeric() && c != '#') {
        if word.is_empty() {
            continue;
        }
        if word.chars().all(char::is_numeric) {
            keys.push("0".to_owned());
        } else {
            keys.push(word.to_lowercase().replace('ё', "е"));
        }
    }
    keys.join(" ")
}

fn root(parents: &BTreeMap<usize, usize>, index: usize) -> usize {
    let mut at = index;
    while let Some(&next) = parents.get(&at) {
        at = next;
    }
    at
}

fn partition(samples: &[(usize, &Case)]) -> Vec<usize> {
    // A pair can link two template families. Always link a larger root to a
    // smaller one so the transitive components are acyclic and deterministic.
    let mut parents = BTreeMap::new();
    let mut owner = BTreeMap::new();
    for &(group, case) in samples {
        if let Some(previous) = owner.insert(template(case), group) {
            let a = root(&parents, previous);
            let b = root(&parents, group);
            if a != b {
                parents.insert(a.max(b), a.min(b));
            }
        }
    }
    let mut assigned = BTreeMap::new();
    let mut folds = Vec::with_capacity(samples.len());
    for &(group, _) in samples {
        let next = assigned.len() % 5;
        let fold = assigned.entry(root(&parents, group)).or_insert(next);
        folds.push(*fold);
    }
    folds
}

fn feature_index(bytes: &[u8]) -> usize {
    let [a, b, ..] = mix(hash(bytes)).to_le_bytes();
    usize::from(u16::from_le_bytes([a, b]))
}

impl Features {
    fn new(case: &Case, fold: usize) -> Result<Self> {
        let mut indices = Vec::new();
        for word in words(&case.text) {
            indices.push(feature_index(word.as_bytes()));
            let padded: Vec<_> = format!("^{word}$").chars().collect();
            for chars in padded.windows(3) {
                let gram: String = chars.iter().collect();
                indices.push(feature_index(gram.as_bytes()));
            }
        }
        indices.sort_unstable();
        indices.dedup();
        let scale = 1.0 / f64::from(u32::try_from(indices.len().max(1))?).sqrt();
        let target = u8::from(!case.gold_spans.is_empty());
        Ok(Self {
            indices,
            scale,
            target,
            fold,
        })
    }
}

impl Classifier {
    fn predict(&self, example: &Features) -> Result<f64> {
        let mut sum = 0.0;
        for index in &example.indices {
            sum += self.weights.get(*index).ok_or("invalid feature")?;
        }
        let logit = self.bias + sum * example.scale;
        Ok(1.0 / (1.0 + (-logit).exp()))
    }

    fn update(&mut self, example: &Features, rate: f64) -> Result<()> {
        let delta = rate * (f64::from(example.target) - self.predict(example)?);
        self.bias += 0.05 * delta;
        for index in &example.indices {
            *self.weights.get_mut(*index).ok_or("invalid feature")? += delta * example.scale;
        }
        Ok(())
    }

    fn train(data: &[Features], held_out: usize) -> Result<Option<Self>> {
        let mut training: Vec<_> = (0_u64..)
            .zip(data)
            .filter(|(_, example)| example.fold != held_out)
            .collect();
        if !training.iter().any(|(_, e)| e.target == 0)
            || !training.iter().any(|(_, e)| e.target == 1)
        {
            return Ok(None);
        }
        let mut model = Self {
            weights: vec![0.0; 65536],
            bias: 0.0,
        };
        for epoch in 0_u32..12 {
            let seed = mix(u64::from(epoch));
            training.sort_unstable_by_key(|(i, _)| mix(*i ^ seed));
            let rate = 0.8 / (1.0 + 0.2 * f64::from(epoch));
            for (_, example) in &training {
                model.update(example, rate)?;
            }
        }
        Ok(Some(model))
    }
}

pub(super) fn predict(samples: &[(usize, &Case)]) -> Result<Forecast> {
    let folds = partition(samples);
    let mut rows = Vec::with_capacity(samples.len());
    let mut data = Vec::with_capacity(samples.len());
    for ((_, case), &fold) in samples.iter().zip(&folds) {
        let y = usize::from(!case.gold_spans.is_empty());
        data.push(Features::new(case, fold)?);
        rows.push(Prediction {
            id: case.id.to_owned(),
            y,
            probs: [0.5, 0.5],
        });
    }
    let mut neutral_folds = Vec::new();
    let count = folds.iter().max().map_or(0, |last| last + 1);
    for held_out in 0..count {
        let Some(model) = Classifier::train(&data, held_out)? else {
            neutral_folds.push(held_out);
            continue;
        };
        for (row, example) in rows.iter_mut().zip(&data) {
            if example.fold == held_out {
                let p = model.predict(example)?;
                row.probs = [1.0 - p, p];
            }
        }
    }
    Ok(Forecast {
        rows,
        folds,
        neutral_folds,
    })
}
