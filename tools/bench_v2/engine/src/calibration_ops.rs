//! Calibration math, fixed-temperature refitting, and Astra's R4 constructed counterexample proof.
use crate::cache::Result;
use broxy_gate2d::domain::{
    adjudicate::{Anchor, Genre, Priors, strictest},
    calibration::{Calibration, Decision, Observation, decide_guarded_or_precision},
    wire::Kind,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RawCalibration {
    pub temperature: [f32; 2],
    pub weights: [f32; 18],
    pub cuts: [[f32; 6]; 4],
}

impl RawCalibration {
    pub fn to_calibration(&self) -> Result<Calibration> {
        let val = serde_json::to_value(self)?;
        Ok(serde_json::from_value(val)?)
    }
    pub fn from_calibration(cal: &Calibration) -> Result<Self> {
        let val = serde_json::to_value(cal)?;
        Ok(serde_json::from_value(val)?)
    }
    pub fn score(&self, row: Observation) -> f32 {
        likelihood(&cal_inputs(row, self.temperature), &self.weights)
    }
}

pub fn sigmoid(x: f32) -> f32 {
    1.0 / (1.0 + (-x).exp())
}

pub fn temp_scale(p: f32, t: f32) -> f32 {
    let p = p.clamp(1e-6, 1.0 - 1e-6);
    sigmoid((p / (1.0 - p)).ln() / t)
}

fn entropy(p: f32) -> f32 {
    let q = p.clamp(1e-6, 1.0 - 1e-6);
    -q * q.ln() - (1.0 - q) * (1.0 - q).ln()
}

fn cal_group(row: Observation) -> (usize, usize) {
    let genre = match row.ctx.genre {
        Genre::Business => 0,
        Genre::Code => 1,
        Genre::Public => 2,
        Genre::Medical => 3,
    };
    let kind = match row.kinds.into_iter().flatten().reduce(strictest) {
        None => 0,
        Some(Kind::Person) => 1,
        Some(Kind::Address) => 2,
        Some(Kind::Employee) => 3,
        Some(Kind::CommercialSecret) => 4,
        Some(Kind::Patient) => 5,
    };
    (genre, kind)
}

fn cal_inputs(row: Observation, temperature: [f32; 2]) -> [f32; 18] {
    let [a, b] = row.peaks;
    let [ta, tb] = temperature;
    let x = temp_scale(a, ta);
    let y = temp_scale(b, tb);
    let mut f = [0.0; 18];
    f[..8].copy_from_slice(&[
        1.0,
        x,
        y,
        entropy(x),
        entropy(y),
        (x - y).abs(),
        f32::from(row.ctx.anchor != Anchor::Absent),
        f32::from(row.ctx.refs > 0),
    ]);
    let (g, k) = cal_group(row);
    for (i, entry) in f.iter_mut().enumerate().skip(8) {
        *entry = f32::from(i == 8 + g || i == 12 + k);
    }
    f
}

fn likelihood(x: &[f32; 18], w: &[f32; 18]) -> f32 {
    sigmoid(x.iter().zip(w).map(|(a, b)| a * b).sum())
}

/// Exact mirror of `Calibration::fit`, allowing fixed temperatures `[t_small, t_base]` for
/// counterfactual temperature Pareto sweeps while keeping logistic fit & tail cuts identical.
pub fn fit_calibration_fixed_temp(
    samples: &[(Observation, bool)],
    temperature: [f32; 2],
) -> Result<(Calibration, RawCalibration)> {
    let mut train = Vec::new();
    let mut hold = Vec::new();
    let mut counts = [0u16; 2];
    for &(row, positive) in samples {
        if !row.peaks.iter().all(|p| (0.0..=1.0).contains(p)) {
            return Err("nonfinite probability".into());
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
        return Err("insufficient controls".into());
    }
    let rows: Vec<_> = train
        .into_iter()
        .map(|(x, y)| (cal_inputs(x, temperature), f32::from(y)))
        .collect();
    let mut weights = [0.0_f32; 18];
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
    let mut genres = [1.0_f32; 4];
    let mut kinds = [1.0_f32; 6];
    let mut min = 1.0_f32;
    let mut cells = [[1.0_f32; 6]; 4];
    for &(row, y) in &hold {
        if !y {
            continue;
        }
        let p = likelihood(&cal_inputs(row, temperature), &weights);
        let (g, k) = cal_group(row);
        for slot in [
            genres.get_mut(g),
            kinds.get_mut(k),
            cells.get_mut(g).and_then(|r| r.get_mut(k)),
        ] {
            let item = slot.ok_or("invalid calibration group")?;
            *item = item.min(p);
        }
        min = min.min(p);
    }
    let mut cuts = [[0.0_f32; 6]; 4];
    for ((group, cut_row), genre) in cells.iter().zip(&mut cuts).zip(genres) {
        for ((cell, cut), kind) in group.iter().zip(cut_row).zip(kinds) {
            *cut = cell.min((min * 2.0 + genre + kind) / 4.0).min(0.5);
        }
    }
    let raw = RawCalibration {
        temperature,
        weights,
        cuts,
    };
    let cal = raw.to_calibration()?;
    Ok((cal, raw))
}

/// Verifies Astra's exact P0 constructed counterexample with sealed R4 coefficients:
/// an alphanumeric Business residual with no anchor/refs/evidence/hits, `local_name=false`,
/// peaks `[0.5, 0.5]` scores ≈0.045183; cut 0.0412903 widens (B), cut 0.05 retains exact (A).
pub fn verify_astra_counterexample(r4_coeff_json: &str) -> Result<serde_json::Value> {
    let raw_r4: RawCalibration = serde_json::from_str(r4_coeff_json)?;
    let cal_r4 = raw_r4.to_calibration()?;
    let mut raw_looser = raw_r4.clone();
    raw_looser.cuts[0][0] = 0.05;
    let cal_looser = raw_looser.to_calibration()?;

    let priors = Priors::new()?;
    let residual_text = "проверка отгрузки";
    let ctx = priors.assess(residual_text);
    if ctx.genre != Genre::Business
        || ctx.anchor != Anchor::Absent
        || ctx.refs != 0
        || ctx.evidence != 0
    {
        return Err("unexpected counterexample context".into());
    }
    let obs = Observation {
        ctx,
        peaks: [0.5, 0.5],
        kinds: [None, None],
    };
    let score = raw_r4.score(obs);
    let dec_r4 = decide_guarded_or_precision(residual_text, obs, &[], &cal_r4);
    let dec_looser = decide_guarded_or_precision(residual_text, obs, &[], &cal_looser);
    if dec_r4 == Decision::Safe || dec_looser != Decision::Safe {
        return Err(format!(
            "counterexample failed: score={score}, dec_r4={dec_r4:?}, dec_looser={dec_looser:?}"
        )
        .into());
    }
    Ok(serde_json::json!({
        "residual_score": score,
        "cut_r4": raw_r4.cuts[0][0],
        "decision_r4": format!("{dec_r4:?}"),
        "route_r4_on_exact_clause": "B",
        "cut_looser": raw_looser.cuts[0][0],
        "decision_looser": format!("{dec_looser:?}"),
        "route_looser_on_exact_clause": "A",
        "passed": true,
    }))
}
