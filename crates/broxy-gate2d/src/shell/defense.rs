//! One owner, sequential inference and one deadline for every stage.
mod arbiter;
use super::{
    Result,
    deadline::Deadline,
    model::{Conflict, Model, Variant},
    uds,
};
use crate::domain::{
    adjudicate::Priors,
    calibration::Calibration,
    cascade::CascadeConfig,
    tag::Policy,
};
use crate::domain::{
    defense::{Mode, compose, cutoff, quasi},
    reverify,
    wire::Hit,
};
use arbiter::Stage;
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Asset {
    folder: PathBuf,
    weights: String,
    tokenizer: String,
    safe_below: Option<f32>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    stage: Stage,
    calibration: Option<Calibration>,
    #[serde(default)]
    cascade: Option<CascadeConfig>,
    #[serde(default)]
    markers: reverify::Markers,
    runtime: PathBuf,
    models: Vec<Asset>,
    mode: Mode,
    signals: bool,
    reserve: bool,
}
struct Member {
    model: Model,
    floor: f32,
}
struct Chain {
    stage: Stage,
    priors: Priors,
    calibration: Option<Calibration>,
    cascade: Option<CascadeConfig>,
    markers: reverify::Markers,
    reason: u8,
    members: Vec<Member>,
    mode: Mode,
    signals: bool,
    reserve: bool,
}

fn validate_config(cfg: &Config) -> Result<Vec<f32>> {
    if !(1..=2).contains(&cfg.models.len()) {
        return Err("one or two classifiers required".into());
    }
    if cfg.stage != Stage::Legacy
        && (cfg.models.len() != 2 || cfg.mode != Mode::Adaptive || cfg.signals || cfg.reserve)
    {
        return Err("invalid arbiter config".into());
    }
    match (&cfg.calibration, &cfg.cascade, cfg.stage) {
        (Some(c), None, Stage::Calibrated | Stage::Guarded | Stage::Precision) => c.validate()?,
        (Some(c), Some(cc), Stage::Cascade) => {
            c.validate()?;
            cc.validate()?;
        }
        (None, None, Stage::Context | Stage::Union | Stage::Legacy) => {}
        (Some(_), Some(_), _)
        | (Some(_), None, _)
        | (None, Some(_), _)
        | (None, None, Stage::Calibrated | Stage::Guarded | Stage::Precision | Stage::Cascade) => {
            return Err("calibration mode mismatch".into());
        }
    }
    let mut floors = Vec::with_capacity(cfg.models.len());
    for item in &cfg.models {
        if !item.weights.contains(':') {
            return Err("verified BIO policy required".into());
        }
        let floor = match item.safe_below {
            Some(x) if (0.0..=1.0).contains(&x) => x.min(0.05),
            None if !cfg.reserve && cfg.mode != Mode::Adaptive => 0.05,
            Some(_) | None => return Err("missing or invalid calibration".into()),
        };
        floors.push(floor);
    }
    Ok(floors)
}

fn verify_sha256_file(path: &Path, expected: &str) -> Result<()> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut non_empty = false;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        non_empty = true;
        if let Some(chunk) = buf.get(..n) {
            hasher.update(chunk);
        }
    }
    if !non_empty {
        return Err("empty asset file".into());
    }
    if format!("{:x}", hasher.finalize()) != expected {
        return Err("asset digest mismatch".into());
    }
    Ok(())
}

/// Validates a `policy.json` file with the exact Rust `Config` loader, calibration/cascade
/// invariants, runtime path check, BIO policy parsing, tokenizer parsing, and SHA-256 digests
/// without binding a UDS socket or allocating an ONNX Runtime session.
pub fn check_policy(path: &Path) -> Result<()> {
    let cfg: Config = serde_json::from_slice(&std::fs::read(path)?)?;
    let _floors = validate_config(&cfg)?;
    let _priors = Priors::new()?;
    let runtime = cfg.runtime.canonicalize()?;
    if !runtime.is_file() {
        return Err("missing runtime library".into());
    }
    for item in &cfg.models {
        let (model_hash, policy_hash) = item
            .weights
            .split_once(':')
            .ok_or("verified BIO policy required")?;
        let policy_bytes = super::model::checked(&item.folder.join("policy.json"), policy_hash)?;
        let _policy = Policy::parse(&policy_bytes)?;
        verify_sha256_file(&item.folder.join("model.onnx"), model_hash)?;
        let vocab = super::model::checked(&item.folder.join("tokenizer.json"), &item.tokenizer)?;
        let _tok = tokenizers::Tokenizer::from_bytes(vocab)?;
    }
    Ok(())
}

impl Chain {
    fn open(cfg: Config) -> Result<Self> {
        let floors = validate_config(&cfg)?;
        let env = ort::init_from(cfg.runtime.canonicalize()?)?.build()?;
        let mut members = Vec::with_capacity(cfg.models.len());
        for (item, floor) in cfg.models.into_iter().zip(floors) {
            let model = Model::open_in(&env, &item.folder, &item.weights, &item.tokenizer)?;
            members.push(Member { model, floor });
        }
        Ok(Self {
            stage: cfg.stage,
            priors: Priors::new()?,
            calibration: cfg.calibration,
            cascade: cfg.cascade,
            markers: cfg.markers,
            reason: b'C',
            members,
            mode: cfg.mode,
            signals: cfg.signals,
            reserve: cfg.reserve,
        })
    }
    fn clear(&mut self, text: &str, budget: &Deadline) -> bool {
        self.reason = b'q';
        if quasi(text) {
            return false;
        }
        for member in &mut self.members {
            self.reason = b'd';
            if budget
                .until
                .saturating_duration_since(std::time::Instant::now())
                < Duration::from_millis(140)
            {
                return false;
            }
            let result = member.model.timed(text, None, Variant::Deployed, budget);
            if !matches!(result,Ok(Some(ref hits)) if hits.is_empty()) {
                self.reason = b'r';
                return false;
            }
            if member.model.peak >= member.floor {
                self.reason = b'f';
                return false;
            }
        }
        true
    }
    fn first(&mut self, text: &str, budget: &Deadline) -> Result<Option<Vec<Hit>>> {
        let mut answers = Vec::new();
        if self.signals && quasi(text) {
            return Ok(None);
        }
        let variant = if self.mode == Mode::Strict {
            Variant::Strict
        } else {
            Variant::Deployed
        };
        for (idx, member) in self.members.iter_mut().enumerate() {
            self.reason = if idx == 0 { b'1' } else { b'2' };
            let Some(hits) = member.model.timed(text, None, variant, budget)? else {
                self.reason = match member.model.conflict {
                    Some(Conflict::Margin) => {
                        if idx == 0 {
                            b'm'
                        } else {
                            b'M'
                        }
                    }
                    Some(Conflict::Unlocated) => {
                        if idx == 0 {
                            b'u'
                        } else {
                            b'U'
                        }
                    }
                    Some(Conflict::Rejected) => {
                        if idx == 0 {
                            b'v'
                        } else {
                            b'V'
                        }
                    }
                    None => self.reason,
                };
                return Ok(None);
            };
            if self.reserve && hits.is_empty() && member.model.peak >= member.floor {
                return Ok(None);
            }
            answers.push(hits);
        }
        budget.check()?;
        self.reason = b'D';
        Ok(compose(text, answers, self.mode, false)?)
    }
    fn predict(&mut self, text: &str, limit: &Deadline) -> Result<(Option<Vec<Hit>>, u8)> {
        if self.stage != Stage::Legacy {
            return self.arbitrate(text, limit);
        }
        self.reason = b'C';
        let Some(hits) = self.first(text, limit)? else {
            return Ok((None, self.reason));
        };
        if hits.is_empty() {
            return Ok((Some(hits), b'S'));
        }
        match self.mode {
            Mode::Adaptive => {
                let (result, promoted) =
                    reverify::with_markers(text, hits, self.markers, |s| self.clear(s, limit))?;
                Ok((Some(result), if promoted > 0 { self.reason } else { b'A' }))
            }
            Mode::Hybrid => {
                let widened = hits.iter().any(|h| {
                    matches!(
                        h.kind,
                        crate::domain::wire::Kind::Employee
                            | crate::domain::wire::Kind::Patient
                            | crate::domain::wire::Kind::CommercialSecret
                    )
                });
                Ok((Some(hits), if widened { b'B' } else { b'A' }))
            }
            Mode::Exact => Ok((Some(hits), b'A')),
            Mode::Strict => Ok((None, b'C')),
        }
    }
}
pub fn serve(path: &Path, socket: &Path, trace: Option<&Path>) -> Result<()> {
    let cfg: Config = serde_json::from_slice(&std::fs::read(path)?)?;
    let mut chain = Chain::open(cfg)?;
    let mut counts = trace.map(std::fs::File::create_new).transpose()?;
    uds::serve_with(socket, |text, limit| {
        let reply = chain.predict(text, limit);
        if let Some(file) = &mut counts {
            file.write_all(&[match &reply {
                Ok((_, code)) => *code,
                Err(e) => match e.to_string().as_str() {
                    "conflicting context classes" => b'T',
                    "split span" | "crossed clauses" | "bad clause" | "partial lock" => b'G',
                    "armored range" | "armored lock violation in gate2 span" => b'L',
                    "ambiguous overlap" | "unverifiable region" => b'X',
                    _ => b'Z',
                },
            }])?;
        }
        reply.map(|(hits, _)| hits)
    })
}
pub fn calibrate(model: &mut Model, path: &Path) -> Result<()> {
    let mut scores = Vec::new();
    let mut controls = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for line in std::fs::read_to_string(path)?.lines() {
        let (label, text) = line.split_once('\t').ok_or("calibration record")?;
        if text.is_empty() || !seen.insert(text.to_lowercase()) {
            return Err("calibration duplicate".into());
        }
        let score = model.risk_score(text)?;
        match label {
            "1" => scores.push(score),
            "0" => controls.push(score),
            _ => return Err("calibration class".into()),
        }
    }
    let positive = scores.len();
    let threshold = cutoff(scores)?.min(0.05);
    let rejected = controls.iter().filter(|p| **p >= threshold).count();
    // serde_json::Value widens f32 before printing. Preserve the exact
    // decimal cap in the manifest and the original f32 when reloaded.
    let threshold = f64::from(threshold).min(0.05);
    println!(
        "{}",
        serde_json::json!({"positive":positive,"controls":controls.len(),"rejected_controls":rejected,"safe_below":threshold})
    );
    Ok(())
}

pub fn fit(path: &Path, data: &Path) -> Result<Calibration> {
    let cfg: Config = serde_json::from_slice(&std::fs::read(path)?)?;
    arbiter::fit(Chain::open(cfg)?, data)
}
