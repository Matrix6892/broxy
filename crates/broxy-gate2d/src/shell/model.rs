use super::{Result, deadline::Deadline};
use crate::domain::{
    tag::{Policy, tag},
    wire::Hit,
};
use ort::{session::Session, value::Tensor};
use sha2::{Digest, Sha256};
use std::path::Path;
use tokenizers::Tokenizer;
#[derive(Clone, Copy)]
pub(crate) enum Conflict {
    Margin,
    Unlocated,
    Rejected,
}
#[derive(Clone, Copy, serde::Serialize)]
pub enum Variant {
    Deployed,
    Bio,
    Fixed(f32),
    Conformal,
    Raw,
    Strict,
    Union,
    Structured,
}
pub struct Model {
    pub(crate) conflict: Option<Conflict>,
    session: Session,
    tokenizer: Tokenizer,
    policy: Option<Policy>,
    pub(crate) peak: f32,
    variant: Variant,
}
pub(super) fn checked(path: &Path, expected: &str) -> Result<Vec<u8>> {
    let bytes = std::fs::read(path)?;
    if bytes.is_empty() {
        return Err("empty asset file".into());
    }
    if format!("{:x}", Sha256::digest(&bytes)) != expected {
        return Err("asset digest mismatch".into());
    }
    Ok(bytes)
}
impl Model {
    pub fn open(
        runtime: &Path,
        folder: &Path,
        model_hash: &str,
        tokenizer_hash: &str,
    ) -> Result<Self> {
        let env = ort::init_from(runtime.canonicalize()?)?.build()?;
        Self::open_in(&env, folder, model_hash, tokenizer_hash)
    }
    pub fn open_in(
        env: &ort::environment::Environment,
        folder: &Path,
        model_hash: &str,
        tokenizer_hash: &str,
    ) -> Result<Self> {
        let (model_hash, policy) = match model_hash.split_once(':') {
            Some((hash, expected)) => {
                let bytes = checked(&folder.join("policy.json"), expected)?;
                (hash, Some(Policy::parse(&bytes)?))
            }
            None => (model_hash, None),
        };
        let weights = checked(&folder.join("model.onnx"), model_hash)?;
        let vocab = checked(&folder.join("tokenizer.json"), tokenizer_hash)?;
        let mut tokenizer = Tokenizer::from_bytes(vocab)?;
        tokenizer.with_truncation(None)?.with_padding(None);
        let mut builder = Session::builder(env)?
            .with_intra_op_spinning(false)
            .map_err(|e| e.to_string())?
            .with_intra_threads(4)
            .map_err(|e| e.to_string())?
            .with_inter_threads(1)
            .map_err(|e| e.to_string())?;
        let session = builder.commit_from_memory(&weights)?;
        Ok(Self {
            conflict: None,
            peak: 0.,
            variant: Variant::Deployed,
            session,
            tokenizer,
            policy,
        })
    }
    pub fn variant(&self) -> Variant {
        self.variant
    }
    pub const fn peak(&self) -> f32 {
        self.peak
    }
    pub fn select(&mut self, variant: Variant) {
        self.variant = variant;
    }
    pub fn predict(&mut self, text: &str, escalation: Option<&Path>) -> Result<Option<Vec<Hit>>> {
        self.predict_variant(text, escalation, self.variant)
    }
    pub(crate) fn risk_score(&mut self, text: &str) -> Result<f32> {
        // Calibration consumes only risk logits. An ambiguous BIO class can
        // veto deployment, but must never remove a difficult calibration row.
        let limit = Deadline::new(std::time::Instant::now())?;
        let locked = broxy_proxy::domain::gate2_proto::armored_ranges(text);
        let view = broxy_ru_pii::domain::orthography::normalize(text, &locked)?;
        self.peak = 0.;
        self.encoded(view.text(), Variant::Bio, &limit)?
            .ok_or("missing risk output")?;
        Ok(self.peak)
    }
    pub fn predict_variant(
        &mut self,
        text: &str,
        escalation: Option<&Path>,
        variant: Variant,
    ) -> Result<Option<Vec<Hit>>> {
        let budget = Deadline::new(std::time::Instant::now())?;
        self.timed(text, escalation, variant, &budget)
    }
    pub fn timed(
        &mut self,
        text: &str,
        escalation: Option<&Path>,
        variant: Variant,
        limit: &Deadline,
    ) -> Result<Option<Vec<Hit>>> {
        self.peak = 0.;
        self.conflict = None;
        limit.check()?;
        let start = std::time::Instant::now();
        if text.len() > 65536 {
            return Err("oversized frame".into());
        }
        if self.policy.is_none() || matches!(variant, Variant::Raw) {
            return self.encoded(text, variant, limit);
        }
        let locked = broxy_proxy::domain::gate2_proto::armored_ranges(text);
        let view = broxy_ru_pii::domain::orthography::normalize(text, &locked)?;
        match self.encoded(view.text(), variant, limit)? {
            Some(hits) if matches!(variant, Variant::Union | Variant::Structured) => {
                use crate::domain::window::{prefer, project_with};
                Ok(Some(project_with(text, &view, hits, prefer)?))
            }
            Some(hits) => Ok(Some(crate::domain::window::project(text, &view, hits)?)),
            None => match escalation {
                Some(socket) if start.elapsed().as_millis() < 250 => {
                    Ok(super::eval::escalate(socket, text).ok())
                }
                Some(_) | None => Ok(None),
            },
        }
    }
    fn encoded(
        &mut self,
        text: &str,
        variant: Variant,
        limit: &Deadline,
    ) -> Result<Option<Vec<Hit>>> {
        let enc = self.tokenizer.encode(text, true)?;
        let ids = enc.get_ids();
        let offsets = crate::domain::tag::content_offsets(enc.get_tokens(), enc.get_offsets())?;
        let capacity = self.policy.as_ref().map_or(192, Policy::max_len);
        if self.policy.is_none() && ids.len() > capacity {
            return Err("legacy context exceeded".into());
        }
        let chunks = crate::domain::window::chunks(ids.len(), capacity, 96)?;
        let mut hits = Vec::new();
        let begin = i64::from(*ids.first().ok_or("no BOS")?);
        let end = i64::from(*ids.last().ok_or("no EOS")?);
        for range in chunks {
            limit.check()?;
            let mut input = Vec::with_capacity(range.len() + 2);
            input.push(begin);
            input.extend(
                ids.get(range.clone())
                    .ok_or("token window")?
                    .iter()
                    .copied()
                    .map(i64::from),
            );
            input.push(end);
            let mut pos = Vec::with_capacity(input.len());
            pos.push((0, 0));
            pos.extend_from_slice(offsets.get(range).ok_or("offset window")?);
            pos.push((0, 0));
            let Some(out) = self.forward(text, input, &pos, variant, limit)? else {
                return Ok(None);
            };
            if matches!(variant, Variant::Strict) && !out.is_empty() {
                return Ok(None);
            }
            hits.extend(out);
        }
        Ok(Some(hits))
    }
    fn forward(
        &mut self,
        text: &str,
        ids: Vec<i64>,
        pos: &[(usize, usize)],
        variant: Variant,
        limit: &Deadline,
    ) -> Result<Option<Vec<Hit>>> {
        let length = i64::try_from(ids.len())?;
        let tensor = Tensor::from_array(([1, length], ids))?;
        limit.check()?;
        let outputs = self
            .session
            .run_with_options(ort::inputs![tensor], &limit.options)?;
        limit.check()?;
        let (shape, scores) = outputs
            .get("logits")
            .ok_or("missing logits")?
            .try_extract_tensor::<f32>()?;
        if let Some(policy) = &self.policy {
            let (risk_shape, risk) = outputs
                .get("risk")
                .ok_or("missing risk")?
                .try_extract_tensor::<f32>()?;
            if **shape != [1, length, 11] || **risk_shape != [1, 2] {
                return Err("invalid classifier output".into());
            }
            let [clean, positive] = risk else {
                return Err("risk width".into());
            };
            if !positive.is_finite() || !clean.is_finite() {
                return Err("bad risk".into());
            }
            self.peak = self.peak.max(1. / (1. + (clean - positive).exp()));
            let decoded = match variant {
                Variant::Deployed | Variant::Raw | Variant::Strict => {
                    policy.decode(text, pos, scores, risk)
                }
                Variant::Conformal => policy.calibrated(text, pos, scores, risk),
                Variant::Structured => {
                    let path = crate::domain::adjudicate::viterbi(scores, pos)?;
                    crate::domain::tag::regions(text, pos, &path)
                }
                Variant::Union | Variant::Bio => crate::domain::tag::regions(text, pos, scores),
                Variant::Fixed(t) => policy.at(t)?.decode(text, pos, scores, risk),
            };
            return match decoded {
                Ok(hits) => Ok(Some(hits)),
                Err("risk margin") => {
                    self.conflict = Some(Conflict::Margin);
                    Ok(None)
                }
                Err("risk without span") => {
                    self.conflict = Some(Conflict::Unlocated);
                    Ok(None)
                }
                Err("span without risk") => {
                    self.conflict = Some(Conflict::Rejected);
                    Ok(None)
                }
                Err("uncertain risk") => Ok(None),
                Err(error) => Err(error.into()),
            };
        }
        if !matches!(variant, Variant::Deployed) || **shape != [1, length, 6] {
            return Err("invalid output shape".into());
        }
        Ok(Some(tag(text, pos, scores)?))
    }
}

pub fn preflight(tokenizer: &Path, dataset: &Path, limit: usize) -> Result<()> {
    if !(512..=4096).contains(&limit) {
        return Err("invalid context".into());
    }
    use crate::domain::corpus::{decode, validate};
    let mut tokenizer = Tokenizer::from_file(tokenizer)?;
    tokenizer.with_truncation(None)?.with_padding(None);
    let mut max_len = 0;
    let mut count = 0usize;
    for line in std::fs::read_to_string(dataset)?.lines() {
        let case = decode(line)?;
        validate(&case).map_err(|e| format!("{}: {e}", case.id))?;
        let enc = tokenizer.encode(case.text.as_str(), true)?;
        let offsets = crate::domain::tag::content_offsets(enc.get_tokens(), enc.get_offsets())?;
        let empty = vec![0_f32; enc.len() * 11];
        crate::domain::tag::regions(&case.text, &offsets, &empty)
            .map_err(|e| format!("{}: {e}", case.id))?;
        max_len = max_len.max(enc.len());
        if enc.len() > limit {
            return Err("too many tokens".into());
        }
        let mut owners = std::collections::BTreeMap::new();
        for hit in &case.gold_spans {
            for (start, value) in case.text.match_indices(&hit.substring) {
                let end = start + value.len();
                let mut covered = std::collections::BTreeSet::new();
                for &(a, b) in &offsets {
                    if a >= end || b <= start {
                        continue;
                    }
                    let before = case
                        .text
                        .get(a..start.min(b))
                        .is_some_and(|s| s.chars().any(char::is_alphanumeric));
                    let after = case
                        .text
                        .get(end.max(a)..b)
                        .is_some_and(|s| s.chars().any(char::is_alphanumeric));
                    if before || after {
                        return Err(format!("label crosses token {}", case.id).into());
                    }
                    let part = case
                        .text
                        .get(a.max(start)..b.min(end))
                        .ok_or("invalid token offsets")?;
                    for (i, c) in part.char_indices().filter(|(_, c)| !c.is_whitespace()) {
                        covered.insert((a.max(start) + i, c));
                        if owners
                            .insert((a, b), start)
                            .is_some_and(|previous| previous != start)
                        {
                            return Err(format!("token spans two labels {}", case.id).into());
                        }
                    }
                }
                if covered.is_empty()
                    || value
                        .char_indices()
                        .any(|(i, c)| !c.is_whitespace() && !covered.contains(&(start + i, c)))
                {
                    return Err(format!("unrepresentable span {}", case.id).into());
                }
            }
        }
        count += 1;
    }
    if count == 0 {
        return Err("no examples".into());
    }
    println!("validated {count} cases, longest {max_len} tokens");
    Ok(())
}
