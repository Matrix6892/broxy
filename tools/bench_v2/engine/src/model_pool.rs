//! Configurable N-worker (`intra_threads=1`) parallel ONNX evidence extractor & lazy miss-filler.
use crate::{
    cache::{EvidenceCache, EvidenceRecord, ModelIdentity, Result, sha256_bytes, sha256_file},
    residual_check::{SpanOffset, regions_offsets},
};
use broxy_gate2d::domain::{
    adjudicate::viterbi,
    tag::{Policy, content_offsets},
    window::chunks,
};
use ort::{environment::Environment, session::Session, value::Tensor};
use std::{
    cmp::Reverse,
    collections::BTreeMap,
    fs,
    path::Path,
    sync::Arc,
    time::Instant,
};
use tokenizers::Tokenizer;

#[derive(Clone)]
pub struct ModelAssets {
    pub weights: Arc<Vec<u8>>,
    pub vocab: Arc<Vec<u8>>,
    pub max_len: usize,
    pub overlap: usize,
    pub identity: ModelIdentity,
}

impl ModelAssets {
    pub fn load(folder: &Path, runtime_id: &str) -> Result<Self> {
        let weights = fs::read(folder.join("model.onnx"))?;
        let policy_bytes = fs::read(folder.join("policy.json"))?;
        let vocab = fs::read(folder.join("tokenizer.json"))?;
        let policy = Policy::parse(&policy_bytes)?;
        let identity = ModelIdentity {
            model_sha256: sha256_bytes(&weights),
            bio_policy_sha256: sha256_bytes(&policy_bytes),
            tokenizer_sha256: sha256_bytes(&vocab),
            runtime_id: runtime_id.to_owned(),
            max_len: policy.max_len(),
            overlap: 96,
        };
        Ok(Self {
            weights: Arc::new(weights),
            vocab: Arc::new(vocab),
            max_len: policy.max_len(),
            overlap: 96,
            identity,
        })
    }
}

pub fn load_ort_env(runtime_path: &Path) -> Result<(Arc<Environment>, String)> {
    let canon = runtime_path.canonicalize()?;
    let runtime_sha = sha256_file(&canon)?;
    let env = ort::init_from(&canon)?.build()?;
    Ok((Arc::new(env), format!("ort-sha256:{runtime_sha}")))
}

pub struct OnnxWorker {
    session: Session,
    tokenizer: Tokenizer,
    max_len: usize,
    overlap: usize,
}

impl OnnxWorker {
    pub fn open(env: &Environment, assets: &ModelAssets, intra_threads: usize) -> Result<Self> {
        let mut tokenizer = Tokenizer::from_bytes(assets.vocab.as_slice())?;
        tokenizer.with_truncation(None)?.with_padding(None);
        let mut builder = Session::builder(env)?
            .with_intra_op_spinning(false)
            .map_err(|e| e.to_string())?
            .with_intra_threads(intra_threads.max(1))
            .map_err(|e| e.to_string())?
            .with_inter_threads(1)
            .map_err(|e| e.to_string())?;
        let session = builder.commit_from_memory(&assets.weights)?;
        Ok(Self {
            session,
            tokenizer,
            max_len: assets.max_len,
            overlap: assets.overlap,
        })
    }

    pub fn extract_norm_view(&mut self, norm_text: &str) -> Result<EvidenceRecord> {
        let started = Instant::now();
        let norm_sha = sha256_bytes(norm_text.as_bytes());
        let enc = self.tokenizer.encode(norm_text, true)?;
        let ids = enc.get_ids();
        let offsets = content_offsets(enc.get_tokens(), enc.get_offsets())?;
        let window_ranges = chunks(ids.len(), self.max_len, self.overlap)?;
        let begin = i64::from(*ids.first().ok_or("no BOS")?);
        let end = i64::from(*ids.last().ok_or("no EOS")?);

        let mut peak_risk = 0.0_f32;
        let mut chunk_risk_logits = Vec::with_capacity(window_ranges.len());
        let mut viterbi_spans: Vec<SpanOffset> = Vec::new();

        for range in window_ranges {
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

            let length = i64::try_from(input.len())?;
            let tensor = Tensor::from_array(([1, length], input))?;
            let outputs = self.session.run(ort::inputs![tensor])?;
            let (shape, scores) = outputs
                .get("logits")
                .ok_or("missing logits")?
                .try_extract_tensor::<f32>()?;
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
            let p = 1.0_f32 / (1.0_f32 + (clean - positive).exp());
            peak_risk = peak_risk.max(p);
            chunk_risk_logits.push([*clean, *positive]);

            let path = viterbi(scores, &pos)?;
            let spans = regions_offsets(norm_text, &pos, &path)?;
            viterbi_spans.extend(spans);
        }

        let infer_us = u32::try_from(started.elapsed().as_micros()).unwrap_or(u32::MAX);
        let n_tokens = u32::try_from(ids.len()).unwrap_or(u32::MAX);
        Ok(EvidenceRecord {
            norm_view_sha256: norm_sha,
            peak_risk,
            chunk_risk_logits,
            viterbi_spans,
            n_tokens,
            infer_us,
            integrity_sha256: String::new(),
        })
    }
}

#[derive(Default, Clone, Debug, serde::Serialize)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub onnx_us: u64,
}

pub fn prefill_parallel(
    env: &Arc<Environment>,
    assets: &ModelAssets,
    cache: &mut EvidenceCache,
    norm_views: &[String],
    workers: usize,
) -> Result<CacheStats> {
    let mut stats = CacheStats::default();
    let mut missing: BTreeMap<String, String> = BTreeMap::new();
    for view in norm_views {
        let sha = sha256_bytes(view.as_bytes());
        if cache.get(&sha).is_some() {
            stats.hits += 1;
        } else {
            missing.entry(sha).or_insert_with(|| view.clone());
        }
    }
    if missing.is_empty() {
        return Ok(stats);
    }

    let mut work_items: Vec<String> = missing.into_values().collect();
    work_items.sort_by_key(|a| Reverse(a.len()));
    let n_workers = workers.clamp(1, 6).min(work_items.len());
    let intra = if n_workers == 1 { 4 } else { 1 };

    let mut buckets: Vec<Vec<String>> = (0..n_workers).map(|_| Vec::new()).collect();
    for (idx, item) in work_items.into_iter().enumerate() {
        let round = idx / n_workers;
        let offset = idx % n_workers;
        let slot = if round.is_multiple_of(2) {
            offset
        } else {
            n_workers - 1 - offset
        };
        let bucket = buckets.get_mut(slot).ok_or("worker bucket index")?;
        bucket.push(item);
    }

    let started = Instant::now();
    let joined: Vec<Result<Vec<EvidenceRecord>>> = std::thread::scope(|s| {
        let handles: Vec<_> = buckets
            .into_iter()
            .map(|bucket| {
                let env_ref = Arc::clone(env);
                s.spawn(move || -> Result<Vec<EvidenceRecord>> {
                    let mut worker = OnnxWorker::open(&env_ref, assets, intra)?;
                    let mut out = Vec::with_capacity(bucket.len());
                    for view in bucket {
                        out.push(worker.extract_norm_view(&view)?);
                    }
                    Ok(out)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().map_err(|_| "onnx worker panicked".into()).and_then(|r| r))
            .collect()
    });

    for part in joined {
        for rec in part? {
            stats.misses += 1;
            cache.insert(rec);
        }
    }
    stats.onnx_us += u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    Ok(stats)
}
