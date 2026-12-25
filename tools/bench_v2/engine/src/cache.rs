//! Model-evidence-only `/dev/shm` cache (Astra P0 compliant: zero raw `Hit.substring`,
//! `#[serde(deny_unknown_fields)]`, per-record + manifest SHA-256 integrity verification,
//! fail-closed on tamper/corruption/extra fields).
use crate::residual_check::SpanOffset;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
pub const CACHE_VERSION: u32 = 3;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelIdentity {
    pub model_sha256: String,
    pub bio_policy_sha256: String,
    pub tokenizer_sha256: String,
    pub runtime_id: String,
    pub max_len: usize,
    pub overlap: usize,
}

impl ModelIdentity {
    fn feed_hash(&self, h: &mut Sha256) {
        h.update(self.model_sha256.as_bytes());
        h.update(b"\0");
        h.update(self.bio_policy_sha256.as_bytes());
        h.update(b"\0");
        h.update(self.tokenizer_sha256.as_bytes());
        h.update(b"\0");
        h.update(self.runtime_id.as_bytes());
        h.update(b"\0");
        h.update(self.max_len.to_le_bytes());
        h.update(self.overlap.to_le_bytes());
    }

    pub fn key_hex(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"BLC3-MODEL\0");
        self.feed_hash(&mut h);
        format!("{:x}", h.finalize())
    }

    pub fn entry_key(&self, norm_view_sha256: &str) -> String {
        let mut h = Sha256::new();
        h.update(b"BLC3-ENTRY\0");
        self.feed_hash(&mut h);
        h.update(b"\0");
        h.update(norm_view_sha256.as_bytes());
        format!("{:x}", h.finalize())
    }
}

/// Raw ONNX model evidence ONLY — zero raw text, zero `Hit.substring`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRecord {
    pub norm_view_sha256: String,
    pub peak_risk: f32,
    pub chunk_risk_logits: Vec<[f32; 2]>,
    pub viterbi_spans: Vec<SpanOffset>,
    pub n_tokens: u32,
    pub infer_us: u32,
    pub integrity_sha256: String,
}

impl EvidenceRecord {
    pub fn compute_integrity(&self, identity: &ModelIdentity) -> String {
        let mut h = Sha256::new();
        h.update(b"BLC3-RECORD-INTEGRITY\0");
        identity.feed_hash(&mut h);
        h.update(b"\0");
        h.update(self.norm_view_sha256.as_bytes());
        h.update(b"\0");
        h.update(self.peak_risk.to_bits().to_le_bytes());
        h.update(u64::try_from(self.chunk_risk_logits.len()).unwrap_or(0).to_le_bytes());
        for pair in &self.chunk_risk_logits {
            h.update(pair[0].to_bits().to_le_bytes());
            h.update(pair[1].to_bits().to_le_bytes());
        }
        h.update(u64::try_from(self.viterbi_spans.len()).unwrap_or(0).to_le_bytes());
        for sp in &self.viterbi_spans {
            h.update(sp.start_byte.to_le_bytes());
            h.update(sp.end_byte.to_le_bytes());
            h.update([sp.kind]);
        }
        h.update(self.n_tokens.to_le_bytes());
        h.update(self.infer_us.to_le_bytes());
        format!("{:x}", h.finalize())
    }

    pub fn verify(&self, identity: &ModelIdentity) -> Result<()> {
        if self.norm_view_sha256.len() != 64 || !self.norm_view_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid norm_view_sha256 digest".into());
        }
        if !self.peak_risk.is_finite() || !(0.0..=1.0).contains(&self.peak_risk) {
            return Err("non-finite or out-of-range peak_risk".into());
        }
        if self.chunk_risk_logits.iter().any(|p| !p[0].is_finite() || !p[1].is_finite()) {
            return Err("non-finite chunk_risk_logits".into());
        }
        if self.viterbi_spans.iter().any(|s| s.start_byte >= s.end_byte || !(1..=5).contains(&s.kind)) {
            return Err("invalid viterbi span bounds or kind".into());
        }
        let expected = self.compute_integrity(identity);
        if self.integrity_sha256 != expected {
            return Err(format!("cache record integrity mismatch for view {}", self.norm_view_sha256).into());
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheDiskFile {
    version: u32,
    identity: ModelIdentity,
    manifest_sha256: String,
    records: HashMap<String, EvidenceRecord>,
}

fn compute_manifest_sha256(identity: &ModelIdentity, records: &HashMap<String, EvidenceRecord>) -> String {
    let mut keys: Vec<&String> = records.keys().collect();
    keys.sort_unstable();
    let mut h = Sha256::new();
    h.update(b"BLC3-MANIFEST\0");
    identity.feed_hash(&mut h);
    h.update(u64::try_from(keys.len()).unwrap_or(0).to_le_bytes());
    for k in keys {
        h.update(b"\0");
        h.update(k.as_bytes());
        h.update(b":");
        if let Some(rec) = records.get(k) {
            h.update(rec.integrity_sha256.as_bytes());
        }
    }
    format!("{:x}", h.finalize())
}

pub struct EvidenceCache {
    pub identity: ModelIdentity,
    path: Option<PathBuf>,
    records: HashMap<String, EvidenceRecord>,
    dirty: bool,
}

impl EvidenceCache {
    pub fn open(cache_dir: Option<&Path>, identity: ModelIdentity) -> Result<Self> {
        let Some(dir) = cache_dir else {
            return Ok(Self { identity, path: None, records: HashMap::new(), dirty: false });
        };
        if !dir.exists() {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        }
        let key = identity.key_hex();
        let prefix = key.get(..24).ok_or("short model key")?;
        let file_path = dir.join(format!("{prefix}.evcache.json"));
        let mut records = HashMap::new();
        if file_path.is_file() {
            let raw = fs::read(&file_path)?;
            let parsed: CacheDiskFile = serde_json::from_slice(&raw)
                .map_err(|e| format!("cache schema rejected (fail-closed): {e}"))?;
            if parsed.version != CACHE_VERSION {
                return Err(format!("cache version mismatch: got {}, expected {CACHE_VERSION}", parsed.version).into());
            }
            if parsed.identity != identity {
                return Err("cache identity mismatch (fail-closed)".into());
            }
            for (k, rec) in &parsed.records {
                let expected_key = identity.entry_key(&rec.norm_view_sha256);
                if k != &expected_key {
                    return Err(format!("cache view-digest key mismatch for {k} (fail-closed)").into());
                }
                rec.verify(&identity)?;
            }
            let expected_manifest = compute_manifest_sha256(&identity, &parsed.records);
            if parsed.manifest_sha256 != expected_manifest {
                return Err("cache manifest integrity mismatch (fail-closed)".into());
            }
            records = parsed.records;
        }
        Ok(Self { identity, path: Some(file_path), records, dirty: false })
    }

    pub fn get(&self, norm_view_sha256: &str) -> Option<&EvidenceRecord> {
        let key = self.identity.entry_key(norm_view_sha256);
        let rec = self.records.get(&key)?;
        if rec.norm_view_sha256 != norm_view_sha256 || rec.verify(&self.identity).is_err() {
            return None;
        }
        Some(rec)
    }

    pub fn insert(&mut self, mut record: EvidenceRecord) {
        record.integrity_sha256 = record.compute_integrity(&self.identity);
        let key = self.identity.entry_key(&record.norm_view_sha256);
        self.records.insert(key, record);
        self.dirty = true;
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn save(&mut self) -> Result<()> {
        if !self.dirty {
            return Ok(());
        }
        let Some(path) = &self.path else {
            return Ok(());
        };
        let manifest_sha256 = compute_manifest_sha256(&self.identity, &self.records);
        let disk = CacheDiskFile {
            version: CACHE_VERSION,
            identity: self.identity.clone(),
            manifest_sha256,
            records: self.records.clone(),
        };
        let bytes = serde_json::to_vec(&disk)?;
        let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
        let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        fs::rename(tmp, path)?;
        self.dirty = false;
        Ok(())
    }
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = buf.get(..n).ok_or("read chunk overflow")?;
        h.update(chunk);
    }
    Ok(format!("{:x}", h.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_identity() -> ModelIdentity {
        ModelIdentity {
            model_sha256: "a".repeat(64),
            bio_policy_sha256: "b".repeat(64),
            tokenizer_sha256: "c".repeat(64),
            runtime_id: "ort-1.32.0".into(),
            max_len: 384,
            overlap: 64,
        }
    }

    fn sample_record(view_hex: &str) -> EvidenceRecord {
        EvidenceRecord {
            norm_view_sha256: view_hex.into(),
            peak_risk: 0.42,
            chunk_risk_logits: vec![[0.5, -0.2]],
            viterbi_spans: vec![SpanOffset { start_byte: 0, end_byte: 6, kind: 1 }],
            n_tokens: 12,
            infer_us: 350,
            integrity_sha256: String::new(),
        }
    }

    fn temp_cache_dir(tag: &str) -> Result<PathBuf> {
        let dir = PathBuf::from(format!("/dev/shm/bench-v2-cache-ut-{tag}-{}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        Ok(dir)
    }

    #[test]
    fn roundtrip_and_tamper_rejection_are_fail_closed() -> Result<()> {
        let dir = temp_cache_dir("tamper")?;
        let id = test_identity();
        let view = sha256_bytes(b"normalized view");
        let mut cache = EvidenceCache::open(Some(&dir), id.clone())?;
        cache.insert(sample_record(&view));
        cache.save()?;

        // 1. Intact reload succeeds.
        let reloaded = EvidenceCache::open(Some(&dir), id.clone())?;
        assert_eq!(reloaded.len(), 1);
        assert!(reloaded.get(&view).is_some());

        let file = dir.join(format!("{}.evcache.json", &id.key_hex()[..24]));
        let orig_json: serde_json::Value = serde_json::from_slice(&fs::read(&file)?)?;
        let ek = id.entry_key(&view);

        // 2. Injecting an extra plaintext field fails closed via deny_unknown_fields.
        let mut extra = orig_json.clone();
        extra["records"][&ek]["substring"] = serde_json::json!("raw-pii-leak");
        fs::write(&file, serde_json::to_vec(&extra)?)?;
        assert!(EvidenceCache::open(Some(&dir), id.clone()).is_err());

        // 3. Altering peak_risk fails closed via per-record integrity_sha256.
        let mut bad_peak = orig_json.clone();
        bad_peak["records"][&ek]["peak_risk"] = serde_json::json!(0.01);
        fs::write(&file, serde_json::to_vec(&bad_peak)?)?;
        assert!(EvidenceCache::open(Some(&dir), id.clone()).is_err());

        // 4. Removing a viterbi span fails closed.
        let mut bad_span = orig_json.clone();
        bad_span["records"][&ek]["viterbi_spans"] = serde_json::json!([]);
        fs::write(&file, serde_json::to_vec(&bad_span)?)?;
        assert!(EvidenceCache::open(Some(&dir), id.clone()).is_err());

        // 5. Swapping entry key / view-digest fails closed.
        let mut bad_key = orig_json.clone();
        let rec_val = bad_key["records"][&ek].clone();
        bad_key["records"] = serde_json::json!({ "0".repeat(64): rec_val });
        fs::write(&file, serde_json::to_vec(&bad_key)?)?;
        assert!(EvidenceCache::open(Some(&dir), id.clone()).is_err());

        // 6. Deleting a record (altering record set without updating manifest) fails closed.
        let mut bad_manifest = orig_json;
        bad_manifest["records"] = serde_json::json!({});
        fs::write(&file, serde_json::to_vec(&bad_manifest)?)?;
        assert!(EvidenceCache::open(Some(&dir), id).is_err());

        fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
