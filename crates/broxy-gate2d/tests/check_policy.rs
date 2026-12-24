//! Tests for `broxy-gate2d check-policy` (`shell::defense::check_policy`), enforcing exact
//! Rust `Config` / `Calibration` / `CascadeConfig` / BIO policy / tokenizer / SHA-256 invariants.

use broxy_gate2d::shell::defense::check_policy;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

type TestResult = broxy_gate2d::shell::Result<()>;

const BIO_POLICY: &[u8] = br#"{"format":"bio-v2","classes":["outside","person","address","patient","employee","commercial_secret"],"max_len":512,"threshold":0.5,"margin":0.04}"#;

const MINIMAL_TOKENIZER: &[u8] = br#"{
  "version": "1.0",
  "truncation": null,
  "padding": null,
  "added_tokens": [],
  "normalizer": null,
  "pre_tokenizer": null,
  "post_processor": null,
  "decoder": null,
  "model": {
    "type": "WordLevel",
    "vocab": {"[UNK]": 0, "ok": 1},
    "unk_token": "[UNK]"
  }
}"#;

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

struct Fixture {
    dir: PathBuf,
    runtime: PathBuf,
    model_a: PathBuf,
    model_b: PathBuf,
    weights_a: String,
    weights_b: String,
    tok_hash: String,
}

impl Fixture {
    fn create(tag: &str) -> broxy_gate2d::shell::Result<Self> {
        let dir = std::env::temp_dir().join(format!("broxy-g2-checkpol-{tag}-{}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        let model_a = dir.join("m_small");
        let model_b = dir.join("m_base");
        fs::create_dir_all(&model_a)?;
        fs::create_dir_all(&model_b)?;
        let runtime = dir.join("libonnxruntime.so");
        fs::write(&runtime, b"synthetic-ort-placeholder")?;

        let onnx_a = b"synthetic-small-onnx";
        let onnx_b = b"synthetic-base-onnx";
        for (folder, onnx) in [(&model_a, onnx_a.as_slice()), (&model_b, onnx_b.as_slice())] {
            fs::write(folder.join("model.onnx"), onnx)?;
            fs::write(folder.join("policy.json"), BIO_POLICY)?;
            fs::write(folder.join("tokenizer.json"), MINIMAL_TOKENIZER)?;
        }
        let pol_hash = sha256_hex(BIO_POLICY);
        let tok_hash = sha256_hex(MINIMAL_TOKENIZER);
        Ok(Self {
            dir,
            runtime,
            model_a,
            model_b,
            weights_a: format!("{}:{pol_hash}", sha256_hex(onnx_a)),
            weights_b: format!("{}:{pol_hash}", sha256_hex(onnx_b)),
            tok_hash,
        })
    }

    fn base_cascade_policy(&self) -> Value {
        json!({
            "stage": "cascade",
            "mode": "adaptive",
            "signals": false,
            "reserve": false,
            "runtime": self.runtime,
            "calibration": {
                "temperature": [1.0, 1.0],
                "weights": vec![0.0_f32; 18],
                "cuts": vec![vec![0.25_f32; 6]; 4]
            },
            "cascade": {
                "t_safe_low": 0.002,
                "confidence": 0.95,
                "crc_alpha_upper": 0.0408,
                "crc_expected_risk": 0.0137,
                "cal_positives": 72,
                "cal_clean": 356
            },
            "models": [
                {
                    "folder": self.model_a,
                    "weights": self.weights_a,
                    "tokenizer": self.tok_hash,
                    "safe_below": 0.05
                },
                {
                    "folder": self.model_b,
                    "weights": self.weights_b,
                    "tokenizer": self.tok_hash,
                    "safe_below": 0.05
                }
            ]
        })
    }

    fn write_policy(&self, name: &str, val: &Value) -> broxy_gate2d::shell::Result<PathBuf> {
        let p = self.dir.join(name);
        fs::write(&p, serde_json::to_vec_pretty(val)?)?;
        Ok(p)
    }

    fn cleanup(&self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn check_val(fx: &Fixture, name: &str, val: &Value) -> broxy_gate2d::shell::Result<()> {
    let p = fx.write_policy(name, val)?;
    check_policy(&p)
}

#[test]
fn check_policy_accepts_valid_cascade_and_precision_and_rejects_boundary_drift() -> TestResult {
    let fx = Fixture::create("bounds")?;

    // Valid Cascade & valid Precision pass cleanly without starting any UDS.
    let valid_cascade = fx.base_cascade_policy();
    check_val(&fx, "valid_cascade.json", &valid_cascade)?;

    let mut valid_precision = valid_cascade.clone();
    if let Some(obj) = valid_precision.as_object_mut() {
        obj.insert("stage".into(), json!("precision"));
        obj.remove("cascade");
    }
    check_val(&fx, "valid_precision.json", &valid_precision)?;

    // Audit A4 divergence cases: temperature out of [0.125, 10], |weights| >= 100, cuts > 0.5,
    // crc_expected_risk = 0.001 (< 1/73 at 72 positives), uppercase SHA-256, stage/mode mismatch.
    let mut bad_temp_low = valid_cascade.clone();
    bad_temp_low["calibration"]["temperature"] = json!([0.05, 1.0]);
    assert!(check_val(&fx, "bad_temp_low.json", &bad_temp_low).is_err());

    let mut bad_temp_hi = valid_cascade.clone();
    bad_temp_hi["calibration"]["temperature"] = json!([20.0, 1.0]);
    assert!(check_val(&fx, "bad_temp_hi.json", &bad_temp_hi).is_err());

    let mut bad_weight = valid_cascade.clone();
    bad_weight["calibration"]["weights"][0] = json!(100.0);
    assert!(check_val(&fx, "bad_weight.json", &bad_weight).is_err());

    let mut bad_cut = valid_cascade.clone();
    bad_cut["calibration"]["cuts"][0][0] = json!(0.51);
    assert!(check_val(&fx, "bad_cut.json", &bad_cut).is_err());

    let mut bad_crc = valid_cascade.clone();
    bad_crc["cascade"]["crc_expected_risk"] = json!(0.001);
    assert!(check_val(&fx, "bad_crc.json", &bad_crc).is_err());

    let mut bad_stage_combo = valid_cascade.clone();
    bad_stage_combo["stage"] = json!("context");
    assert!(check_val(&fx, "bad_stage.json", &bad_stage_combo).is_err());

    let mut bad_signals = valid_cascade.clone();
    bad_signals["signals"] = json!(true);
    assert!(check_val(&fx, "bad_signals.json", &bad_signals).is_err());

    let mut upper_sha = valid_cascade.clone();
    upper_sha["models"][0]["tokenizer"] = json!(fx.tok_hash.to_ascii_uppercase());
    assert!(check_val(&fx, "upper_sha.json", &upper_sha).is_err());

    let mut bad_model_sha = valid_cascade.clone();
    bad_model_sha["models"][0]["weights"] = json!(format!("{}:{}", "0".repeat(64), sha256_hex(BIO_POLICY)));
    assert!(check_val(&fx, "bad_model_sha.json", &bad_model_sha).is_err());

    let mut bad_runtime = valid_cascade.clone();
    bad_runtime["runtime"] = json!(Path::new(&fx.dir).join("missing.so"));
    assert!(check_val(&fx, "bad_runtime.json", &bad_runtime).is_err());

    // Empty 0-byte model.onnx / policy.json / tokenizer.json MUST be rejected even with matching SHA-256.
    let empty_sha = sha256_hex(b"");
    for (asset_file, key, val) in [
        ("model.onnx", "weights", format!("{empty_sha}:{}", sha256_hex(BIO_POLICY))),
        ("policy.json", "weights", format!("{}:{empty_sha}", sha256_hex(b"synthetic-small-onnx"))),
        ("tokenizer.json", "tokenizer", empty_sha.clone()),
    ] {
        let orig = fs::read(fx.model_a.join(asset_file))?;
        fs::write(fx.model_a.join(asset_file), b"")?;
        let mut empty_pol = valid_cascade.clone();
        empty_pol["models"][0][key] = json!(val);
        assert!(
            check_val(&fx, &format!("empty_{asset_file}.json"), &empty_pol).is_err(),
            "0-byte {asset_file} must fail check_policy"
        );
        fs::write(fx.model_a.join(asset_file), orig)?;
    }

    fx.cleanup();
    Ok(())
}
