//! Empirical A/B comparison of `PP-OCRv6_small` vs `PP-OCRv6_medium` on Apache-2.0 hard Russian
//! OCR crops (`metrika-labs/ru-ocr-benchmark-hard`, `sample30.json`).

use super::{
    ort_ocr::{OnnxOcrEngine, init_ort_env},
    w3_extras::char_accuracy,
    w3_metrics::{
        SHA_DET_V5, SHA_REC_V6_ONNX, SHA_REC_V6_YML, load_rgb_image, ns_to_ms, pinned,
        read_vm_hwm_mib, summarize_ms,
    },
};
use crate::{Failure, Result};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{path::PathBuf, time::Instant};

/// Pinned SHA-256 of `metrika-labs/PP-OCRv6_medium_rec_cyrillic_onnx` (`ec1ce040...`, Apache-2.0).
pub const SHA_REC_V6_MED_ONNX: &str =
    "7783d40db0a9a09a6c8bdd35bc707132b1308d6ad03e03e5ec174b8c14ca0920";
pub const SHA_REC_V6_MED_YML: &str =
    "a47360afa550306ae66dff3cfba14d703d47c87596a07fc683bf51c577ee9cf8";

pub struct OcrHardAbArgs {
    pub models_dir: PathBuf,
    pub runtime: PathBuf,
    pub sample_dir: PathBuf,
    pub threads: usize,
    pub model_filter: String,
}

#[derive(Deserialize)]
struct CropSample {
    file: String,
    text: String,
}

pub fn parse_args(mut input: impl Iterator<Item = std::ffi::OsString>) -> Result<OcrHardAbArgs> {
    let mut models_dir = None;
    let mut runtime = None;
    let mut sample_dir = None;
    let mut threads = 4_usize;
    let mut model_filter = "both".to_owned();

    while let Some(flag) = input.next() {
        let key = flag.to_str().ok_or(Failure::Usage)?;
        match key {
            "--models-dir" => models_dir = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?)),
            "--runtime" => runtime = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?)),
            "--sample-dir" => sample_dir = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?)),
            "--model" => {
                model_filter = input
                    .next()
                    .ok_or(Failure::Usage)?
                    .to_str()
                    .ok_or(Failure::Usage)?
                    .to_owned();
            }
            "--threads" => {
                let raw = input.next().ok_or(Failure::Usage)?;
                let val = raw
                    .to_str()
                    .ok_or(Failure::Usage)?
                    .parse::<usize>()
                    .map_err(|_| Failure::Usage)?;
                if !(1..=12).contains(&val) {
                    return Err(Failure::Usage);
                }
                threads = val;
            }
            _ => return Err(Failure::Usage),
        }
    }
    Ok(OcrHardAbArgs {
        models_dir: models_dir.ok_or(Failure::Usage)?,
        runtime: runtime.ok_or(Failure::Usage)?,
        sample_dir: sample_dir.ok_or(Failure::Usage)?,
        threads,
        model_filter,
    })
}

pub fn run_ocr_hard_ab(args: &OcrHardAbArgs) -> Result<Value> {
    let manifest_raw =
        std::fs::read_to_string(args.sample_dir.join("sample30.json")).map_err(|_| Failure::Ocr)?;
    let samples: Vec<CropSample> = serde_json::from_str(&manifest_raw).map_err(|_| Failure::Ocr)?;
    if samples.is_empty() {
        return Err(Failure::Ocr);
    }
    let mut loaded = Vec::with_capacity(samples.len());
    for s in &samples {
        let img = load_rgb_image(&args.sample_dir.join(&s.file))?;
        loaded.push((s.file.as_str(), s.text.as_str(), img));
    }

    let env = init_ort_env(&args.runtime)?;
    let m = &args.models_dir;
    let det_asset = pinned(&m.join("ppocrv5_det/inference.onnx"), SHA_DET_V5);
    let small_onnx = pinned(
        &m.join("ppocrv6_small_cyr_rec/inference.onnx"),
        SHA_REC_V6_ONNX,
    );
    let small_yml = pinned(
        &m.join("ppocrv6_small_cyr_rec/inference.yml"),
        SHA_REC_V6_YML,
    );
    let med_onnx = pinned(
        &m.join("ppocrv6_medium_cyr_rec/inference.onnx"),
        SHA_REC_V6_MED_ONNX,
    );
    let med_yml = pinned(
        &m.join("ppocrv6_medium_cyr_rec/inference.yml"),
        SHA_REC_V6_MED_YML,
    );

    let mut out = serde_json::Map::new();
    out.insert("schema".into(), json!("visual-lab-ocr-hard-ab.v1"));
    out.insert("sample_count".into(), json!(loaded.len()));
    out.insert("threads".into(), json!(args.threads));

    if args.model_filter == "small" || args.model_filter == "both" {
        let mut ocr = OnnxOcrEngine::load(
            &env,
            &det_asset,
            &small_onnx,
            &small_yml,
            1600,
            args.threads,
        )?;
        out.insert(
            "ppocrv6_small_cyrillic".into(),
            eval_crops("ppocrv6_small_cyrillic", &mut ocr, &loaded)?,
        );
    }
    if args.model_filter == "medium" || args.model_filter == "both" {
        let mut ocr =
            OnnxOcrEngine::load(&env, &det_asset, &med_onnx, &med_yml, 1600, args.threads)?;
        out.insert(
            "ppocrv6_medium_cyrillic".into(),
            eval_crops("ppocrv6_medium_cyrillic", &mut ocr, &loaded)?,
        );
    }
    out.insert("peak_rss_vmhwm_mib".into(), json!(read_vm_hwm_mib()));
    Ok(Value::Object(out))
}

fn eval_crops(
    model_name: &str,
    ocr: &mut OnnxOcrEngine,
    samples: &[(&str, &str, crate::domain::image_buf::RgbImageBuf)],
) -> Result<Value> {
    let mut accs = Vec::with_capacity(samples.len());
    let mut times_ms = Vec::with_capacity(samples.len());
    let mut exact = 0_usize;
    let mut misses = Vec::new();
    for (file, expected, img) in samples {
        let start = Instant::now();
        let (pred, mean_conf, _) = ocr.recognize_crop(img)?;
        let elapsed = ns_to_ms(start.elapsed().as_nanos());
        let acc = char_accuracy(expected, &pred);
        if pred.trim() == expected.trim() {
            exact = exact.saturating_add(1);
        } else if misses.len() < 8 {
            misses.push(json!({
                "file": file,
                "expected": expected,
                "predicted": pred,
                "char_accuracy": acc,
                "mean_conf": mean_conf,
            }));
        }
        accs.push(f64::from(acc));
        times_ms.push(elapsed);
    }
    let n = f64::from(u32::try_from(samples.len()).unwrap_or(1));
    let mean_acc = accs.iter().sum::<f64>() / n;
    let mean_ms = times_ms.iter().sum::<f64>() / n;
    Ok(json!({
        "model": model_name,
        "crops": samples.len(),
        "exact_match": exact,
        "mean_char_accuracy": mean_acc,
        "mean_rec_ms": mean_ms,
        "latency": summarize_ms(times_ms),
        "sample_mismatches": misses,
        "rss_after_vmhwm_mib": read_vm_hwm_mib(),
    }))
}
