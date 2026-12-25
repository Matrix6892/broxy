//! Phase 2B 11-Form Russian PDF Benchmark (`visual-lab forms-bench ...`):
//! read-only evaluation of `.broxy/public-ru-ood-v2/forms/` in TWO modes:
//! 1. Clean blank forms (11/11): false positives, OCR readability, latency, pixel budgets, RSS.
//! 2. Synthetic filled forms (11/11): fictional FIO + SNILS + passport + short Gate-2 span
//!    through full PDF CDR + post-packaging emitted-PDF re-OCR & pixel-variance verification.

mod eval;
mod overlay;

use super::{
    doc_ori_io::DocOrientationClassifier,
    ort_ocr::{OnnxOcrEngine, init_ort_env},
    ort_vision::OnnxVisionGuard,
    w3_metrics::{
        SHA_DET_V5, SHA_REC_V6_ONNX, SHA_REC_V6_YML, SHA_RF_DETR, SHA_YUNET, pinned,
        read_vm_hwm_mib,
    },
};
use crate::{Failure, Result, domain::ocr_profile::OcrProfile};
use eval::{eval_blank_form, eval_filled_form};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf};

pub struct FormsBenchArgs {
    pub ocr_profile: OcrProfile,
    pub forms_dir: PathBuf,
    pub socket: PathBuf,
    pub models_dir: PathBuf,
    pub doc_ori_model: Option<PathBuf>,
    pub runtime: PathBuf,
    pub threads: usize,
    pub run_rf_detr: bool,
}

#[derive(Deserialize)]
pub(super) struct FormManifestEntry {
    pub doc_id: String,
    pub file: String,
    pub page: u32,
    pub split: String,
    pub sha256: String,
    pub width_pt: f64,
    pub height_pt: f64,
}

pub(super) struct FormsEngines {
    pub ocr: OnnxOcrEngine,
    pub vision: OnnxVisionGuard,
    pub doc_ori: Option<DocOrientationClassifier>,
    pub socket: PathBuf,
    pub ttf_sans: Vec<u8>,
    pub ttf_mask: Vec<u8>,
    pub run_rf_detr: bool,
}

pub fn parse_forms_args(
    mut input: impl Iterator<Item = std::ffi::OsString>,
) -> Result<FormsBenchArgs> {
    let mut forms_dir = None;
    let mut socket = None;
    let mut models_dir = None;
    let mut doc_ori_model = None;
    let mut runtime = None;
    let mut threads = 4_usize;
    let mut run_rf_detr = false;
    let mut profile = None;

    while let Some(flag) = input.next() {
        let key = flag.to_str().ok_or(Failure::Usage)?;
        match key {
            "--forms-dir" => forms_dir = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?)),
            "--socket" => socket = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?)),
            "--models-dir" => models_dir = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?)),
            "--doc-ori-model" => {
                doc_ori_model = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?))
            }
            "--runtime" => runtime = Some(PathBuf::from(input.next().ok_or(Failure::Usage)?)),
            "--threads" => threads = parse_usize(input.next(), 1, 12)?,
            "--with-rf-detr" => run_rf_detr = true,
            "--ocr-profile" if profile.is_none() => {
                let raw = input.next().ok_or(Failure::Usage)?;
                profile = Some(OcrProfile::parse(raw.to_str().ok_or(Failure::Usage)?)?);
            }
            _ => return Err(Failure::Usage),
        }
    }
    Ok(FormsBenchArgs {
        ocr_profile: profile.unwrap_or_default(),
        forms_dir: forms_dir.ok_or(Failure::Usage)?,
        socket: socket.ok_or(Failure::Usage)?,
        models_dir: models_dir.ok_or(Failure::Usage)?,
        doc_ori_model,
        runtime: runtime.ok_or(Failure::Usage)?,
        threads,
        run_rf_detr,
    })
}

fn parse_usize(raw: Option<std::ffi::OsString>, lo: usize, hi: usize) -> Result<usize> {
    let val = raw
        .ok_or(Failure::Usage)?
        .to_str()
        .ok_or(Failure::Usage)?
        .parse::<usize>()
        .map_err(|_| Failure::Usage)?;
    if !(lo..=hi).contains(&val) {
        return Err(Failure::Usage);
    }
    Ok(val)
}

/// Runs the 11-form Russian PDF benchmark (clean blank + synthetic filled) read-only.
pub fn run_forms_bench(args: &FormsBenchArgs) -> Result<Value> {
    let manifest_raw =
        fs::read_to_string(args.forms_dir.join("pages.json")).map_err(|_| Failure::Ocr)?;
    let entries: Vec<FormManifestEntry> =
        serde_json::from_str(&manifest_raw).map_err(|_| Failure::Oracle)?;
    if entries.is_empty() {
        return Err(Failure::Oracle);
    }
    let mut eng = load_forms_engines(args)?;
    let strict = measure(args, &entries, &mut eng, OcrProfile::Strict)?;
    let dense = match args.ocr_profile {
        OcrProfile::Strict => None,
        OcrProfile::DenseForm => Some(measure(args, &entries, &mut eng, OcrProfile::DenseForm)?),
    };
    Ok(json!({
        "schema": "visual-lab-phase2b-forms.v3",
        "ocr_profile": args.ocr_profile.name(),
        "forms_count": entries.len(),
        "threads": args.threads,
        "rf_detr_enabled": args.run_rf_detr,
        "peak_rss_vmhwm_mib": read_vm_hwm_mib(),
        "summary": { "strict": strict.summary, "dense_form": dense.as_ref().map(|d| &d.summary) },
        "strict": strict.rows,
        "dense_form": dense.map(|d| d.rows),
    }))
}

struct Measurement {
    summary: Value,
    rows: Value,
}

fn measure(
    args: &FormsBenchArgs,
    entries: &[FormManifestEntry],
    eng: &mut FormsEngines,
    profile: OcrProfile,
) -> Result<Measurement> {
    let mut blank = Vec::with_capacity(entries.len());
    let mut filled = Vec::with_capacity(entries.len());
    for (idx, entry) in entries.iter().enumerate() {
        let pdf = fs::read(args.forms_dir.join(&entry.file)).map_err(|_| Failure::Ocr)?;
        if format!("{:x}", Sha256::digest(&pdf)) != entry.sha256 {
            return Err(Failure::Oracle);
        }
        let (row, image) = eval_blank_form(profile, entry, &pdf, eng)?;
        blank.push(row);
        filled.push(eval_filled_form(profile, idx, entry, &image, eng)?);
    }
    Ok(Measurement {
        summary: json!({
            "blank_forms": summarize(&blank)?,
            "filled_forms": summarize(&filled)?,
        }),
        rows: json!({ "blank_forms": blank, "filled_forms": filled }),
    })
}

fn summarize(rows: &[Value]) -> Result<Value> {
    let count = |n| u32::try_from(n).map_err(|_| Failure::Oracle);
    let total = count(rows.len())?;
    if total == 0 {
        return Err(Failure::Oracle);
    }
    let read = count(rows.iter().filter(|r| r["status"] == "readable").count())?;
    let verified = count(
        rows.iter()
            .filter(|r| r["emitted_pdf_all_verified"] == true)
            .count(),
    )?;
    let sum = |key: &str| rows.iter().filter_map(|r| r[key].as_u64()).sum::<u64>();
    Ok(json!({
        "total": total,
        "input_readable": read,
        "input_fail_closed": total - read,
        "input_acceptance_rate": f64::from(read) / f64::from(total),
        "emitted_verified": verified,
        "acceptance_rate": f64::from(verified) / f64::from(total),
        "ocr_lines": sum("ocr_lines"),
        "gate_redacted_lines": sum("gate_redacted_lines"),
        "gate_blocked_lines": sum("gate_blocked_lines"),
        "pre_mask_detected": sum("pre_mask_visible_canaries_detected"),
        "pre_mask_expected": sum("pre_mask_visible_canaries_total"),
        "emitted_leaks_detected": sum("emitted_pdf_text_leaks"),
        "emitted_unreadable_pages": sum("emitted_pdf_unreadable_pages"),
    }))
}

fn load_forms_engines(args: &FormsBenchArgs) -> Result<FormsEngines> {
    let env = init_ort_env(&args.runtime)?;
    let m = &args.models_dir;
    let ocr = OnnxOcrEngine::load(
        &env,
        &pinned(&m.join("ppocrv5_det/inference.onnx"), SHA_DET_V5),
        &pinned(
            &m.join("ppocrv6_small_cyr_rec/inference.onnx"),
            SHA_REC_V6_ONNX,
        ),
        &pinned(
            &m.join("ppocrv6_small_cyr_rec/inference.yml"),
            SHA_REC_V6_YML,
        ),
        // Preserve native aspect ratio on wide dense-form lines (avoids CTC timestep starvation).
        2048,
        args.threads,
    )?;
    let rf_asset = pinned(&m.join("rf_detr_stamp/model.onnx"), SHA_RF_DETR);
    let vision = OnnxVisionGuard::load(
        &env,
        &pinned(
            &m.join("yunet/face_detection_yunet_2023mar.onnx"),
            SHA_YUNET,
        ),
        args.run_rf_detr.then_some(&rf_asset),
        args.threads,
    )?;
    let doc_ori = match &args.doc_ori_model {
        Some(path) => Some(DocOrientationClassifier::load(&env, path, args.threads)?),
        None => None,
    };
    let ttf_sans = fs::read("/usr/share/fonts/truetype/LiberationSans-Regular.ttf")
        .map_err(|_| Failure::Oracle)?;
    let ttf_mask = fs::read("/usr/share/fonts/truetype/LiberationMono-Regular.ttf")
        .or_else(|_| fs::read("/usr/share/fonts/truetype/LiberationSans-Bold.ttf"))
        .unwrap_or_else(|_| ttf_sans.clone());
    Ok(FormsEngines {
        ocr,
        vision,
        doc_ori,
        socket: args.socket.clone(),
        ttf_sans,
        ttf_mask,
        run_rf_detr: args.run_rf_detr,
    })
}
