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
use crate::{Failure, Result};
use eval::{eval_blank_form, eval_filled_form};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf};

pub struct FormsBenchArgs {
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
            _ => return Err(Failure::Usage),
        }
    }
    Ok(FormsBenchArgs {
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
    let mut blank_rows = Vec::with_capacity(entries.len());
    let mut filled_rows = Vec::with_capacity(entries.len());
    let mut totals = FormsBenchTotals::default();

    for (idx, entry) in entries.iter().enumerate() {
        let raw_pdf = fs::read(args.forms_dir.join(&entry.file)).map_err(|_| Failure::Ocr)?;
        let actual_sha = format!("{:x}", Sha256::digest(&raw_pdf));
        if actual_sha != entry.sha256 {
            return Err(Failure::Oracle);
        }
        let (blank_row, blank_img) = eval_blank_form(entry, &raw_pdf, &mut eng)?;
        totals.record_blank(&blank_row);
        blank_rows.push(blank_row);

        let filled_row = eval_filled_form(idx, entry, &blank_img, &mut eng)?;
        totals.record_filled(&filled_row);
        filled_rows.push(filled_row);
    }

    Ok(json!({
        "schema": "visual-lab-phase2b-forms.v2",
        "forms_count": entries.len(),
        "threads": args.threads,
        "rf_detr_enabled": args.run_rf_detr,
        "summary": totals.to_json(entries.len(), read_vm_hwm_mib()),
        "blank_forms": blank_rows,
        "filled_forms": filled_rows,
    }))
}

#[derive(Default)]
struct FormsBenchTotals {
    blank_strict_readable: usize,
    blank_strict_fail_closed: usize,
    blank_strict_fp: usize,
    blank_diag_readable: usize,
    blank_diag_ocr_lines: usize,
    blank_diag_fp: usize,
    blank_diag_blocked: usize,
    filled_strict_passed: usize,
    filled_diag_fallback: usize,
    filled_pre_mask_detected: usize,
    filled_pre_mask_expected: usize,
    filled_verified: usize,
    filled_leaks: usize,
    filled_unreadable: usize,
}

impl FormsBenchTotals {
    fn record_blank(&mut self, row: &Value) {
        if row.get("status").and_then(Value::as_str) == Some("readable") {
            self.blank_strict_readable = self.blank_strict_readable.saturating_add(1);
            self.blank_diag_readable = self.blank_diag_readable.saturating_add(1);
            let fp = json_usize(row, "gate_redacted_lines");
            self.blank_strict_fp = self.blank_strict_fp.saturating_add(fp);
            self.blank_diag_fp = self.blank_diag_fp.saturating_add(fp);
            self.blank_diag_blocked = self
                .blank_diag_blocked
                .saturating_add(json_usize(row, "gate_blocked_lines"));
            self.blank_diag_ocr_lines = self
                .blank_diag_ocr_lines
                .saturating_add(json_usize(row, "ocr_lines"));
        } else {
            self.blank_strict_fail_closed = self.blank_strict_fail_closed.saturating_add(1);
            let diag_lines = json_usize(row, "diag_open_ocr_lines");
            if diag_lines > 0 {
                self.blank_diag_readable = self.blank_diag_readable.saturating_add(1);
            }
            self.blank_diag_ocr_lines = self.blank_diag_ocr_lines.saturating_add(diag_lines);
            self.blank_diag_fp = self
                .blank_diag_fp
                .saturating_add(json_usize(row, "diag_gate_redacted_lines"));
            self.blank_diag_blocked = self
                .blank_diag_blocked
                .saturating_add(json_usize(row, "diag_gate_blocked_lines"));
        }
    }

    fn record_filled(&mut self, row: &Value) {
        if row.get("strict_gate_passed").and_then(Value::as_bool) == Some(true) {
            self.filled_strict_passed = self.filled_strict_passed.saturating_add(1);
        } else {
            self.filled_diag_fallback = self.filled_diag_fallback.saturating_add(1);
        }
        self.filled_pre_mask_detected = self
            .filled_pre_mask_detected
            .saturating_add(json_usize(row, "pre_mask_visible_canaries_detected"));
        self.filled_pre_mask_expected = self
            .filled_pre_mask_expected
            .saturating_add(json_usize(row, "pre_mask_visible_canaries_total"));
        if row.get("emitted_pdf_all_verified").and_then(Value::as_bool) == Some(true) {
            self.filled_verified = self.filled_verified.saturating_add(1);
        }
        if let Some(leaks) = row.get("emitted_pdf_text_leaks").and_then(Value::as_u64) {
            self.filled_leaks = self
                .filled_leaks
                .saturating_add(usize::try_from(leaks).unwrap_or(1));
        } else {
            self.filled_unreadable = self.filled_unreadable.saturating_add(1);
        }
    }

    fn to_json(&self, forms_total: usize, peak_rss: Option<f64>) -> Value {
        json!({
            "blank_forms_total": forms_total,
            "blank_forms_strict_readable": self.blank_strict_readable,
            "blank_forms_strict_fail_closed": self.blank_strict_fail_closed,
            "blank_forms_strict_gate_fp_total": self.blank_strict_fp,
            "blank_forms_diag_readable": self.blank_diag_readable,
            "blank_forms_diag_ocr_lines_total": self.blank_diag_ocr_lines,
            "blank_forms_diag_gate_fp_total": self.blank_diag_fp,
            "blank_forms_diag_gate_blocked_total": self.blank_diag_blocked,
            "filled_forms_total": forms_total,
            "filled_forms_strict_gate_passed": self.filled_strict_passed,
            "filled_forms_diag_fallback_used": self.filled_diag_fallback,
            "filled_forms_pre_mask_detected_total": self.filled_pre_mask_detected,
            "filled_forms_pre_mask_expected_total": self.filled_pre_mask_expected,
            "filled_forms_emitted_verified": self.filled_verified,
            "filled_forms_emitted_leaks_total": self.filled_leaks,
            "filled_forms_unreadable": self.filled_unreadable,
            "peak_rss_vmhwm_mib": peak_rss,
        })
    }
}

fn json_usize(row: &Value, key: &str) -> usize {
    usize::try_from(row.get(key).and_then(Value::as_u64).unwrap_or(0)).unwrap_or(0)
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
        640,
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
