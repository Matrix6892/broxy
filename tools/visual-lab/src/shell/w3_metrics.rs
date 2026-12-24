//! Wave 3 benchmark statistics helpers: 3-way OCR A/B, p50/p95 summaries, JSON formatting, VmHWM RSS.

use super::{
    barcode_io::scan_barcodes,
    live_gate::LiveGateOutcome,
    ort_ocr::{OcrTimings, OnnxOcrEngine, PinnedAsset},
    ort_vision::{OnnxVisionGuard, VisionGuardOutput},
    raster_clean::encode_clean_png,
    w3_extras::char_accuracy,
};
use crate::{
    Failure, Result,
    domain::{
        barcode::{BarcodeVerdict, DecodedBarcode},
        image_buf::RgbImageBuf,
        ocr_post::{OcrDocument, OcrGateConfig, OcrVerdict},
        synth_docs::SynthDocument,
    },
};
use serde_json::{Value, json};
use std::path::Path;

pub const SHA_DET_V5: &str = "a431985659dc921974177a95adcfbb90fd9e51989a5e04d70d0b75f597b6e61d";
pub const SHA_REC_V5_ONNX: &str =
    "b3018ef2b09a0250b6e0c8e871c927098363e5fd4df890cc68e8358eb0aaf1bd";
pub const SHA_REC_V5_YML: &str = "025039bac23eb4a308efcefa4d58eab3af440767815c6ba6938468bf6353ee5a";
pub const SHA_REC_V6_ONNX: &str =
    "2a65cb1e61be839195045783d6d85413374232cbaa7c9713a0c163c0ebf76e53";
pub const SHA_REC_V6_YML: &str = "37370895cba74f07da393c4f099a4f8967bb478b068cf541769ab083aae2b822";
pub const SHA_REC_V6_TINY_ONNX: &str =
    "d771f6c56dcab919552b7e2e86aa502a8aec465d186cb72a47022afd8a829559";
pub const SHA_REC_V6_TINY_YML: &str =
    "eba45b9eb2de5ebd81524208742aa2dd680e70db4d4bb491d94416affad3e444";
pub const SHA_YUNET: &str = "8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4";
pub const SHA_RF_DETR: &str = "7fd89ea06a77dc67c71069e154cf309e29cc07baf66d19b96ea75b57b0837432";

pub fn save_png_if_requested(dir: &Path, name: &str, img: &RgbImageBuf) -> Result<()> {
    let bytes = encode_clean_png(img)?;
    std::fs::write(dir.join(name), bytes).map_err(|_| Failure::Export)
}

/// Removes any pre-existing `{doc_name}-masked.png` before masking/verification runs, so early
/// errors can never leave behind a stale masked output file.
pub fn remove_stale_masked_artifact(dir: &Path, doc_name: &str) -> Result<()> {
    let path = dir.join(format!("{doc_name}-masked.png"));
    if path.exists() {
        std::fs::remove_file(&path).map_err(|_| Failure::Export)?;
    }
    Ok(())
}

/// Writes `{doc_name}-masked.png` ONLY when the page passed OCR, barcode, Gate, and post-mask
/// leak verification; otherwise removes any stale `{doc_name}-masked.png` from `dir`.
pub fn write_masked_artifact(
    dir: &Path,
    doc_name: &str,
    verified: bool,
    masked: Option<&RgbImageBuf>,
) -> Result<()> {
    if !verified {
        return remove_stale_masked_artifact(dir, doc_name);
    }
    let name = format!("{doc_name}-masked.png");
    let img = masked.ok_or(Failure::Export)?;
    save_png_if_requested(dir, &name, img)
}

#[must_use]
pub fn ns_to_ms(ns: u128) -> f64 {
    let us = u32::try_from(ns / 1_000).unwrap_or(u32::MAX);
    f64::from(us) / 1000.0
}

pub fn pinned(path: &Path, sha: &str) -> PinnedAsset {
    PinnedAsset {
        path: path.to_path_buf(),
        expected_sha256: sha.to_owned(),
    }
}

pub fn build_scenario_json(
    scenario: &str,
    ocr_info: (&str, Option<&OcrDocument>, OcrTimings, f32),
    bc_info: (&str, &[DecodedBarcode], u128),
    guard_info: (&VisionGuardOutput, Option<&LiveGateOutcome>),
    tail: (Value, PostMaskLeaks, u128),
) -> Value {
    let (ocr_status, ocr_doc, ocr_time, acc) = ocr_info;
    let (bc_status, barcodes, bc_ns) = bc_info;
    let (vis, gate) = guard_info;
    let (reversible_json, leaks, total_ns) = tail;
    json!({
        "scenario": scenario,
        "ocr": {
            "status": ocr_status,
            "lines": ocr_time.line_count,
            "char_accuracy": acc,
            "median_conf": ocr_doc.map(|d| d.median_conf),
            "min_conf": ocr_doc.map(|d| d.min_line_conf),
            "sharpness": ocr_doc.map(|d| d.sharpness),
            "det_ms": ns_to_ms(ocr_time.det_ns),
            "rec_ms": ns_to_ms(ocr_time.rec_ns),
            "total_ms": ns_to_ms(ocr_time.total_ns),
        },
        "barcodes": {
            "status": bc_status,
            "count": barcodes.len(),
            "kinds": barcodes.iter().map(|b| format!("{:?}", b.kind)).collect::<Vec<_>>(),
            "after_mask_count": leaks.barcodes_after,
            "elapsed_ms": ns_to_ms(bc_ns),
        },
        "visual_pii": {
            "faces": vis.faces.len(),
            "faces_after_mask": leaks.faces_after,
            "rf_detr_hits": vis.stamps_sigs_nn.len(),
            "rf_detr_kinds": vis.stamps_sigs_nn.iter().map(|d| format!("{:?}", d.kind)).collect::<Vec<_>>(),
            "residual_hits": vis.residual_graphics.len(),
            "residual_kinds": vis.residual_graphics.iter().map(|d| format!("{:?}", d.kind)).collect::<Vec<_>>(),
            "yunet_ms": ns_to_ms(vis.yunet_ns),
            "rf_detr_ms": ns_to_ms(vis.rf_detr_ns),
            "residual_ms": ns_to_ms(vis.residual_ns),
        },
        "gate1_gate2": gate.map(|g| json!({
            "blocked_lines": g.blocked_lines,
            "redacted_lines": g.redacted_lines,
            "total_lines": g.total_lines,
            "semantic_tokens": g.semantic_token_count,
            "entity_tags": g.entity_tags,
            "canary_leaks_in_wire": leaks.wire_canaries,
            "canary_leaks_in_masked_ocr": leaks.masked_ocr_canaries,
            "post_verified": leaks.post_verified,
            "verified_clean": leaks.is_verified(),
            "elapsed_ms": ns_to_ms(g.elapsed_ns),
        })),
        "reversible_vault": reversible_json,
        "total_ms": ns_to_ms(total_ns),
    })
}

pub fn record_stage_times(row: &Value, buckets: &mut [(String, Vec<f64>)]) {
    let pairs = [
        ("ocr_det_ms", "/ocr/det_ms"),
        ("ocr_rec_ms", "/ocr/rec_ms"),
        ("ocr_total_ms", "/ocr/total_ms"),
        ("barcodes_ms", "/barcodes/elapsed_ms"),
        ("yunet_ms", "/visual_pii/yunet_ms"),
        ("rf_detr_ms", "/visual_pii/rf_detr_ms"),
        ("residual_ms", "/visual_pii/residual_ms"),
        ("gate1_gate2_ms", "/gate1_gate2/elapsed_ms"),
        ("page_total_ms", "/total_ms"),
    ];
    for (name, ptr) in pairs {
        if let Some(v) = row.pointer(ptr).and_then(Value::as_f64)
            && let Some((_, vec)) = buckets.iter_mut().find(|(k, _)| k == name)
        {
            vec.push(v);
        }
    }
}

pub fn summarize_ms(mut vals: Vec<f64>) -> Value {
    if vals.is_empty() {
        return Value::Null;
    }
    vals.sort_by(f64::total_cmp);
    let n = vals.len();
    let p50 = vals.get(n.div_ceil(2) - 1).copied();
    let p95 = vals.get((n * 95).div_ceil(100) - 1).copied();
    json!({"n": n, "p50_ms": p50, "p95_ms": p95})
}

pub fn run_ocr_ab(
    name: &str,
    engine: &mut OnnxOcrEngine,
    docs: &[&SynthDocument],
) -> Result<Value> {
    let mut accs = Vec::new();
    let mut times_ms = Vec::new();
    let mut det_ms = Vec::new();
    let mut rec_ms = Vec::new();
    let mut per_doc = Vec::new();
    for doc in docs {
        let (verdict, timing) = engine.run_page(&doc.image, OcrGateConfig::default())?;
        let (acc, median_conf, sample_line) = match verdict {
            OcrVerdict::Readable(d) => (
                char_accuracy(&doc.expected_lines.join("\n"), &d.full_text),
                d.median_conf,
                d.lines.first().map(|l| l.text.clone()).unwrap_or_default(),
            ),
            OcrVerdict::FailClosed(_) => (0.0, 0.0, String::new()),
        };
        accs.push(f64::from(acc));
        times_ms.push(ns_to_ms(timing.total_ns));
        det_ms.push(ns_to_ms(timing.det_ns));
        rec_ms.push(ns_to_ms(timing.rec_ns));
        per_doc.push(json!({
            "doc": doc.name,
            "char_accuracy": acc,
            "median_conf": median_conf,
            "lines": timing.line_count,
            "total_ms": ns_to_ms(timing.total_ns),
            "rec_ms": ns_to_ms(timing.rec_ns),
            "first_line_sample": sample_line,
        }));
    }
    let n = f64::from(u32::try_from(accs.len()).unwrap_or(1));
    Ok(json!({
        "model": name,
        "mean_char_accuracy": accs.iter().sum::<f64>() / n,
        "mean_total_ms": times_ms.iter().sum::<f64>() / n,
        "mean_det_ms": det_ms.iter().sum::<f64>() / n,
        "mean_rec_ms": rec_ms.iter().sum::<f64>() / n,
        "docs": per_doc,
    }))
}

pub fn load_rgb_image(path: &Path) -> Result<RgbImageBuf> {
    let bytes = std::fs::read(path).map_err(|_| Failure::Ocr)?;
    let img = image::load_from_memory(&bytes).map_err(|_| Failure::Ocr)?;
    let rgb = img.to_rgb8();
    RgbImageBuf::from_raw(rgb.width(), rgb.height(), rgb.into_raw())
}

pub struct PostMaskLeaks {
    pub faces_after: usize,
    pub barcodes_after: usize,
    pub wire_canaries: usize,
    pub masked_ocr_canaries: usize,
    pub post_verified: bool,
}

impl PostMaskLeaks {
    #[must_use]
    pub const fn zero() -> Self {
        Self {
            faces_after: 0,
            barcodes_after: 0,
            wire_canaries: 0,
            masked_ocr_canaries: 0,
            post_verified: false,
        }
    }

    #[must_use]
    pub const fn is_verified(&self) -> bool {
        self.post_verified
            && self.faces_after == 0
            && self.barcodes_after == 0
            && self.wire_canaries == 0
            && self.masked_ocr_canaries == 0
    }
}

/// Maps a post-mask OCR verdict to `(canary_hits, post_verified)`.
/// Any `FailClosed` verdict is treated as an unverified failure (`false`), never `0 leaks`.
#[must_use]
pub fn evaluate_post_mask_ocr(verdict: &OcrVerdict, canaries: &[String]) -> (usize, bool) {
    match verdict {
        OcrVerdict::Readable(d) => {
            let hits = canaries
                .iter()
                .filter(|c| d.full_text.contains(c.as_str()))
                .count();
            (hits, true)
        }
        OcrVerdict::FailClosed(_) => (0, false),
    }
}

pub fn verify_post_mask_leaks(
    doc: &SynthDocument,
    masked: &RgbImageBuf,
    ocr: &mut OnnxOcrEngine,
    vision: &mut OnnxVisionGuard,
    checks: (bool, bool, bool),
    gate: Option<&LiveGateOutcome>,
) -> Result<PostMaskLeaks> {
    let (check_faces, check_barcodes, check_ocr) = checks;
    let faces_after = if check_faces {
        vision.detect_faces(masked, 0.55)?.len()
    } else {
        0
    };
    let barcodes_after = if check_barcodes {
        match scan_barcodes(masked, &[])? {
            BarcodeVerdict::Clear(list) => list.len(),
            BarcodeVerdict::FailClosedCorruptPattern { suspected_boxes } => suspected_boxes.len(),
        }
    } else {
        0
    };
    let wire_canaries = gate.map_or(0, |g| {
        doc.canaries
            .iter()
            .filter(|c| g.wire_text.contains(c.as_str()))
            .count()
    });
    let (masked_ocr_canaries, post_verified) = if !doc.canaries.is_empty() && check_ocr {
        let open_gate = OcrGateConfig {
            min_median_conf: 0.0,
            min_line_conf: 0.0,
            min_char_conf: 0.0,
            max_low_conf_ratio: 1.0,
            min_sharpness: 0.0,
        };
        let (verdict, _) = ocr.run_page(masked, open_gate)?;
        evaluate_post_mask_ocr(&verdict, &doc.canaries)
    } else {
        (0, true)
    };
    Ok(PostMaskLeaks {
        faces_after,
        barcodes_after,
        wire_canaries,
        masked_ocr_canaries,
        post_verified,
    })
}

pub fn read_vm_hwm_mib() -> Option<f64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kib = rest.split_whitespace().next()?.parse::<u32>().ok()?;
            return Some(f64::from(kib) / 1024.0);
        }
    }
    None
}
