//! Pure Sans-I/O preprocessing & decoding for `PP-LCNet_x1_0_doc_ori` (0°/90°/180°/270°).

use super::{
    image_buf::{Rect, RgbImageBuf},
    num::{f32_round_clamped, u32_to_f32},
};
use crate::{Failure, Result};

/// Pinned SHA-256 of official `PaddlePaddle/PP-LCNet_x1_0_doc_ori_onnx` (`inference.onnx`, Apache-2.0).
pub const SHA_DOC_ORI_ONNX: &str =
    "af9a0a4f317ff0709ce752067807f819cb15d883f8ecad89f28df1c6ee2d9c92";

/// Default confidence threshold above which single-pass orientation correction is trusted directly.
pub const DEFAULT_DOC_ORI_CONF_THRESH: f32 = 0.85;

const RESIZE_SHORT: u32 = 256;
const CROP_SIZE: u32 = 224;
const MEAN: [f32; 3] = [0.485, 0.456, 0.406];
const STD: [f32; 3] = [0.229, 0.224, 0.225];

/// Predicted document orientation from `PP-LCNet_x1_0_doc_ori`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DocOrientationPrediction {
    /// Predicted clockwise angle (`0`, `90`, `180`, `270`) of the input page.
    pub detected_cw_deg: u16,
    /// Clockwise quarter-turns (`0..4`) required to restore the page upright (`0°`).
    pub fix_cw_turns: u8,
    /// Confidence probability in `[0.0, 1.0]` for the winning orientation class.
    pub confidence: f32,
    /// Normalized class probabilities `[p_0, p_90, p_180, p_270]`.
    pub probs: [f32; 4],
}

/// Prepares NCHW `[1, 3, 224, 224]` BGR tensor matching `PP-LCNet_x1_0_doc_ori` `inference.yml`:
/// `ResizeImage(resize_short=256)` -> center `CropImage(size=224)` -> `NormalizeImage` (ImageNet).
pub fn doc_ori_preprocess_bgr(img: &RgbImageBuf) -> Result<Vec<f32>> {
    let short_side = img.width.min(img.height);
    if short_side == 0 {
        return Err(Failure::Ocr);
    }
    let scale = u32_to_f32(RESIZE_SHORT) / u32_to_f32(short_side);
    let dst_w = f32_round_clamped(u32_to_f32(img.width) * scale, 4096).max(CROP_SIZE);
    let dst_h = f32_round_clamped(u32_to_f32(img.height) * scale, 4096).max(CROP_SIZE);
    let resized = img.resize_bilinear(dst_w, dst_h)?;
    let x0 = dst_w.saturating_sub(CROP_SIZE) / 2;
    let y0 = dst_h.saturating_sub(CROP_SIZE) / 2;
    let crop = resized.crop(Rect::new(x0, y0, CROP_SIZE, CROP_SIZE)?)?;

    let hw = usize::try_from(CROP_SIZE * CROP_SIZE).map_err(|_| Failure::Ocr)?;
    let mut tensor = vec![0.0_f32; hw * 3];
    for (idx, [r_u8, g_u8, b_u8]) in crop.data.as_chunks::<3>().0.iter().enumerate() {
        let b = f32::from(*b_u8) / 255.0;
        let g = f32::from(*g_u8) / 255.0;
        let r = f32::from(*r_u8) / 255.0;
        if let Some(slot) = tensor.get_mut(idx) {
            *slot = (b - MEAN[0]) / STD[0];
        }
        if let Some(slot) = tensor.get_mut(hw + idx) {
            *slot = (g - MEAN[1]) / STD[1];
        }
        if let Some(slot) = tensor.get_mut(2 * hw + idx) {
            *slot = (r - MEAN[2]) / STD[2];
        }
    }
    Ok(tensor)
}

/// Decodes `[1, 4]` (or `[4]`) orientation probabilities/logits into a [`DocOrientationPrediction`].
pub fn decode_doc_ori_output(shape: &[i64], values: &[f32]) -> Result<DocOrientationPrediction> {
    let valid_shape = matches!(shape, [1, 4] | [4]);
    if !valid_shape || values.len() != 4 || !values.iter().all(|v| v.is_finite()) {
        return Err(Failure::Ocr);
    }
    let raw = [
        values.first().copied().unwrap_or(0.0),
        values.get(1).copied().unwrap_or(0.0),
        values.get(2).copied().unwrap_or(0.0),
        values.get(3).copied().unwrap_or(0.0),
    ];
    let probs = normalize_probs(raw);
    let mut best_idx = 0_usize;
    let mut best_p = -1.0_f32;
    for (i, &p) in probs.iter().enumerate() {
        if p > best_p {
            best_p = p;
            best_idx = i;
        }
    }
    let (detected_cw_deg, fix_cw_turns) = match best_idx {
        0 => (0, 0),
        1 => (90, 3),
        2 => (180, 2),
        _ => (270, 1),
    };
    Ok(DocOrientationPrediction {
        detected_cw_deg,
        fix_cw_turns,
        confidence: best_p.clamp(0.0, 1.0),
        probs,
    })
}

/// Returns ordered clockwise quarter-turns to probe and whether fast single-pass mode applies.
/// When `pred.confidence >= threshold`, only the single predicted orientation is probed; otherwise
/// all 4 orientations are probed in descending probability order (preserving fail-closed guarantees).
#[must_use]
pub fn plan_orientation_turns(
    pred: Option<DocOrientationPrediction>,
    threshold: f32,
) -> (Vec<u8>, bool) {
    let Some(p) = pred else {
        return (vec![0, 1, 2, 3], false);
    };
    if p.confidence >= threshold {
        return (vec![p.fix_cw_turns], true);
    }
    let mut ranked: [(u8, f32); 4] = [
        (0, p.probs[0]),
        (3, p.probs[1]),
        (2, p.probs[2]),
        (1, p.probs[3]),
    ];
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1));
    let turns = ranked.into_iter().map(|(t, _)| t).collect();
    (turns, false)
}

fn normalize_probs(raw: [f32; 4]) -> [f32; 4] {
    let sum: f32 = raw.iter().sum();
    let all_nonneg = raw.iter().all(|v| *v >= -1e-4);
    if all_nonneg && (0.95..=1.05).contains(&sum) {
        return [
            raw[0].clamp(0.0, 1.0),
            raw[1].clamp(0.0, 1.0),
            raw[2].clamp(0.0, 1.0),
            raw[3].clamp(0.0, 1.0),
        ];
    }
    let max_v = raw.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let exps = [
        (raw[0] - max_v).exp(),
        (raw[1] - max_v).exp(),
        (raw[2] - max_v).exp(),
        (raw[3] - max_v).exp(),
    ];
    let denom = exps.iter().sum::<f32>().max(1e-12);
    [
        exps[0] / denom,
        exps[1] / denom,
        exps[2] / denom,
        exps[3] / denom,
    ]
}
