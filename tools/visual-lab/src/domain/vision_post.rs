//! Pure Sans-I/O neural visual PII post-processing: YuNet faces and RF-DETR stamps/signatures.

use super::{
    image_buf::{LetterboxMeta, Rect, RgbImageBuf},
    num::{f32_ceil_clamped, f32_floor_clamped, u32_to_f32, u32_to_usize},
};
use crate::Result;

pub use super::residual_guard::detect_residual_graphics;

/// Visual PII finding class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VisualPiiKind {
    Face,
    Stamp,
    Signature,
    ResidualGraphic,
}

/// Detected non-OCR visual region that must be masked opaquely or fail closed.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct VisualDetection {
    pub kind: VisualPiiKind,
    pub bbox: Rect,
    pub score: f32,
}

/// Prepares NCHW BGR `[1, 3, 640, 640]` raw `[0..255]` tensor for YuNet (`face_detection_yunet_2023mar.onnx`).
pub fn yunet_preprocess_bgr(img: &RgbImageBuf) -> Result<(Vec<f32>, LetterboxMeta)> {
    let (canvas, meta) = img.letterbox(640, 640, [255, 255, 255])?;
    let hw = 640_usize * 640_usize;
    let mut tensor = vec![0.0_f32; hw * 3];
    let (ch0, rest) = tensor.split_at_mut(hw);
    let (ch1, ch2) = rest.split_at_mut(hw);
    for (([r, g, b], (p0, p1)), p2) in canvas
        .data
        .as_chunks::<3>()
        .0
        .iter()
        .zip(ch0.iter_mut().zip(ch1.iter_mut()))
        .zip(ch2.iter_mut())
    {
        *p0 = f32::from(*b);
        *p1 = f32::from(*g);
        *p2 = f32::from(*r);
    }
    Ok((tensor, meta))
}

/// Output buffers for one YuNet stride head (`8`, `16`, or `32`).
pub struct YunetHead {
    pub stride: u32,
    pub cls: Vec<f32>,
    pub obj: Vec<f32>,
    pub bbox: Vec<f32>,
}

/// Decodes YuNet heads (`cls_*`, `obj_*`, `bbox_*`) with NMS into original image coordinates.
pub fn yunet_decode(
    heads: &[YunetHead],
    meta: LetterboxMeta,
    score_thresh: f32,
    nms_iou: f32,
) -> Vec<VisualDetection> {
    let mut candidates = Vec::new();
    for head in heads {
        let cols = 640 / head.stride;
        let rows = 640 / head.stride;
        let stride_f = u32_to_f32(head.stride);
        for r in 0..rows {
            for c in 0..cols {
                let Ok(idx) = u32_to_usize(r * cols + c) else {
                    continue;
                };
                let cls_s = head.cls.get(idx).copied().unwrap_or(0.0).clamp(0.0, 1.0);
                let obj_s = head.obj.get(idx).copied().unwrap_or(0.0).clamp(0.0, 1.0);
                let score = (cls_s * obj_s).sqrt();
                if score < score_thresh {
                    continue;
                }
                let Some([b0, b1, b2, b3]) = head
                    .bbox
                    .get(idx * 4..idx * 4 + 4)
                    .and_then(|s| <[f32; 4]>::try_from(s).ok())
                else {
                    continue;
                };
                let cx = (u32_to_f32(c) + b0) * stride_f;
                let cy = (u32_to_f32(r) + b1) * stride_f;
                let bw = b2.clamp(-10.0, 10.0).exp() * stride_f;
                let bh = b3.clamp(-10.0, 10.0).exp() * stride_f;
                let x1 = f32_floor_clamped((cx - bw * 0.5) / meta.scale, meta.orig_w - 1);
                let y1 = f32_floor_clamped((cy - bh * 0.5) / meta.scale, meta.orig_h - 1);
                let x2 = f32_ceil_clamped((cx + bw * 0.5) / meta.scale, meta.orig_w);
                let y2 = f32_ceil_clamped((cy + bh * 0.5) / meta.scale, meta.orig_h);
                if x2 > x1
                    && y2 > y1
                    && let Ok(rect) = Rect::new(x1, y1, x2 - x1, y2 - y1)
                {
                    candidates.push(VisualDetection {
                        kind: VisualPiiKind::Face,
                        bbox: rect,
                        score,
                    });
                }
            }
        }
    }
    apply_nms(candidates, nms_iou)
}

/// Prepares NCHW RGB `[1, 3, 560, 560]` ImageNet-normalized tensor for RF-DETR stamp/signature detector.
pub fn rf_detr_preprocess_rgb(img: &RgbImageBuf) -> Result<Vec<f32>> {
    let resized = img.resize_bilinear(560, 560)?;
    let hw = 560_usize * 560_usize;
    let mut tensor = vec![0.0_f32; hw * 3];
    let mean = [0.485_f32, 0.456_f32, 0.406_f32];
    let std = [0.229_f32, 0.224_f32, 0.225_f32];
    let (ch0, rest) = tensor.split_at_mut(hw);
    let (ch1, ch2) = rest.split_at_mut(hw);
    for (([r, g, b], (p0, p1)), p2) in resized
        .data
        .as_chunks::<3>()
        .0
        .iter()
        .zip(ch0.iter_mut().zip(ch1.iter_mut()))
        .zip(ch2.iter_mut())
    {
        *p0 = (f32::from(*r) / 255.0 - mean[0]) / std[0];
        *p1 = (f32::from(*g) / 255.0 - mean[1]) / std[1];
        *p2 = (f32::from(*b) / 255.0 - mean[2]) / std[2];
    }
    Ok(tensor)
}

/// Decodes RF-DETR `dets [N, 4]` (normalized cx,cy,w,h) and `labels [N, 5]` (logits) into stamps & signatures.
/// Per model card: id 1 = stamp, id 0 & 4 = signature, id 2 & 3 = checkboxes (ignored as non-PII).
pub fn rf_detr_decode(
    dets: &[f32],
    labels: &[f32],
    num_queries: usize,
    orig_w: u32,
    orig_h: u32,
    score_thresh: f32,
) -> Vec<VisualDetection> {
    let mut out = Vec::new();
    let wf = u32_to_f32(orig_w);
    let hf = u32_to_f32(orig_h);
    for q in 0..num_queries {
        let Some([bx, by, b_w, b_h]) = dets
            .get(q * 4..q * 4 + 4)
            .and_then(|s| <[f32; 4]>::try_from(s).ok())
        else {
            break;
        };
        let Some([c0, c1, _, _, c4]) = labels
            .get(q * 5..q * 5 + 5)
            .and_then(|s| <[f32; 5]>::try_from(s).ok())
        else {
            break;
        };
        let stamp_p = sigmoid(c1);
        let sig_p = sigmoid(c0).max(sigmoid(c4));
        let (kind, score) = if stamp_p >= sig_p {
            (VisualPiiKind::Stamp, stamp_p)
        } else {
            (VisualPiiKind::Signature, sig_p)
        };
        if score < score_thresh {
            continue;
        }
        let cx = bx * wf;
        let cy = by * hf;
        let bw = b_w * wf;
        let bh = b_h * hf;
        let x1 = f32_floor_clamped(cx - bw * 0.5, orig_w.saturating_sub(1));
        let y1 = f32_floor_clamped(cy - bh * 0.5, orig_h.saturating_sub(1));
        let x2 = f32_ceil_clamped(cx + bw * 0.5, orig_w);
        let y2 = f32_ceil_clamped(cy + bh * 0.5, orig_h);
        if x2 > x1
            && y2 > y1
            && let Ok(rect) = Rect::new(x1, y1, x2 - x1, y2 - y1)
        {
            out.push(VisualDetection {
                kind,
                bbox: rect,
                score,
            });
        }
    }
    apply_nms(out, 0.45)
}

fn sigmoid(x: f32) -> f32 {
    1.0 / (1.0 + (-x.clamp(-40.0, 40.0)).exp())
}

fn apply_nms(mut boxes: Vec<VisualDetection>, iou_thresh: f32) -> Vec<VisualDetection> {
    boxes.sort_by(|a, b| b.score.total_cmp(&a.score));
    let mut kept: Vec<VisualDetection> = Vec::new();
    for cand in boxes {
        if !kept
            .iter()
            .any(|k| k.kind == cand.kind && k.bbox.iou(cand.bbox) > iou_thresh)
        {
            kept.push(cand);
        }
    }
    kept
}
