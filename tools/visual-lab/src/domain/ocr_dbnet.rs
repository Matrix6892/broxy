//! Pure Sans-I/O DBNet tensor preprocessing, connected-components box extraction, and reading order.

mod crop_clean;
mod deoverlap;

pub use crop_clean::clean_ocr_line_crop;
pub use deoverlap::deoverlap_vertical_boxes;

use super::{
    image_buf::{Rect, ResizeMeta, RgbImageBuf},
    num::{f32_ceil_clamped, f32_floor_clamped, u32_to_f32, u32_to_usize, usize_to_f32},
};
use crate::{Failure, Result};

struct DbScanCfg {
    w: usize,
    h: usize,
    thresh: f32,
    box_thresh: f32,
    unclip_ratio: f32,
    meta: ResizeMeta,
}

/// Prepares NCHW BGR tensor for DBNet (`[1, 3, H, W]`, ImageNet mean/std).
pub fn det_preprocess_bgr(img: &RgbImageBuf) -> Result<Vec<f32>> {
    let hw = u32_to_usize(img.width)?
        .checked_mul(u32_to_usize(img.height)?)
        .ok_or(Failure::Ocr)?;
    let mut tensor = vec![0.0_f32; hw * 3];
    let mean = [0.485_f32, 0.456_f32, 0.406_f32];
    let std = [0.229_f32, 0.224_f32, 0.225_f32];
    for (idx, [r_u8, g_u8, b_u8]) in img.data.as_chunks::<3>().0.iter().enumerate() {
        let b = f32::from(*b_u8) / 255.0;
        let g = f32::from(*g_u8) / 255.0;
        let r = f32::from(*r_u8) / 255.0;
        if let Some(slot) = tensor.get_mut(idx) {
            *slot = (b - mean[0]) / std[0];
        }
        if let Some(slot) = tensor.get_mut(hw + idx) {
            *slot = (g - mean[1]) / std[1];
        }
        if let Some(slot) = tensor.get_mut(2 * hw + idx) {
            *slot = (r - mean[2]) / std[2];
        }
    }
    Ok(tensor)
}

/// Prepares NCHW BGR tensor for PaddleOCR Rec (`[1, 3, 48, W]`, `(x/255 - 0.5)/0.5`).
pub fn rec_preprocess_bgr(
    crop: &RgbImageBuf,
    target_h: u32,
    max_w: u32,
) -> Result<(Vec<f32>, u32)> {
    let ratio = u32_to_f32(crop.width) / u32_to_f32(crop.height.max(1));
    let raw_w = f32_ceil_clamped(u32_to_f32(target_h) * ratio, max_w).max(16);
    let resized = crop.resize_bilinear(raw_w, target_h)?;
    let hw = u32_to_usize(raw_w)?
        .checked_mul(u32_to_usize(target_h)?)
        .ok_or(Failure::Ocr)?;
    let mut tensor = vec![0.0_f32; hw * 3];
    for (idx, [r_u8, g_u8, b_u8]) in resized.data.as_chunks::<3>().0.iter().enumerate() {
        let b = (f32::from(*b_u8) / 255.0 - 0.5) / 0.5;
        let g = (f32::from(*g_u8) / 255.0 - 0.5) / 0.5;
        let r = (f32::from(*r_u8) / 255.0 - 0.5) / 0.5;
        if let Some(slot) = tensor.get_mut(idx) {
            *slot = b;
        }
        if let Some(slot) = tensor.get_mut(hw + idx) {
            *slot = g;
        }
        if let Some(slot) = tensor.get_mut(2 * hw + idx) {
            *slot = r;
        }
    }
    Ok((tensor, raw_w))
}

/// Extracts unclipped bounding boxes from DBNet probability map via 4-connected components.
pub fn dbnet_extract_boxes(
    prob: &[f32],
    meta: ResizeMeta,
    thresh: f32,
    box_thresh: f32,
    unclip_ratio: f32,
) -> Result<Vec<Rect>> {
    let w = u32_to_usize(meta.dst_w)?;
    let h = u32_to_usize(meta.dst_h)?;
    if prob.len() < w.checked_mul(h).ok_or(Failure::Ocr)? {
        return Err(Failure::Ocr);
    }
    let cfg = DbScanCfg {
        w,
        h,
        thresh,
        box_thresh,
        unclip_ratio,
        meta,
    };
    let mut visited = vec![0_u8; w * h];
    let mut stack = Vec::new();
    let mut boxes = Vec::new();
    for sy in 0..h {
        for sx in 0..w {
            let idx = sy * w + sx;
            if visited.get(idx).copied().unwrap_or(1) != 0
                || prob.get(idx).copied().unwrap_or(0.0) <= thresh
            {
                continue;
            }
            if let Some(rect) = trace_component(prob, &mut visited, &mut stack, (sx, sy), &cfg)? {
                boxes.push(rect);
            }
        }
    }
    sort_reading_order(&mut boxes);
    Ok(boxes)
}

fn trace_component(
    prob: &[f32],
    visited: &mut [u8],
    stack: &mut Vec<(usize, usize)>,
    start: (usize, usize),
    cfg: &DbScanCfg,
) -> Result<Option<Rect>> {
    let (w, h) = (cfg.w, cfg.h);
    let (start_x, start_y) = start;
    stack.clear();
    stack.push((start_x, start_y));
    if let Some(v) = visited.get_mut(start_y * w + start_x) {
        *v = 1;
    }
    let (mut min_x, mut min_y, mut max_x, mut max_y) = (start_x, start_y, start_x, start_y);
    let mut area = 0_u32;
    let mut score_sum = 0.0_f32;
    while let Some((cx, cy)) = stack.pop() {
        area = area.saturating_add(1);
        score_sum += prob.get(cy * w + cx).copied().unwrap_or(0.0);
        min_x = min_x.min(cx);
        min_y = min_y.min(cy);
        max_x = max_x.max(cx);
        max_y = max_y.max(cy);
        let neighbors = [
            cx.checked_sub(1).map(|nx| (nx, cy)),
            (cx + 1 < w).then_some((cx + 1, cy)),
            cy.checked_sub(1).map(|ny| (cx, ny)),
            (cy + 1 < h).then_some((cx, cy + 1)),
        ];
        for (nx, ny) in neighbors.into_iter().flatten() {
            let nidx = ny * w + nx;
            if visited.get(nidx).copied().unwrap_or(1) == 0
                && prob.get(nidx).copied().unwrap_or(0.0) > cfg.thresh
            {
                if let Some(v) = visited.get_mut(nidx) {
                    *v = 1;
                }
                stack.push((nx, ny));
            }
        }
    }
    let bw = max_x - min_x + 1;
    let bh = max_y - min_y + 1;
    if area < 12 || bw < 4 || bh < 3 || score_sum / u32_to_f32(area) < cfg.box_thresh {
        return Ok(None);
    }
    let bw_f = usize_to_f32(bw)?;
    let bh_f = usize_to_f32(bh)?;
    let pad = (bw_f * bh_f * cfg.unclip_ratio) / (2.0 * (bw_f + bh_f)).max(1.0);
    let sx = u32_to_f32(cfg.meta.orig_w) / u32_to_f32(cfg.meta.dst_w);
    let sy = u32_to_f32(cfg.meta.orig_h) / u32_to_f32(cfg.meta.dst_h);
    let x1 = f32_floor_clamped(
        (usize_to_f32(min_x)? - pad * 1.15) * sx,
        cfg.meta.orig_w - 1,
    );
    let y1 = f32_floor_clamped(
        (usize_to_f32(min_y)? - pad * 0.95) * sy,
        cfg.meta.orig_h - 1,
    );
    let x2 = f32_ceil_clamped(
        (usize_to_f32(max_x + 1)? + pad * 1.15) * sx,
        cfg.meta.orig_w,
    );
    let y2 = f32_ceil_clamped(
        (usize_to_f32(max_y + 1)? + pad * 0.95) * sy,
        cfg.meta.orig_h,
    );
    if x2 <= x1 || y2 <= y1 {
        return Ok(None);
    }
    Ok(Some(Rect::new(x1, y1, x2 - x1, y2 - y1)?))
}

fn sort_reading_order(boxes: &mut [Rect]) {
    boxes.sort_by_key(|r| (r.y, r.x));
    let mut i = 0;
    while i < boxes.len() {
        let Some(anchor) = boxes.get(i).copied() else {
            break;
        };
        let mut j = i + 1;
        while let Some(next) = boxes.get(j).copied() {
            let tol = anchor.h.min(next.h) / 2;
            if next.y <= anchor.y.saturating_add(tol.max(8)) {
                j += 1;
            } else {
                break;
            }
        }
        if let Some(row) = boxes.get_mut(i..j) {
            row.sort_by_key(|r| r.x);
        }
        i = j;
    }
}
