//! Pure Sans-I/O shadow/illumination uniformity detector, background division normalizer,
//! and OCR-copy chromatic stamp ink suppressor (zero OpenCV, zero `unsafe`, zero `as`).

use super::{
    image_buf::RgbImageBuf,
    num::{f32_floor_clamped, f32_to_u8_clamped, u32_to_f32, u32_to_usize},
    residual_guard::is_chromatic_stamp_dropout_pixel,
};
use crate::{Failure, Result};

/// Guardrail thresholds ensuring clean digital scans bypass lossy normalization.
const SHADOW_SPAN_THRESH: u8 = 28;
const DARK_BG_P15_THRESH: u8 = 215;
const BG_DOWNSAMPLE: u32 = 4;
const BG_DILATE_RADIUS: u32 = 4;
const BG_BLUR_RADIUS: u32 = 5;
const PAPER_WHITE_TARGET: f32 = 264.0;
const MIN_LOCAL_BG: f32 = 28.0;
const MAX_GAIN: f32 = 4.5;

/// Diagnostic illumination uniformity stats across the page background.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IlluminationStats {
    pub bg_p15: u8,
    pub bg_p90: u8,
    pub bg_span: u8,
    pub needs_normalization: bool,
}

#[inline]
fn rgb_luma(r: u8, g: u8, b: u8) -> u8 {
    let y = (u16::from(r) * 77 + u16::from(g) * 150 + u16::from(b) * 29) >> 8;
    u8::try_from(y.min(255)).unwrap_or(u8::MAX)
}

/// Evaluates whether a page has uneven shadows, paper creases, or dark ambient lighting.
/// Directly strided-samples an `8x8` tile grid of per-tile 90th-percentile luma (zero full-frame
/// allocation) so isolated faces/stamps/QR codes never falsely trigger on clean digital scans.
pub fn assess_illumination(img: &RgbImageBuf) -> Result<IlluminationStats> {
    if img.width < 32 || img.height < 32 {
        return Ok(IlluminationStats {
            bg_p15: 255,
            bg_p90: 255,
            bg_span: 0,
            needs_normalization: false,
        });
    }
    let (gx_n, gy_n) = (8_u32, 8_u32);
    let w_u = u32_to_usize(img.width)?;
    let mut tile_bgs = Vec::with_capacity(64);
    let mut samples = Vec::with_capacity(256);

    for ty in 0..gy_n {
        let y0 = ty * img.height / gy_n;
        let y1 = ((ty + 1) * img.height / gy_n).max(y0 + 1).min(img.height);
        for tx in 0..gx_n {
            let x0 = tx * img.width / gx_n;
            let x1 = ((tx + 1) * img.width / gx_n).max(x0 + 1).min(img.width);
            samples.clear();
            let step_y = ((y1 - y0) / 16).max(1);
            let step_x = ((x1 - x0) / 16).max(1);
            let mut y = y0;
            while y < y1 {
                let row_off = u32_to_usize(y)? * w_u;
                let mut x = x0;
                while x < x1 {
                    let off = (row_off + u32_to_usize(x)?) * 3;
                    if let Some([r, g, b]) = img.data.get(off..off + 3) {
                        samples.push(rgb_luma(*r, *g, *b));
                    }
                    x = x.saturating_add(step_x);
                }
                y = y.saturating_add(step_y);
            }
            if !samples.is_empty() {
                samples.sort_unstable();
                let idx = (samples.len().saturating_mul(90) / 100).min(samples.len() - 1);
                if let Some(&p90) = samples.get(idx) {
                    tile_bgs.push(p90);
                }
            }
        }
    }
    if tile_bgs.is_empty() {
        return Ok(IlluminationStats {
            bg_p15: 255,
            bg_p90: 255,
            bg_span: 0,
            needs_normalization: false,
        });
    }
    tile_bgs.sort_unstable();
    let n = tile_bgs.len();
    let bg_p15 = tile_bgs
        .get((n.saturating_mul(15) / 100).min(n - 1))
        .copied()
        .unwrap_or(255);
    let bg_p90 = tile_bgs
        .get((n.saturating_mul(90) / 100).min(n - 1))
        .copied()
        .unwrap_or(255);
    let bg_span = bg_p90.saturating_sub(bg_p15);
    let needs_normalization = bg_span >= SHADOW_SPAN_THRESH || bg_p15 < DARK_BG_P15_THRESH;
    Ok(IlluminationStats {
        bg_p15,
        bg_p90,
        bg_span,
        needs_normalization,
    })
}

/// Applies local large-window background division (`pixel / local_bg * 255`) ONLY when uneven
/// lighting or shadows are detected. Preserves color chrominance (blue stamps stay blue!).
pub fn normalize_illumination_if_needed(
    img: &RgbImageBuf,
) -> Result<(RgbImageBuf, IlluminationStats, bool)> {
    let stats = assess_illumination(img)?;
    if !stats.needs_normalization {
        return Ok((img.clone(), stats, false));
    }
    let normalized = normalize_illumination_force(img)?;
    Ok((normalized, stats, true))
}

/// Unconditionally divides RGB channels by a smooth downsampled local paper background estimate.
pub fn normalize_illumination_force(img: &RgbImageBuf) -> Result<RgbImageBuf> {
    let scale = if img.width.min(img.height) >= 128 {
        BG_DOWNSAMPLE
    } else {
        1
    };
    let bg_w = img.width.div_ceil(scale).max(1);
    let bg_h = img.height.div_ceil(scale).max(1);
    let bg_w_u = u32_to_usize(bg_w)?;
    let bg_h_u = u32_to_usize(bg_h)?;

    let raw_bg = downsample_block_max_luma(img, scale, bg_w, bg_h)?;
    let dilated = separable_max_filter(&raw_bg, bg_w_u, bg_h_u, BG_DILATE_RADIUS)?;
    let smooth1 = separable_box_blur_u8(&dilated, bg_w_u, bg_h_u, BG_BLUR_RADIUS)?;
    let smooth = separable_box_blur_u8(&smooth1, bg_w_u, bg_h_u, BG_BLUR_RADIUS)?;

    let scale_f = u32_to_f32(scale);
    let max_bx = bg_w.saturating_sub(1);
    let max_by = bg_h.saturating_sub(1);
    let x_lut = build_interp_lut(img.width, max_bx, scale_f)?;

    let mut out_data = img.data.clone();
    let w_u = u32_to_usize(img.width)?;
    for y in 0..img.height {
        let by_f = ((u32_to_f32(y) + 0.5) / scale_f - 0.5).clamp(0.0, u32_to_f32(max_by));
        let by0 = f32_floor_clamped(by_f, max_by);
        let by1 = (by0 + 1).min(max_by);
        let fy = by_f - u32_to_f32(by0);
        let row0 = u32_to_usize(by0)? * bg_w_u;
        let row1 = u32_to_usize(by1)? * bg_w_u;
        let dst_row = u32_to_usize(y)? * w_u * 3;
        let Some(row_bytes) = out_data.get_mut(dst_row..dst_row + w_u * 3) else {
            continue;
        };
        for (px, &(bx0, bx1, fx)) in row_bytes.as_chunks_mut::<3>().0.iter_mut().zip(&x_lut) {
            let v00 = f32::from(smooth.get(row0 + bx0).copied().unwrap_or(255));
            let v10 = f32::from(smooth.get(row0 + bx1).copied().unwrap_or(255));
            let v01 = f32::from(smooth.get(row1 + bx0).copied().unwrap_or(255));
            let v11 = f32::from(smooth.get(row1 + bx1).copied().unwrap_or(255));
            let top = v00 + (v10 - v00) * fx;
            let bot = v01 + (v11 - v01) * fx;
            let local_bg = (top + (bot - top) * fy).max(MIN_LOCAL_BG);
            let gain = (PAPER_WHITE_TARGET / local_bg).min(MAX_GAIN);
            let [r, g, b] = *px;
            *px = [
                f32_to_u8_clamped(f32::from(r) * gain),
                f32_to_u8_clamped(f32::from(g) * gain),
                f32_to_u8_clamped(f32::from(b) * gain),
            ];
        }
    }
    RgbImageBuf::from_raw(img.width, img.height, out_data)
}

/// Suppresses strongly chromatic stamp/pen ink (strict subset of `residual_guard` colored ink)
/// in-place on an OCR-only copy while leaving dark neutral printed text and non-residual pastel
/// hues untouched (zero dead zone between OCR dropout and `residual_guard`).
pub fn suppress_chromatic_stamps_in_place(img: &mut RgbImageBuf) -> usize {
    let mut suppressed = 0_usize;
    for px in img.data.as_chunks_mut::<3>().0 {
        if is_chromatic_stamp_dropout_pixel(*px) {
            *px = [255, 255, 255];
            suppressed = suppressed.saturating_add(1);
        }
    }
    suppressed
}

/// Clones `img` and applies [`suppress_chromatic_stamps_in_place`].
#[must_use]
pub fn suppress_chromatic_stamps_for_ocr(img: &RgbImageBuf) -> (RgbImageBuf, usize) {
    let mut out = img.clone();
    let count = suppress_chromatic_stamps_in_place(&mut out);
    (out, count)
}

fn build_interp_lut(len: u32, max_b: u32, scale_f: f32) -> Result<Vec<(usize, usize, f32)>> {
    let mut lut = Vec::with_capacity(u32_to_usize(len)?);
    let max_f = u32_to_f32(max_b);
    for i in 0..len {
        let bf = ((u32_to_f32(i) + 0.5) / scale_f - 0.5).clamp(0.0, max_f);
        let b0 = f32_floor_clamped(bf, max_b);
        let b1 = (b0 + 1).min(max_b);
        lut.push((u32_to_usize(b0)?, u32_to_usize(b1)?, bf - u32_to_f32(b0)));
    }
    Ok(lut)
}

fn downsample_block_max_luma(
    img: &RgbImageBuf,
    scale: u32,
    bg_w: u32,
    bg_h: u32,
) -> Result<Vec<u8>> {
    let w_u = u32_to_usize(img.width)?;
    let bg_w_u = u32_to_usize(bg_w)?;
    let bg_h_u = u32_to_usize(bg_h)?;
    let mut grid = vec![0_u8; bg_w_u.checked_mul(bg_h_u).ok_or(Failure::Ocr)?];
    for by in 0..bg_h {
        let y0 = by * scale;
        let y1 = (y0 + scale).min(img.height);
        for bx in 0..bg_w {
            let x0 = bx * scale;
            let x1 = (x0 + scale).min(img.width);
            let mut best = 0_u8;
            for y in y0..y1 {
                let row = u32_to_usize(y)? * w_u;
                for x in x0..x1 {
                    let off = (row + u32_to_usize(x)?) * 3;
                    if let Some([r, g, b]) = img.data.get(off..off + 3) {
                        best = best.max(rgb_luma(*r, *g, *b));
                    }
                }
            }
            if let Some(slot) = grid.get_mut(u32_to_usize(by)? * bg_w_u + u32_to_usize(bx)?) {
                *slot = best;
            }
        }
    }
    Ok(grid)
}

fn separable_max_filter(src: &[u8], w: usize, h: usize, radius: u32) -> Result<Vec<u8>> {
    let r = u32_to_usize(radius)?;
    let mut tmp = vec![0_u8; w.checked_mul(h).ok_or(Failure::Ocr)?];
    for y in 0..h {
        let row = y * w;
        for x in 0..w {
            let x0 = x.saturating_sub(r);
            let x1 = x.saturating_add(r).min(w.saturating_sub(1));
            let mut m = 0_u8;
            for sx in x0..=x1 {
                m = m.max(src.get(row + sx).copied().unwrap_or(0));
            }
            if let Some(slot) = tmp.get_mut(row + x) {
                *slot = m;
            }
        }
    }
    let mut out = vec![0_u8; tmp.len()];
    for y in 0..h {
        let y0 = y.saturating_sub(r);
        let y1 = y.saturating_add(r).min(h.saturating_sub(1));
        for x in 0..w {
            let mut m = 0_u8;
            for sy in y0..=y1 {
                m = m.max(tmp.get(sy * w + x).copied().unwrap_or(0));
            }
            if let Some(slot) = out.get_mut(y * w + x) {
                *slot = m;
            }
        }
    }
    Ok(out)
}

fn separable_box_blur_u8(src: &[u8], w: usize, h: usize, radius: u32) -> Result<Vec<u8>> {
    let r = u32_to_usize(radius)?;
    let len = w.checked_mul(h).ok_or(Failure::Ocr)?;
    let mut tmp = vec![0_u8; len];
    let mut prefix = vec![0_u32; w.max(h) + 1];

    for y in 0..h {
        let row = y * w;
        if let Some(p0) = prefix.first_mut() {
            *p0 = 0;
        }
        let mut acc = 0_u32;
        for x in 0..w {
            acc = acc.saturating_add(u32::from(src.get(row + x).copied().unwrap_or(0)));
            if let Some(slot) = prefix.get_mut(x + 1) {
                *slot = acc;
            }
        }
        for x in 0..w {
            let x0 = x.saturating_sub(r);
            let x1 = x.saturating_add(r).min(w.saturating_sub(1));
            let sum = prefix
                .get(x1 + 1)
                .copied()
                .unwrap_or(0)
                .saturating_sub(prefix.get(x0).copied().unwrap_or(0));
            let cnt = u32::try_from(x1 - x0 + 1).unwrap_or(1);
            if let Some(slot) = tmp.get_mut(row + x) {
                *slot = u8::try_from(sum / cnt).unwrap_or(255);
            }
        }
    }

    let mut out = vec![0_u8; len];
    for x in 0..w {
        if let Some(p0) = prefix.first_mut() {
            *p0 = 0;
        }
        let mut acc = 0_u32;
        for y in 0..h {
            acc = acc.saturating_add(u32::from(tmp.get(y * w + x).copied().unwrap_or(0)));
            if let Some(slot) = prefix.get_mut(y + 1) {
                *slot = acc;
            }
        }
        for y in 0..h {
            let y0 = y.saturating_sub(r);
            let y1 = y.saturating_add(r).min(h.saturating_sub(1));
            let sum = prefix
                .get(y1 + 1)
                .copied()
                .unwrap_or(0)
                .saturating_sub(prefix.get(y0).copied().unwrap_or(0));
            let cnt = u32::try_from(y1 - y0 + 1).unwrap_or(1);
            if let Some(slot) = out.get_mut(y * w + x) {
                *slot = u8::try_from(sum / cnt).unwrap_or(255);
            }
        }
    }
    Ok(out)
}
