//! Pure Sans-I/O `±15°` geometric deskew via coarse-to-fine horizontal projection-profile variance
//! maximization (zero OpenCV, zero `unsafe`, zero `as`).

mod warp;

pub use warp::{DeskewTransform, rotate_cw_bilinear};

use super::{
    image_buf::RgbImageBuf,
    num::{
        f32_floor_clamped, f32_round_clamped, i32_to_f32, u32_to_f32, u32_to_usize, usize_to_f32,
    },
    residual_guard::is_chromatic_stamp_dropout_pixel,
};
use crate::{Failure, Result};

const ESTIMATE_MAX_SIDE: u32 = 360;
const MIN_DESKEW_ABS_DEG: f32 = 0.75;
const MIN_VARIANCE_GAIN: f32 = 1.25;
const MAX_SKEW_DEG: i32 = 15;

/// Estimated page skew over `[-15°, +15°]`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SkewEstimate {
    /// Detected clockwise tilt of the page (`+9.0` means rotated 9° CW; apply `-9.0` CW to deskew).
    pub detected_cw_deg: f32,
    pub peak_variance: f32,
    pub zero_variance: f32,
    pub ink_points: usize,
    pub needs_deskew: bool,
}

/// Estimates document skew over `[-15°, +15°]` via coarse-to-fine horizontal projection variance.
/// Uses neutral dark-text ink edge points (excluding faint creases and chromatic stamps/signatures)
/// so upright documents with shadows, creases, or stamps never trigger false deskew.
pub fn estimate_skew_deg(img: &RgbImageBuf) -> Result<SkewEstimate> {
    let longest = img.width.max(img.height);
    if longest < 48 {
        return Ok(SkewEstimate {
            detected_cw_deg: 0.0,
            peak_variance: 0.0,
            zero_variance: 0.0,
            ink_points: 0,
            needs_deskew: false,
        });
    }
    let scale = if longest > ESTIMATE_MAX_SIDE {
        u32_to_f32(ESTIMATE_MAX_SIDE) / u32_to_f32(longest)
    } else {
        1.0
    };
    let sw = f32_round_clamped(u32_to_f32(img.width) * scale, ESTIMATE_MAX_SIDE).max(32);
    let sh = f32_round_clamped(u32_to_f32(img.height) * scale, ESTIMATE_MAX_SIDE).max(32);
    let (luma, sw_u, sh_u) = downsample_neutral_luma(img, sw, sh)?;
    let points = extract_text_edge_points(&luma, sw_u, sh_u)?;
    if points.len() < 40 {
        return Ok(SkewEstimate {
            detected_cw_deg: 0.0,
            peak_variance: 0.0,
            zero_variance: 0.0,
            ink_points: points.len(),
            needs_deskew: false,
        });
    }

    let bins = u32_to_usize(sw.saturating_add(sh))?.max(64);
    let mut hist = vec![0_u32; bins];
    let zero_var = projection_variance(&points, 0.0, &mut hist)?;

    // Coarse (-15..=+15, 1.0 deg), medium (+/-1.2, 0.2 deg), fine (+/-0.25, 0.05 deg).
    let (coarse_deg, mut best_var) =
        search_angle_grid(&points, &mut hist, 0.0, MAX_SKEW_DEG, 1.0, zero_var)?;
    let (med_deg, med_var) = search_angle_grid(&points, &mut hist, coarse_deg, 6, 0.2, best_var)?;
    best_var = med_var;
    let (best_deg, best_var) = search_angle_grid(&points, &mut hist, med_deg, 5, 0.05, best_var)?;

    let needs_deskew =
        best_deg.abs() >= MIN_DESKEW_ABS_DEG && best_var > zero_var * MIN_VARIANCE_GAIN;
    Ok(SkewEstimate {
        detected_cw_deg: best_deg,
        peak_variance: best_var,
        zero_variance: zero_var,
        ink_points: points.len(),
        needs_deskew,
    })
}

/// Deskews a page if estimated tilt exceeds guardrail thresholds; clean scans pass untouched.
pub fn deskew_if_needed(img: &RgbImageBuf) -> Result<(RgbImageBuf, SkewEstimate, DeskewTransform)> {
    let est = estimate_skew_deg(img)?;
    if !est.needs_deskew {
        return Ok((
            img.clone(),
            est,
            DeskewTransform::identity(img.width, img.height),
        ));
    }
    let (deskewed, xform) = rotate_cw_bilinear(img, -est.detected_cw_deg, [255, 255, 255], true)?;
    Ok((deskewed, est, xform))
}

fn search_angle_grid(
    points: &[(f32, f32)],
    hist: &mut [u32],
    center_deg: f32,
    half_steps: i32,
    step_deg: f32,
    init_var: f32,
) -> Result<(f32, f32)> {
    let mut best_deg = center_deg;
    let mut best_var = init_var;
    for s in -half_steps..=half_steps {
        let deg = (center_deg + i32_to_f32(s) * step_deg).clamp(-15.0, 15.0);
        let var = projection_variance(points, deg, hist)?;
        if var > best_var {
            best_var = var;
            best_deg = deg;
        }
    }
    Ok((best_deg, best_var))
}

/// Fast downsampled neutral-text luma map: suppresses chromatic blue/red stamp & signature ink
/// directly during downsampling (takes ~1 ms on A4 without cloning full RGB frames).
fn downsample_neutral_luma(
    img: &RgbImageBuf,
    dst_w: u32,
    dst_h: u32,
) -> Result<(Vec<u8>, usize, usize)> {
    let sw_u = u32_to_usize(dst_w)?;
    let sh_u = u32_to_usize(dst_h)?;
    let src_w_u = u32_to_usize(img.width)?;
    let max_x = img.width.saturating_sub(1);
    let max_y = img.height.saturating_sub(1);
    let scale_x = u32_to_f32(img.width) / u32_to_f32(dst_w);
    let scale_y = u32_to_f32(img.height) / u32_to_f32(dst_h);

    let mut x_map = Vec::with_capacity(sw_u);
    for dx in 0..dst_w {
        let sx = f32_floor_clamped((u32_to_f32(dx) + 0.5) * scale_x, max_x);
        x_map.push(u32_to_usize(sx)?);
    }

    let mut out = vec![255_u8; sw_u.checked_mul(sh_u).ok_or(Failure::Ocr)?];
    for dy in 0..dst_h {
        let sy = f32_floor_clamped((u32_to_f32(dy) + 0.5) * scale_y, max_y);
        let src_row = u32_to_usize(sy)? * src_w_u;
        let dst_row = u32_to_usize(dy)? * sw_u;
        for (dx_u, &sx_u) in x_map.iter().enumerate() {
            let off = (src_row + sx_u) * 3;
            let val = match img.data.get(off..off + 3) {
                Some(&[r, g, b]) => {
                    if is_chromatic_stamp_dropout_pixel([r, g, b]) {
                        255
                    } else {
                        let y = (u16::from(r) * 77 + u16::from(g) * 150 + u16::from(b) * 29) >> 8;
                        u8::try_from(y.min(255)).unwrap_or(255)
                    }
                }
                _ => 255,
            };
            if let Some(slot) = out.get_mut(dst_row + dx_u) {
                *slot = val;
            }
        }
    }
    Ok((out, sw_u, sh_u))
}

fn extract_text_edge_points(luma: &[u8], w: usize, h: usize) -> Result<Vec<(f32, f32)>> {
    if w < 3 || h < 3 {
        return Ok(Vec::new());
    }
    let cx = usize_to_f32(w)? * 0.5;
    let cy = usize_to_f32(h)? * 0.5;
    let mut points = Vec::new();
    for y in 1..h - 1 {
        let row = y * w;
        for x in 1..w - 1 {
            let c = luma.get(row + x).copied().unwrap_or(255);
            if c >= 145 {
                continue;
            }
            let l = luma.get(row + x - 1).copied().unwrap_or(255);
            let r = luma.get(row + x + 1).copied().unwrap_or(255);
            let u = luma.get((y - 1) * w + x).copied().unwrap_or(255);
            let d = luma.get((y + 1) * w + x).copied().unwrap_or(255);
            if l.max(r).max(u).max(d).saturating_sub(c) >= 35 {
                points.push((usize_to_f32(x)? - cx, usize_to_f32(y)? - cy));
            }
        }
    }
    Ok(points)
}

fn projection_variance(points: &[(f32, f32)], cw_deg: f32, hist: &mut [u32]) -> Result<f32> {
    hist.fill(0);
    let rad = cw_deg.to_radians();
    let cos_a = rad.cos();
    let sin_a = rad.sin();
    let bins = hist.len();
    let max_bin = u32::try_from(bins.saturating_sub(1)).map_err(|_| Failure::Ocr)?;
    let half = usize_to_f32(bins)? * 0.5;

    for &(dx, dy) in points {
        let y_proj = -dx * sin_a + dy * cos_a + half;
        let idx = u32_to_usize(f32_floor_clamped(y_proj, max_bin))?;
        if let Some(slot) = hist.get_mut(idx) {
            *slot = slot.saturating_add(1);
        }
    }

    let n = usize_to_f32(bins)?;
    let sum: u32 = hist.iter().copied().sum();
    let mean = u32_to_f32(sum) / n;
    let mut var = 0.0_f32;
    for &cnt in hist.iter() {
        let diff = u32_to_f32(cnt) - mean;
        var += diff * diff;
    }
    Ok(var / n)
}
