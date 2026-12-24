//! Bilinear arbitrary-angle rotation and exact forward/inverse coordinate transform.

use super::super::{
    image_buf::{Rect, RgbImageBuf},
    num::{
        f32_ceil_clamped, f32_floor_clamped, f32_floor_i32_clamped, f32_to_u8_clamped, i32_to_f32,
        u32_to_f32, u32_to_usize,
    },
};
use crate::{Failure, Result};

/// Hard upper bound for expanded rotated canvas width/height; exceeding fails closed with `CanvasOverflow`.
pub const MAX_DESKEW_CANVAS_DIM: u32 = 8192;

/// Forward/inverse geometric mapping between original and rotated/deskewed canvases.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DeskewTransform {
    pub orig_w: u32,
    pub orig_h: u32,
    pub dst_w: u32,
    pub dst_h: u32,
    /// Clockwise rotation angle (degrees) applied to transform `orig -> dst`.
    pub applied_cw_deg: f32,
    cos_a: f32,
    sin_a: f32,
}

impl DeskewTransform {
    #[must_use]
    pub fn identity(width: u32, height: u32) -> Self {
        Self {
            orig_w: width,
            orig_h: height,
            dst_w: width,
            dst_h: height,
            applied_cw_deg: 0.0,
            cos_a: 1.0,
            sin_a: 0.0,
        }
    }

    /// Maps a point in the original image into the rotated/deskewed destination canvas.
    #[must_use]
    pub fn forward_point(&self, x: f32, y: f32) -> (f32, f32) {
        let sx = x - u32_to_f32(self.orig_w) * 0.5;
        let sy = y - u32_to_f32(self.orig_h) * 0.5;
        let rx = sx * self.cos_a - sy * self.sin_a;
        let ry = sx * self.sin_a + sy * self.cos_a;
        (
            rx + u32_to_f32(self.dst_w) * 0.5,
            ry + u32_to_f32(self.dst_h) * 0.5,
        )
    }

    /// Maps a point in the rotated/deskewed destination canvas back into the original image.
    #[must_use]
    pub fn inverse_point(&self, dx: f32, dy: f32) -> (f32, f32) {
        let rx = dx - u32_to_f32(self.dst_w) * 0.5;
        let ry = dy - u32_to_f32(self.dst_h) * 0.5;
        let sx = rx * self.cos_a + ry * self.sin_a;
        let sy = -rx * self.sin_a + ry * self.cos_a;
        (
            sx + u32_to_f32(self.orig_w) * 0.5,
            sy + u32_to_f32(self.orig_h) * 0.5,
        )
    }

    /// Conservatively maps a bounding box in deskewed coordinates back to an enclosing original `Rect`.
    #[must_use]
    pub fn map_rect_to_original(&self, rect: Rect) -> Option<Rect> {
        let x0 = u32_to_f32(rect.x);
        let y0 = u32_to_f32(rect.y);
        let x1 = u32_to_f32(rect.right());
        let y1 = u32_to_f32(rect.bottom());
        let corners = [
            self.inverse_point(x0, y0),
            self.inverse_point(x1, y0),
            self.inverse_point(x0, y1),
            self.inverse_point(x1, y1),
        ];
        let mut min_x = f32::INFINITY;
        let mut min_y = f32::INFINITY;
        let mut max_x = f32::NEG_INFINITY;
        let mut max_y = f32::NEG_INFINITY;
        for (cx, cy) in corners {
            min_x = min_x.min(cx);
            min_y = min_y.min(cy);
            max_x = max_x.max(cx);
            max_y = max_y.max(cy);
        }
        let ox1 = f32_floor_clamped(min_x, self.orig_w.saturating_sub(1));
        let oy1 = f32_floor_clamped(min_y, self.orig_h.saturating_sub(1));
        let ox2 = f32_ceil_clamped(max_x, self.orig_w);
        let oy2 = f32_ceil_clamped(max_y, self.orig_h);
        if ox2 <= ox1 || oy2 <= oy1 {
            return None;
        }
        Rect::new(ox1, oy1, ox2 - ox1, oy2 - oy1).ok()
    }
}

/// Rotates an RGB image clockwise by `cw_deg` using bilinear sampling and returns exact transform.
/// When `expand` is `true`, expands destination bounds so zero source pixels are clipped.
pub fn rotate_cw_bilinear(
    img: &RgbImageBuf,
    cw_deg: f32,
    bg: [u8; 3],
    expand: bool,
) -> Result<(RgbImageBuf, DeskewTransform)> {
    let rad = cw_deg.to_radians();
    let cos_a = rad.cos();
    let sin_a = rad.sin();
    let (dst_w, dst_h) = if expand {
        let w_f = u32_to_f32(img.width);
        let h_f = u32_to_f32(img.height);
        let req_w = w_f * cos_a.abs() + h_f * sin_a.abs();
        let req_h = w_f * sin_a.abs() + h_f * cos_a.abs();
        let max_f = u32_to_f32(MAX_DESKEW_CANVAS_DIM);
        if !req_w.is_finite() || !req_h.is_finite() || req_w > max_f || req_h > max_f {
            return Err(Failure::CanvasOverflow);
        }
        let nw = f32_ceil_clamped(req_w, MAX_DESKEW_CANVAS_DIM).max(1);
        let nh = f32_ceil_clamped(req_h, MAX_DESKEW_CANVAS_DIM).max(1);
        (nw, nh)
    } else {
        (img.width, img.height)
    };

    let dst_len = u32_to_usize(dst_w)?
        .checked_mul(u32_to_usize(dst_h)?)
        .and_then(|p| p.checked_mul(3))
        .ok_or(Failure::Ocr)?;
    let mut out = vec![0_u8; dst_len];
    let src_w_i = i32::try_from(img.width).map_err(|_| Failure::Ocr)?;
    let src_h_i = i32::try_from(img.height).map_err(|_| Failure::Ocr)?;
    let src_w_u = u32_to_usize(img.width)?;
    let src_cx = u32_to_f32(img.width) * 0.5;
    let src_cy = u32_to_f32(img.height) * 0.5;
    let dst_cx = u32_to_f32(dst_w) * 0.5;
    let dst_cy = u32_to_f32(dst_h) * 0.5;

    let mut dst_off = 0_usize;
    for dy in 0..dst_h {
        let ry = u32_to_f32(dy) + 0.5 - dst_cy;
        let base_sx = ry * sin_a + src_cx - 0.5;
        let base_sy = ry * cos_a + src_cy - 0.5;
        for dx in 0..dst_w {
            let rx = u32_to_f32(dx) + 0.5 - dst_cx;
            let sx = rx * cos_a + base_sx;
            let sy = -rx * sin_a + base_sy;
            let px = sample_bilinear_clamped_bg(img, (src_w_i, src_h_i, src_w_u), (sx, sy), bg);
            if let Some(slot) = out.get_mut(dst_off..dst_off + 3) {
                slot.copy_from_slice(&px);
            }
            dst_off += 3;
        }
    }
    let buf = RgbImageBuf::from_raw(dst_w, dst_h, out)?;
    let xform = DeskewTransform {
        orig_w: img.width,
        orig_h: img.height,
        dst_w,
        dst_h,
        applied_cw_deg: cw_deg,
        cos_a,
        sin_a,
    };
    Ok((buf, xform))
}

fn sample_bilinear_clamped_bg(
    img: &RgbImageBuf,
    dims: (i32, i32, usize),
    pos: (f32, f32),
    bg: [u8; 3],
) -> [u8; 3] {
    let (src_w_i, src_h_i, src_w_u) = dims;
    let (sx, sy) = pos;
    if sx < -0.5 || sy < -0.5 || sx > i32_to_f32(src_w_i) - 0.5 || sy > i32_to_f32(src_h_i) - 0.5 {
        return bg;
    }
    let x0 = f32_floor_i32_clamped(sx, -1, src_w_i);
    let y0 = f32_floor_i32_clamped(sy, -1, src_h_i);
    let fx = (sx - i32_to_f32(x0)).clamp(0.0, 1.0);
    let fy = (sy - i32_to_f32(y0)).clamp(0.0, 1.0);

    let p00 = fetch_or_bg(&img.data, dims, x0, y0, bg);
    let p10 = fetch_or_bg(&img.data, dims, x0 + 1, y0, bg);
    let p01 = fetch_or_bg(&img.data, dims, x0, y0 + 1, bg);
    let p11 = fetch_or_bg(&img.data, dims, x0 + 1, y0 + 1, bg);

    let w00 = (1.0 - fx) * (1.0 - fy);
    let w10 = fx * (1.0 - fy);
    let w01 = (1.0 - fx) * fy;
    let w11 = fx * fy;
    let blend = |c: usize| -> u8 {
        let v = f32::from(p00.get(c).copied().unwrap_or(255)) * w00
            + f32::from(p10.get(c).copied().unwrap_or(255)) * w10
            + f32::from(p01.get(c).copied().unwrap_or(255)) * w01
            + f32::from(p11.get(c).copied().unwrap_or(255)) * w11;
        f32_to_u8_clamped(v)
    };
    let _ = src_w_u;
    [blend(0), blend(1), blend(2)]
}

fn fetch_or_bg(data: &[u8], dims: (i32, i32, usize), x: i32, y: i32, bg: [u8; 3]) -> [u8; 3] {
    let (w_i, h_i, w_u) = dims;
    if x < 0 || y < 0 || x >= w_i || y >= h_i {
        return bg;
    }
    let (Ok(xu), Ok(yu)) = (usize::try_from(x), usize::try_from(y)) else {
        return bg;
    };
    let off = (yu * w_u + xu) * 3;
    match data.get(off..off + 3) {
        Some([r, g, b]) => [*r, *g, *b],
        _ => bg,
    }
}
