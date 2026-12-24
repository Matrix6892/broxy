//! Pure Sans-I/O image resizing, letterboxing, blur, rotation, and sharpness estimation.

use super::{
    image_buf::{LetterboxMeta, ResizeMeta, RgbImageBuf},
    num::{f32_floor_clamped, f32_round_clamped, f32_to_u8_clamped, u32_to_f32},
};
use crate::{Failure, Result};

impl RgbImageBuf {
    /// Bilinear resize without antialiasing (matches OpenCV `INTER_LINEAR`).
    pub fn resize_bilinear(&self, dst_w: u32, dst_h: u32) -> Result<Self> {
        if dst_w == 0 || dst_h == 0 {
            return Err(Failure::Ocr);
        }
        let mut out = Self::new(dst_w, dst_h, [0, 0, 0])?;
        let scale_x = u32_to_f32(self.width) / u32_to_f32(dst_w);
        let scale_y = u32_to_f32(self.height) / u32_to_f32(dst_h);
        let max_x = self.width - 1;
        let max_y = self.height - 1;
        for dy in 0..dst_h {
            let sy = ((u32_to_f32(dy) + 0.5) * scale_y - 0.5).clamp(0.0, u32_to_f32(max_y));
            let y0 = f32_floor_clamped(sy, max_y);
            let y1 = (y0 + 1).min(max_y);
            let fy = sy - u32_to_f32(y0);
            for dx in 0..dst_w {
                let sx = ((u32_to_f32(dx) + 0.5) * scale_x - 0.5).clamp(0.0, u32_to_f32(max_x));
                let x0 = f32_floor_clamped(sx, max_x);
                let x1 = (x0 + 1).min(max_x);
                let fx = sx - u32_to_f32(x0);
                let px = self.sample_bilinear(x0, y0, x1, y1, fx, fy)?;
                out.set_pixel(dx, dy, px);
            }
        }
        Ok(out)
    }

    fn sample_bilinear(
        &self,
        x0: u32,
        y0: u32,
        x1: u32,
        y1: u32,
        fx: f32,
        fy: f32,
    ) -> Result<[u8; 3]> {
        let p00 = self.get_pixel(x0, y0).ok_or(Failure::Ocr)?;
        let p10 = self.get_pixel(x1, y0).ok_or(Failure::Ocr)?;
        let p01 = self.get_pixel(x0, y1).ok_or(Failure::Ocr)?;
        let p11 = self.get_pixel(x1, y1).ok_or(Failure::Ocr)?;
        let w00 = (1.0 - fx) * (1.0 - fy);
        let w10 = fx * (1.0 - fy);
        let w01 = (1.0 - fx) * fy;
        let w11 = fx * fy;
        let blend = |c: usize| -> u8 {
            let v = f32::from(*p00.get(c).unwrap_or(&0)) * w00
                + f32::from(*p10.get(c).unwrap_or(&0)) * w10
                + f32::from(*p01.get(c).unwrap_or(&0)) * w01
                + f32::from(*p11.get(c).unwrap_or(&0)) * w11;
            f32_to_u8_clamped(v)
        };
        Ok([blend(0), blend(1), blend(2)])
    }

    pub fn letterbox(
        &self,
        target_w: u32,
        target_h: u32,
        pad: [u8; 3],
    ) -> Result<(Self, LetterboxMeta)> {
        let scale = (u32_to_f32(target_w) / u32_to_f32(self.width))
            .min(u32_to_f32(target_h) / u32_to_f32(self.height));
        let scaled_w = f32_round_clamped(u32_to_f32(self.width) * scale, target_w).max(1);
        let scaled_h = f32_round_clamped(u32_to_f32(self.height) * scale, target_h).max(1);
        let resized = self.resize_bilinear(scaled_w, scaled_h)?;
        let mut canvas = Self::new(target_w, target_h, pad)?;
        canvas.blit(0, 0, &resized);
        Ok((
            canvas,
            LetterboxMeta {
                orig_w: self.width,
                orig_h: self.height,
                scale,
            },
        ))
    }

    pub fn resize_dbnet(&self, max_side: u32) -> Result<(Self, ResizeMeta)> {
        let longest = self.width.max(self.height);
        let ratio = if longest > max_side {
            u32_to_f32(max_side) / u32_to_f32(longest)
        } else {
            1.0
        };
        let round32 = |n: u32| -> u32 {
            let scaled = u32_to_f32(n) * ratio;
            let blocks = f32_round_clamped(scaled / 32.0, 256).max(1);
            blocks * 32
        };
        let dst_w = round32(self.width);
        let dst_h = round32(self.height);
        let resized = self.resize_bilinear(dst_w, dst_h)?;
        Ok((
            resized,
            ResizeMeta {
                orig_w: self.width,
                orig_h: self.height,
                dst_w,
                dst_h,
            },
        ))
    }

    pub fn rotate_90_cw(&self) -> Result<Self> {
        let mut out = Self::new(self.height, self.width, [255, 255, 255])?;
        for y in 0..self.height {
            for x in 0..self.width {
                if let Some(px) = self.get_pixel(x, y) {
                    out.set_pixel(self.height - 1 - y, x, px);
                }
            }
        }
        Ok(out)
    }

    pub fn rotate_180(&self) -> Result<Self> {
        let mut out = Self::new(self.width, self.height, [255, 255, 255])?;
        for y in 0..self.height {
            for x in 0..self.width {
                if let Some(px) = self.get_pixel(x, y) {
                    out.set_pixel(self.width - 1 - x, self.height - 1 - y, px);
                }
            }
        }
        Ok(out)
    }

    pub fn rotate_270_cw(&self) -> Result<Self> {
        let mut out = Self::new(self.height, self.width, [255, 255, 255])?;
        for y in 0..self.height {
            for x in 0..self.width {
                if let Some(px) = self.get_pixel(x, y) {
                    out.set_pixel(y, self.width - 1 - x, px);
                }
            }
        }
        Ok(out)
    }

    /// Rotates clockwise by `0`, `90`, `180`, or `270` degrees.
    pub fn rotate_cw(&self, quarter_turns: u8) -> Result<Self> {
        match quarter_turns % 4 {
            0 => Ok(self.clone()),
            1 => self.rotate_90_cw(),
            2 => self.rotate_180(),
            _ => self.rotate_270_cw(),
        }
    }

    pub fn box_blur(&self, radius: u32) -> Result<Self> {
        if radius == 0 {
            return Ok(self.clone());
        }
        let mut tmp = Self::new(self.width, self.height, [255, 255, 255])?;
        let mut out = Self::new(self.width, self.height, [255, 255, 255])?;
        for y in 0..self.height {
            for x in 0..self.width {
                let x0 = x.saturating_sub(radius);
                let x1 = x.saturating_add(radius).min(self.width - 1);
                let count = x1 - x0 + 1;
                let mut sum = [0_u32; 3];
                for sx in x0..=x1 {
                    let px = self.get_pixel(sx, y).unwrap_or([255, 255, 255]);
                    sum[0] += u32::from(px[0]);
                    sum[1] += u32::from(px[1]);
                    sum[2] += u32::from(px[2]);
                }
                tmp.set_pixel(x, y, avg_rgb(sum, count));
            }
        }
        for y in 0..self.height {
            let y0 = y.saturating_sub(radius);
            let y1 = y.saturating_add(radius).min(self.height - 1);
            let count = y1 - y0 + 1;
            for x in 0..self.width {
                let mut sum = [0_u32; 3];
                for sy in y0..=y1 {
                    let px = tmp.get_pixel(x, sy).unwrap_or([255, 255, 255]);
                    sum[0] += u32::from(px[0]);
                    sum[1] += u32::from(px[1]);
                    sum[2] += u32::from(px[2]);
                }
                out.set_pixel(x, y, avg_rgb(sum, count));
            }
        }
        Ok(out)
    }

    /// Discrete 4-neighbor Laplacian variance of luma (low values indicate heavy blur).
    #[must_use]
    pub fn laplacian_variance(&self) -> f32 {
        let luma = self.to_luma();
        let Ok(w) = usize::try_from(self.width) else {
            return 0.0;
        };
        let Ok(h) = usize::try_from(self.height) else {
            return 0.0;
        };
        if w < 3 || h < 3 {
            return 0.0;
        }
        let mut sum = 0.0_f64;
        let mut sum_sq = 0.0_f64;
        let mut count = 0_u32;
        for y in (1..h - 1).step_by(2) {
            for x in (1..w - 1).step_by(2) {
                let c = i32::from(*luma.get(y * w + x).unwrap_or(&0));
                let l = i32::from(*luma.get(y * w + x - 1).unwrap_or(&0));
                let r = i32::from(*luma.get(y * w + x + 1).unwrap_or(&0));
                let u = i32::from(*luma.get((y - 1) * w + x).unwrap_or(&0));
                let d = i32::from(*luma.get((y + 1) * w + x).unwrap_or(&0));
                let lap = f64::from(l + r + u + d - 4 * c);
                sum += lap;
                sum_sq += lap * lap;
                count = count.saturating_add(1);
            }
        }
        if count == 0 {
            return 0.0;
        }
        let n = f64::from(count);
        let mean = sum / n;
        f32_from_f64_nonneg((sum_sq / n - mean * mean).max(0.0))
    }
}

fn avg_rgb(sum: [u32; 3], count: u32) -> [u8; 3] {
    [
        u8::try_from(sum[0] / count).unwrap_or(255),
        u8::try_from(sum[1] / count).unwrap_or(255),
        u8::try_from(sum[2] / count).unwrap_or(255),
    ]
}

fn f32_from_f64_nonneg(v: f64) -> f32 {
    if !v.is_finite() || v <= 0.0 {
        return 0.0;
    }
    let clamped = v.min(1_000_000.0);
    let whole = clamped.trunc();
    let frac = clamped - whole;
    u32_to_f32(f64_nonneg_floor_u32(whole))
        + u32_to_f32(f64_nonneg_floor_u32(frac * 1000.0)) / 1000.0
}

fn f64_nonneg_floor_u32(val: f64) -> u32 {
    if !val.is_finite() || val <= 0.0 {
        return 0;
    }
    let bits = val.to_bits();
    let raw_exp = (bits >> 52) & 0x7FF;
    if raw_exp < 1023 {
        return 0;
    }
    let exp = raw_exp - 1023;
    if exp >= 31 {
        return u32::MAX;
    }
    let mantissa = (bits & 0x000F_FFFF_FFFF_FFFF) | 0x0010_0000_0000_0000;
    let shift = 52 - exp;
    u32::try_from(mantissa >> shift).unwrap_or(u32::MAX)
}
