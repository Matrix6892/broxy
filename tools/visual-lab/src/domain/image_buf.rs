//! Pure Sans-I/O RGB image buffers and geometry rectangles.

use super::num::{u32_to_f32, u32_to_usize};
use crate::{Failure, Result};

/// Axis-aligned pixel bounding box with non-zero width and height.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    pub fn new(x: u32, y: u32, w: u32, h: u32) -> Result<Self> {
        if w == 0 || h == 0 {
            return Err(Failure::Ocr);
        }
        Ok(Self { x, y, w, h })
    }

    #[must_use]
    pub const fn right(self) -> u32 {
        self.x.saturating_add(self.w)
    }

    #[must_use]
    pub const fn bottom(self) -> u32 {
        self.y.saturating_add(self.h)
    }

    #[must_use]
    pub fn clamp_to(self, max_w: u32, max_h: u32) -> Option<Self> {
        if max_w == 0 || max_h == 0 || self.x >= max_w || self.y >= max_h {
            return None;
        }
        let x2 = self.right().min(max_w);
        let y2 = self.bottom().min(max_h);
        if x2 <= self.x || y2 <= self.y {
            return None;
        }
        Some(Self {
            x: self.x,
            y: self.y,
            w: x2 - self.x,
            h: y2 - self.y,
        })
    }

    #[must_use]
    pub fn expand(self, pad_x: u32, pad_y: u32, max_w: u32, max_h: u32) -> Option<Self> {
        let x1 = self.x.saturating_sub(pad_x);
        let y1 = self.y.saturating_sub(pad_y);
        let x2 = self.right().saturating_add(pad_x).min(max_w);
        let y2 = self.bottom().saturating_add(pad_y).min(max_h);
        if x2 <= x1 || y2 <= y1 {
            return None;
        }
        Some(Self {
            x: x1,
            y: y1,
            w: x2 - x1,
            h: y2 - y1,
        })
    }

    #[must_use]
    pub fn iou(self, other: Self) -> f32 {
        let ix1 = self.x.max(other.x);
        let iy1 = self.y.max(other.y);
        let ix2 = self.right().min(other.right());
        let iy2 = self.bottom().min(other.bottom());
        if ix2 <= ix1 || iy2 <= iy1 {
            return 0.0;
        }
        let inter = (ix2 - ix1).saturating_mul(iy2 - iy1);
        let a1 = self.w.saturating_mul(self.h);
        let a2 = other.w.saturating_mul(other.h);
        let union = a1.saturating_add(a2).saturating_sub(inter);
        if union == 0 {
            return 0.0;
        }
        u32_to_f32(inter) / u32_to_f32(union)
    }

    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        self.x < other.right()
            && other.x < self.right()
            && self.y < other.bottom()
            && other.y < self.bottom()
    }

    #[must_use]
    pub const fn is_contained_in(self, container: Self) -> bool {
        self.x >= container.x
            && self.y >= container.y
            && self.right() <= container.right()
            && self.bottom() <= container.bottom()
    }

    #[must_use]
    pub fn covered_by_ratio(self, container: Self) -> f32 {
        let ix1 = self.x.max(container.x);
        let iy1 = self.y.max(container.y);
        let ix2 = self.right().min(container.right());
        let iy2 = self.bottom().min(container.bottom());
        if ix2 <= ix1 || iy2 <= iy1 {
            return 0.0;
        }
        let inter = (ix2 - ix1).saturating_mul(iy2 - iy1);
        let area = self.w.saturating_mul(self.h);
        if area == 0 {
            return 0.0;
        }
        u32_to_f32(inter) / u32_to_f32(area)
    }

    #[must_use]
    pub fn union(self, other: Self) -> Self {
        let x1 = self.x.min(other.x);
        let y1 = self.y.min(other.y);
        let x2 = self.right().max(other.right());
        let y2 = self.bottom().max(other.bottom());
        Self {
            x: x1,
            y: y1,
            w: x2.saturating_sub(x1).max(1),
            h: y2.saturating_sub(y1).max(1),
        }
    }
}

/// Owned RGB8 image buffer (`len == width * height * 3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RgbImageBuf {
    pub width: u32,
    pub height: u32,
    pub data: Vec<u8>,
}

/// Coordinate mapping metadata for uniform letterbox resizing.
#[derive(Clone, Copy, Debug)]
pub struct LetterboxMeta {
    pub orig_w: u32,
    pub orig_h: u32,
    pub scale: f32,
}

/// Coordinate mapping metadata for anisotropic DBNet resizing.
#[derive(Clone, Copy, Debug)]
pub struct ResizeMeta {
    pub orig_w: u32,
    pub orig_h: u32,
    pub dst_w: u32,
    pub dst_h: u32,
}

impl RgbImageBuf {
    pub fn new(width: u32, height: u32, fill: [u8; 3]) -> Result<Self> {
        if width == 0 || height == 0 {
            return Err(Failure::Ocr);
        }
        let pixels = u32_to_usize(width)?
            .checked_mul(u32_to_usize(height)?)
            .ok_or(Failure::Ocr)?;
        let len = pixels.checked_mul(3).ok_or(Failure::Ocr)?;
        let mut data = Vec::with_capacity(len);
        for _ in 0..pixels {
            data.extend_from_slice(&fill);
        }
        Ok(Self {
            width,
            height,
            data,
        })
    }

    pub fn from_raw(width: u32, height: u32, data: Vec<u8>) -> Result<Self> {
        let expected = u32_to_usize(width)?
            .checked_mul(u32_to_usize(height)?)
            .and_then(|p| p.checked_mul(3))
            .ok_or(Failure::Ocr)?;
        if width == 0 || height == 0 || data.len() != expected {
            return Err(Failure::Ocr);
        }
        Ok(Self {
            width,
            height,
            data,
        })
    }

    #[must_use]
    pub fn get_pixel(&self, x: u32, y: u32) -> Option<[u8; 3]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let idx = (usize::try_from(y).ok()? * usize::try_from(self.width).ok()?
            + usize::try_from(x).ok()?)
            * 3;
        let slice = self.data.get(idx..idx + 3)?;
        Some([*slice.first()?, *slice.get(1)?, *slice.get(2)?])
    }

    pub fn set_pixel(&mut self, x: u32, y: u32, rgb: [u8; 3]) {
        if x >= self.width || y >= self.height {
            return;
        }
        let Ok(w) = usize::try_from(self.width) else {
            return;
        };
        let Ok(xi) = usize::try_from(x) else {
            return;
        };
        let Ok(yi) = usize::try_from(y) else {
            return;
        };
        let idx = (yi * w + xi) * 3;
        if let Some(dst) = self.data.get_mut(idx..idx + 3) {
            dst.copy_from_slice(&rgb);
        }
    }

    pub fn fill_rect(&mut self, rect: Rect, rgb: [u8; 3]) {
        let Some(clamped) = rect.clamp_to(self.width, self.height) else {
            return;
        };
        for y in clamped.y..clamped.bottom() {
            for x in clamped.x..clamped.right() {
                self.set_pixel(x, y, rgb);
            }
        }
    }

    pub fn crop(&self, rect: Rect) -> Result<Self> {
        let clamped = rect.clamp_to(self.width, self.height).ok_or(Failure::Ocr)?;
        let mut out = Self::new(clamped.w, clamped.h, [255, 255, 255])?;
        for dy in 0..clamped.h {
            for dx in 0..clamped.w {
                if let Some(px) = self.get_pixel(clamped.x + dx, clamped.y + dy) {
                    out.set_pixel(dx, dy, px);
                }
            }
        }
        Ok(out)
    }

    pub fn blit(&mut self, dst_x: u32, dst_y: u32, src: &Self) {
        for sy in 0..src.height {
            for sx in 0..src.width {
                if let Some(px) = src.get_pixel(sx, sy) {
                    self.set_pixel(dst_x.saturating_add(sx), dst_y.saturating_add(sy), px);
                }
            }
        }
    }

    #[must_use]
    pub fn to_luma(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.data.len() / 3);
        for [r, g, b] in self.data.as_chunks::<3>().0 {
            let y = (u16::from(*r) * 77 + u16::from(*g) * 150 + u16::from(*b) * 29) >> 8;
            out.push(u8::try_from(y.min(255)).unwrap_or(u8::MAX));
        }
        out
    }
}
