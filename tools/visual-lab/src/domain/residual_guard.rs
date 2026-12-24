//! Pure Sans-I/O residual non-OCR graphic & colored-ink detector (stamps, handwritten signatures, graphics).

use super::{
    image_buf::{Rect, RgbImageBuf},
    num::u32_to_usize,
    vision_post::{VisualDetection, VisualPiiKind},
};
use crate::Result;

#[inline]
const fn max_u8(a: u8, b: u8) -> u8 {
    if a >= b { a } else { b }
}

#[inline]
const fn min_u8(a: u8, b: u8) -> u8 {
    if a <= b { a } else { b }
}

/// Single source of truth for colored non-neutral ink pixels detected by `residual_guard`.
#[must_use]
pub const fn is_residual_colored_ink(rgb: [u8; 3]) -> bool {
    let [r, g, b] = rgb;
    let max_c = max_u8(r, max_u8(g, b));
    let min_c = min_u8(r, min_u8(g, b));
    max_c.saturating_sub(min_c) >= 35 && min_c < 200
}

/// Strict subset of [`is_residual_colored_ink`] eligible for chromatic stamp/signature dropout
/// on the OCR-only copy (and deskew neutral-text extraction). By construction, every pixel
/// suppressed before OCR is guaranteed to be flagged by `residual_guard` on the intact image.
#[must_use]
pub const fn is_chromatic_stamp_dropout_pixel(rgb: [u8; 3]) -> bool {
    let [r, g, b] = rgb;
    let max_c = max_u8(r, max_u8(g, b));
    let min_c = min_u8(r, min_u8(g, b));
    is_residual_colored_ink(rgb) && max_c >= 105 && max_c.saturating_sub(min_c) >= 45
}

/// Wipes all recognized OCR/barcode/neural rectangles, then detects significant non-text ink blobs.
pub fn detect_residual_graphics(
    img: &RgbImageBuf,
    cleared_boxes: &[Rect],
) -> Result<Vec<VisualDetection>> {
    let mut residual = img.clone();
    for rect in cleared_boxes {
        if let Some(padded) = rect.expand(8, 6, residual.width, residual.height) {
            residual.fill_rect(padded, [255, 255, 255]);
        }
    }
    let tile = 16_u32;
    let gw = residual.width.div_ceil(tile);
    let gh = residual.height.div_ceil(tile);
    let mut grid = vec![0_u8; u32_to_usize(gw * gh)?];
    for gy in 0..gh {
        for gx in 0..gw {
            let (ink, colored) = inspect_tile(&residual, gx * tile, gy * tile, tile);
            let code = if colored >= 8 {
                2
            } else if ink >= 28 {
                1
            } else {
                0
            };
            if let Some(slot) = grid.get_mut(u32_to_usize(gy * gw + gx)?) {
                *slot = code;
            }
        }
    }
    Ok(cluster_residual_tiles(
        &grid, gw, gh, tile, img.width, img.height,
    ))
}

fn inspect_tile(img: &RgbImageBuf, x0: u32, y0: u32, tile: u32) -> (u32, u32) {
    let mut ink = 0_u32;
    let mut colored = 0_u32;
    let x1 = (x0 + tile).min(img.width);
    let y1 = (y0 + tile).min(img.height);
    for y in y0..y1 {
        for x in x0..x1 {
            let Some(rgb @ [r, g, b]) = img.get_pixel(x, y) else {
                continue;
            };
            let max_c = r.max(g).max(b);
            if max_c < 220 {
                ink = ink.saturating_add(1);
            }
            if is_residual_colored_ink(rgb) {
                colored = colored.saturating_add(1);
            }
        }
    }
    (ink, colored)
}

fn cluster_residual_tiles(
    grid: &[u8],
    gw: u32,
    gh: u32,
    tile: u32,
    img_w: u32,
    img_h: u32,
) -> Vec<VisualDetection> {
    let Ok(gw_u) = usize::try_from(gw) else {
        return Vec::new();
    };
    let Ok(gh_u) = usize::try_from(gh) else {
        return Vec::new();
    };
    let mut seen = vec![false; gw_u * gh_u];
    let mut stack = Vec::new();
    let mut found = Vec::new();
    for sy in 0..gh_u {
        for sx in 0..gw_u {
            let idx = sy * gw_u + sx;
            if seen.get(idx).copied().unwrap_or(true) || grid.get(idx).copied().unwrap_or(0) == 0 {
                continue;
            }
            let (mut x0, mut y0, mut x1, mut y1) = (sx, sy, sx, sy);
            let mut tiles = 0_u32;
            let mut colored_tiles = 0_u32;
            stack.push((sx, sy));
            if let Some(s) = seen.get_mut(idx) {
                *s = true;
            }
            while let Some((cx, cy)) = stack.pop() {
                tiles = tiles.saturating_add(1);
                if grid.get(cy * gw_u + cx).copied().unwrap_or(0) == 2 {
                    colored_tiles = colored_tiles.saturating_add(1);
                }
                x0 = x0.min(cx);
                y0 = y0.min(cy);
                x1 = x1.max(cx);
                y1 = y1.max(cy);
                for dy in -1_isize..=1 {
                    for dx in -1_isize..=1 {
                        let (Some(nx), Some(ny)) =
                            (cx.checked_add_signed(dx), cy.checked_add_signed(dy))
                        else {
                            continue;
                        };
                        if nx < gw_u && ny < gh_u {
                            let nidx = ny * gw_u + nx;
                            if !seen.get(nidx).copied().unwrap_or(true)
                                && grid.get(nidx).copied().unwrap_or(0) != 0
                            {
                                if let Some(s) = seen.get_mut(nidx) {
                                    *s = true;
                                }
                                stack.push((nx, ny));
                            }
                        }
                    }
                }
            }
            if tiles < 4 && colored_tiles < 2 {
                continue;
            }
            let px0 = u32::try_from(x0).unwrap_or(0).saturating_mul(tile);
            let py0 = u32::try_from(y0).unwrap_or(0).saturating_mul(tile);
            let px1 = u32::try_from(x1 + 1)
                .unwrap_or(gw)
                .saturating_mul(tile)
                .min(img_w);
            let py1 = u32::try_from(y1 + 1)
                .unwrap_or(gh)
                .saturating_mul(tile)
                .min(img_h);
            if px1 > px0
                && py1 > py0
                && let Ok(rect) = Rect::new(px0, py0, px1 - px0, py1 - py0)
            {
                let kind = if colored_tiles >= 2 {
                    if rect.w <= rect.h.saturating_mul(2) && rect.h <= rect.w.saturating_mul(2) {
                        VisualPiiKind::Stamp
                    } else {
                        VisualPiiKind::Signature
                    }
                } else {
                    VisualPiiKind::ResidualGraphic
                };
                found.push(VisualDetection {
                    kind,
                    bbox: rect,
                    score: if colored_tiles >= 2 { 0.90 } else { 0.80 },
                });
            }
        }
    }
    found
}
