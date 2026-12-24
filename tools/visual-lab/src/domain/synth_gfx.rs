//! Pure Sans-I/O synthetic graphics helpers: round blue wet stamp, cursive signature, procedural face.

use super::{
    image_buf::RgbImageBuf,
    num::{f32_round_clamped, u32_to_f32},
};
use crate::Result;

/// Pure procedural oval face test pattern (to empirically test YuNet behavior vs realistic synthetic face).
pub fn build_procedural_face() -> Result<RgbImageBuf> {
    let mut face = RgbImageBuf::new(256, 256, [232, 234, 238])?;
    for y in 0_u32..256 {
        for x in 0_u32..256 {
            let dx = x.abs_diff(128);
            let dy = y.abs_diff(128);
            let oval = dx * dx * 100 / (68 * 68) + dy * dy * 100 / (88 * 88);
            if oval <= 100 {
                face.set_pixel(x, y, [224, 186, 156]);
            }
            let left_eye = x.abs_diff(98).pow(2) + y.abs_diff(108).pow(2) < 90;
            let right_eye = x.abs_diff(158).pow(2) + y.abs_diff(108).pow(2) < 90;
            let mouth = y.abs_diff(168) < 5 && x.abs_diff(128) < 26;
            if left_eye || right_eye {
                face.set_pixel(x, y, [38, 32, 28]);
            } else if mouth {
                face.set_pixel(x, y, [145, 72, 68]);
            }
        }
    }
    Ok(face)
}

/// Draws a realistic blue Russian round wet stamp (concentric rings + radial elements).
pub fn draw_round_blue_stamp(img: &mut RgbImageBuf, cx: u32, cy: u32, r: u32) {
    let ink = [28, 62, 178];
    let outer_hi = (r + 3) * (r + 3);
    let outer_lo = r.saturating_sub(3).pow(2);
    let inner_hi = (r * 65 / 100 + 2).pow(2);
    let inner_lo = (r * 65 / 100).saturating_sub(2).pow(2);
    for y in cy.saturating_sub(r + 5)..=cy.saturating_add(r + 5) {
        for x in cx.saturating_sub(r + 5)..=cx.saturating_add(r + 5) {
            let dx = x.abs_diff(cx);
            let dy = y.abs_diff(cy);
            let d2 = dx * dx + dy * dy;
            let ring = (outer_lo..=outer_hi).contains(&d2) || (inner_lo..=inner_hi).contains(&d2);
            let radial = d2 > inner_hi && d2 < outer_lo && ((dx * 7 + dy * 11) % 19 == 0);
            let center_bars = d2 < inner_lo && (y.abs_diff(cy) <= 4 || y.abs_diff(cy + 18) <= 3);
            if ring || radial || center_bars {
                img.set_pixel(x, y, ink);
            }
        }
    }
}

/// Draws a blue handwritten-style cursive signature stroke.
pub fn draw_blue_signature(img: &mut RgbImageBuf, x0: u32, y0: u32) {
    let ink = [22, 48, 160];
    for step in 0_u32..240 {
        let t = u32_to_f32(step) * 0.08;
        let dx = step;
        let wave = (t.sin() * 24.0 + (t * 2.3).cos() * 14.0).clamp(-38.0, 38.0);
        let y_base = u32_to_f32(y0) + 45.0 + wave;
        let py = f32_round_clamped(y_base, img.height.saturating_sub(1));
        for oy in 0_u32..4 {
            for ox in 0_u32..4 {
                img.set_pixel(
                    x0.saturating_add(dx).saturating_add(ox),
                    py.saturating_add(oy),
                    ink,
                );
            }
        }
    }
}
