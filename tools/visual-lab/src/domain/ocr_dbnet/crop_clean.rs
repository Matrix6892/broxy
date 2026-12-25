//! Pure Sans-I/O dense-form OCR line crop cleaner removing horizontal border rules and
//! edge-clipped neighbor-line bleed while preserving clean crops and diacritics untouched.

use super::super::{
    image_buf::RgbImageBuf,
    num::u32_to_usize,
};

const MIN_LINE_CROP_W: u32 = 40;
const MIN_LINE_CROP_H: u32 = 12;
const DARK_INK_THRESH: u8 = 200;
const RULE_WIDTH_PCT: u32 = 65;
const RULE_MIN_RUN_PX: u32 = 24;
const EDGE_BAND_PCT: usize = 35;
const MIN_MAIN_BAND_H: usize = 5;

/// Cleans horizontal form border rules and thin edge-clipped adjacent-line ink slivers from
/// horizontal OCR line crops before CTC recognition. Crops without border rules or edge bleed
/// (and narrow single-cell boxes) are returned unchanged.
#[must_use]
pub fn clean_ocr_line_crop(crop: &RgbImageBuf) -> RgbImageBuf {
    let w = crop.width;
    let h = crop.height;
    if w < MIN_LINE_CROP_W || h < MIN_LINE_CROP_H || w.saturating_mul(2) < h.saturating_mul(3) {
        return crop.clone();
    }
    let Ok(hu) = u32_to_usize(h) else {
        return crop.clone();
    };
    let (row_dark, row_max_run) = measure_row_ink(crop, hu);
    let (is_rule, has_rule) = detect_border_rules(&row_max_run, w, hu);
    let bands = find_ink_bands(&row_dark, &is_rule);
    let Some((keep_s, keep_e, has_edge_bleed)) = select_clean_vertical_span(&bands, hu) else {
        return crop.clone();
    };
    if !has_rule && !has_edge_bleed {
        return crop.clone();
    }
    rebuild_centered_crop(crop, keep_s, keep_e, &is_rule)
}

fn measure_row_ink(crop: &RgbImageBuf, hu: usize) -> (Vec<u32>, Vec<u32>) {
    let mut row_dark = vec![0_u32; hu];
    let mut row_max_run = vec![0_u32; hu];
    for y in 0..crop.height {
        let mut dark = 0_u32;
        let mut run = 0_u32;
        let mut max_run = 0_u32;
        for x in 0..crop.width {
            let is_dark = crop.get_pixel(x, y).is_some_and(|[r, g, b]| {
                r < DARK_INK_THRESH || g < DARK_INK_THRESH || b < DARK_INK_THRESH
            });
            if is_dark {
                dark = dark.saturating_add(1);
                run = run.saturating_add(1);
                max_run = max_run.max(run);
            } else {
                run = 0;
            }
        }
        if let Ok(yu) = usize::try_from(y) {
            if let Some(slot) = row_dark.get_mut(yu) {
                *slot = dark;
            }
            if let Some(slot) = row_max_run.get_mut(yu) {
                *slot = max_run;
            }
        }
    }
    (row_dark, row_max_run)
}

fn detect_border_rules(row_max_run: &[u32], w: u32, hu: usize) -> (Vec<bool>, bool) {
    let min_run = (w.saturating_mul(RULE_WIDTH_PCT) / 100).max(RULE_MIN_RUN_PX);
    let edge_band = (hu.saturating_mul(EDGE_BAND_PCT) / 100).max(3);
    let mut is_rule = vec![false; hu];
    let mut has_rule = false;
    for (y, &max_run) in row_max_run.iter().enumerate() {
        let near_edge = y < edge_band || y >= hu.saturating_sub(edge_band);
        if near_edge && max_run >= min_run {
            if let Some(slot) = is_rule.get_mut(y) {
                *slot = true;
            }
            has_rule = true;
        }
    }
    (is_rule, has_rule)
}

fn find_ink_bands(row_dark: &[u32], is_rule: &[bool]) -> Vec<(usize, usize)> {
    let mut bands = Vec::new();
    let hu = row_dark.len();
    let mut y = 0_usize;
    while y < hu {
        let dark = row_dark.get(y).copied().unwrap_or(0);
        let rule = is_rule.get(y).copied().unwrap_or(false);
        if dark == 0 || rule {
            y += 1;
            continue;
        }
        let start = y;
        while y < hu
            && row_dark.get(y).copied().unwrap_or(0) > 0
            && !is_rule.get(y).copied().unwrap_or(false)
        {
            y += 1;
        }
        bands.push((start, y));
    }
    bands
}

fn select_clean_vertical_span(bands: &[(usize, usize)], hu: usize) -> Option<(usize, usize, bool)> {
    let center = hu / 2;
    let &(main_s, main_e) = bands.iter().max_by_key(|&&(s, e)| {
        let bh = e.saturating_sub(s);
        let mid = (s + e) / 2;
        (bh, hu.saturating_sub(mid.abs_diff(center)))
    })?;
    let main_h = main_e.saturating_sub(main_s);
    if main_h < MIN_MAIN_BAND_H {
        return None;
    }
    let mut keep_s = main_s;
    let mut keep_e = main_e;
    let mut has_edge_bleed = false;
    for &(s, e) in bands {
        if (s, e) == (main_s, main_e) {
            continue;
        }
        let bh = e.saturating_sub(s);
        let touches_edge = s == 0 || e == hu;
        // Only drop thin edge-clipped neighbor slivers (`<= 50%` of main text height) touching
        // the crop boundary; preserve all interior diacritics and any full-height secondary line.
        if touches_edge && bh.saturating_mul(2) <= main_h {
            has_edge_bleed = true;
        } else {
            keep_s = keep_s.min(s);
            keep_e = keep_e.max(e);
        }
    }
    Some((keep_s, keep_e, has_edge_bleed))
}

fn rebuild_centered_crop(
    crop: &RgbImageBuf,
    keep_s: usize,
    keep_e: usize,
    is_rule: &[bool],
) -> RgbImageBuf {
    let content_h = keep_e.saturating_sub(keep_s).max(1);
    let pad = (content_h / 4).max(3);
    let Ok(out_h) = u32::try_from(content_h.saturating_add(pad.saturating_mul(2))) else {
        return crop.clone();
    };
    let Ok(mut out) = RgbImageBuf::new(crop.width, out_h, [255, 255, 255]) else {
        return crop.clone();
    };
    for dy in 0..content_h {
        let src_row = keep_s + dy;
        if is_rule.get(src_row).copied().unwrap_or(false) {
            continue;
        }
        let (Ok(sy), Ok(ty)) = (u32::try_from(src_row), u32::try_from(pad + dy)) else {
            continue;
        };
        for x in 0..crop.width {
            if let Some(px) = crop.get_pixel(x, sy) {
                out.set_pixel(x, ty, px);
            }
        }
    }
    out
}
