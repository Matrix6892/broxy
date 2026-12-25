//! Pure Sans-I/O dense-form OCR line crop cleaner and lossless vertical box de-overlapper.
//! Removes ONLY strictly geometric unbroken horizontal form rules in outer margins and splits
//! overlapping vertically-stacked DBNet boxes strictly along pure-white inter-line valleys,
//! mathematically preserving 100% of text/glyph ink untouched.

use super::super::{
    image_buf::{Rect, RgbImageBuf},
    num::u32_to_usize,
};

const MIN_LINE_CROP_W: u32 = 40;
const MIN_LINE_CROP_H: u32 = 12;
const MIN_DEOVERLAP_BOX_H: u32 = 8;
const DARK_INK_THRESH: u8 = 200;
const RULE_WIDTH_PCT: u32 = 70;
const RULE_MIN_RUN_PX: u32 = 28;
const MAX_RULE_THICKNESS_PX: usize = 4;
const EDGE_BAND_PCT: usize = 35;

/// Clamps vertically overlapping adjacent DBNet boxes strictly at the center of a pure-white
/// (`0` dark pixels) inter-line valley inside their overlap, ONLY when every pixel excluded from
/// `A ∪ B` is light — guaranteeing by induction that 100% of dark ink pixels covered by the union
/// of all boxes remain covered after de-overlapping.
pub fn deoverlap_vertical_boxes(img: &RgbImageBuf, boxes: &mut [Rect]) {
    let n = boxes.len();
    for i in 0..n {
        for j in (i + 1)..n {
            let (Some(bi), Some(bj)) = (boxes.get(i).copied(), boxes.get(j).copied()) else {
                continue;
            };
            let (top_idx, bot_idx, top, bot) = if bi.y <= bj.y {
                (i, j, bi, bj)
            } else {
                (j, i, bj, bi)
            };
            if let Some((new_top, new_bot)) = try_split_vertical_pair(img, top, bot) {
                if let Some(slot) = boxes.get_mut(top_idx) {
                    *slot = new_top;
                }
                if let Some(slot) = boxes.get_mut(bot_idx) {
                    *slot = new_bot;
                }
            }
        }
    }
}

fn try_split_vertical_pair(img: &RgbImageBuf, top: Rect, bot: Rect) -> Option<(Rect, Rect)> {
    if top.w.saturating_mul(2) < top.h.saturating_mul(3)
        || bot.w.saturating_mul(2) < bot.h.saturating_mul(3)
    {
        return None;
    }
    let ix1 = top.x.max(bot.x);
    let ix2 = top.right().min(bot.right());
    if ix2 <= ix1 || top.y >= bot.y || top.bottom() <= bot.y || top.bottom() >= bot.bottom() {
        return None;
    }
    let ov_h = top.bottom().saturating_sub(bot.y);
    if ov_h.saturating_mul(2) >= top.h.min(bot.h) {
        return None;
    }
    let ux1 = top.x.min(bot.x);
    let ux2 = top.right().max(bot.right()).min(img.width);
    let split_y = find_white_valley_midpoint(img, ux1, ux2, bot.y, top.bottom().min(img.height))?;
    if split_y < top.y.saturating_add(MIN_DEOVERLAP_BOX_H)
        || bot.bottom() < split_y.saturating_add(MIN_DEOVERLAP_BOX_H)
    {
        return None;
    }
    if !excluded_strips_are_light(img, top, bot, split_y) {
        return None;
    }
    let new_top = Rect::new(top.x, top.y, top.w, split_y.saturating_sub(top.y)).ok()?;
    let new_bot = Rect::new(bot.x, split_y, bot.w, bot.bottom().saturating_sub(split_y)).ok()?;
    Some((new_top, new_bot))
}

fn find_white_valley_midpoint(
    img: &RgbImageBuf,
    x0: u32,
    x1: u32,
    y0: u32,
    y1: u32,
) -> Option<u32> {
    let mut best: Option<(u32, u32)> = None;
    let mut y = y0;
    while y < y1 {
        if !rect_is_light(img, x0, x1, y, y.saturating_add(1)) {
            y = y.saturating_add(1);
            continue;
        }
        let start = y;
        while y < y1 && rect_is_light(img, x0, x1, y, y.saturating_add(1)) {
            y = y.saturating_add(1);
        }
        let len = y.saturating_sub(start);
        if best.is_none_or(|(bs, be)| len > be.saturating_sub(bs)) {
            best = Some((start, y));
        }
    }
    best.map(|(s, e)| s.saturating_add(e.saturating_sub(s) / 2))
}

fn excluded_strips_are_light(img: &RgbImageBuf, top: Rect, bot: Rect, split_y: u32) -> bool {
    let max_w = img.width;
    let max_h = img.height;
    let top_bot = top.bottom().min(max_h);
    let top_left_ok = rect_is_light(img, top.x, bot.x.min(top.right()).min(max_w), split_y, top_bot);
    let top_right_ok = rect_is_light(
        img,
        bot.right().max(top.x).min(max_w),
        top.right().min(max_w),
        split_y,
        top_bot,
    );
    let bot_left_ok = rect_is_light(img, bot.x, top.x.min(bot.right()).min(max_w), bot.y, split_y);
    let bot_right_ok = rect_is_light(
        img,
        top.right().max(bot.x).min(max_w),
        bot.right().min(max_w),
        bot.y,
        split_y,
    );
    top_left_ok && top_right_ok && bot_left_ok && bot_right_ok
}

fn rect_is_light(img: &RgbImageBuf, x0: u32, x1: u32, y0: u32, y1: u32) -> bool {
    for y in y0..y1.min(img.height) {
        for x in x0..x1.min(img.width) {
            if is_dark_pixel(img, x, y) {
                return false;
            }
        }
    }
    true
}

/// A single unbroken dark horizontal rule run `(x0, x1)` on row `y`.
#[derive(Clone, Copy)]
struct RuleRun {
    x0: u32,
    x1: u32,
}

/// Removes ONLY strictly geometric solid horizontal form rules (`>= 70%` unbroken crop width,
/// `>= 28 px`, thickness `<= 4 px`, located in the outer 35% top/bottom margin and separated
/// from interior glyphs by a clean light gap row) before CTC recognition.
///
/// Never erases discontinuous text strokes or edge-touching text lines (`Ким`, digits, SNILS, INN);
/// 100% of remaining non-rule ink rows are preserved verbatim.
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
    let min_run = (w.saturating_mul(RULE_WIDTH_PCT) / 100).max(RULE_MIN_RUN_PX);
    let edge_band = (hu.saturating_mul(EDGE_BAND_PCT) / 100).max(3);
    let row_runs = find_candidate_rule_runs(crop, hu, min_run, edge_band);
    let rule_bands = collect_isolated_rule_bands(crop, &row_runs, hu, edge_band);
    if rule_bands.is_empty() {
        return crop.clone();
    }
    let mut cleaned = crop.clone();
    for (rs, re) in rule_bands {
        erase_rule_pixels(&mut cleaned, rs, re, &row_runs);
    }
    recenter_preserving_all_ink(&cleaned)
}

fn is_dark_pixel(img: &RgbImageBuf, x: u32, y: u32) -> bool {
    img.get_pixel(x, y).is_some_and(|[r, g, b]| {
        r < DARK_INK_THRESH || g < DARK_INK_THRESH || b < DARK_INK_THRESH
    })
}

fn find_candidate_rule_runs(
    crop: &RgbImageBuf,
    hu: usize,
    min_run: u32,
    edge_band: usize,
) -> Vec<Option<RuleRun>> {
    let mut out = vec![None; hu];
    for y in 0..crop.height {
        let Ok(yu) = usize::try_from(y) else {
            continue;
        };
        let near_edge = yu < edge_band || yu >= hu.saturating_sub(edge_band);
        if !near_edge {
            continue;
        }
        let mut best: Option<RuleRun> = None;
        let mut x = 0_u32;
        while x < crop.width {
            if !is_dark_pixel(crop, x, y) {
                x += 1;
                continue;
            }
            let start = x;
            while x < crop.width && is_dark_pixel(crop, x, y) {
                x += 1;
            }
            let len = x - start;
            if len >= min_run && best.is_none_or(|b| len > b.x1 - b.x0) {
                best = Some(RuleRun { x0: start, x1: x });
            }
        }
        if let Some(slot) = out.get_mut(yu) {
            *slot = best;
        }
    }
    out
}

fn collect_isolated_rule_bands(
    crop: &RgbImageBuf,
    row_runs: &[Option<RuleRun>],
    hu: usize,
    edge_band: usize,
) -> Vec<(usize, usize)> {
    let mut accepted = Vec::new();
    let mut y = 0_usize;
    while y < hu {
        let Some(first) = row_runs.get(y).copied().flatten() else {
            y += 1;
            continue;
        };
        let rs = y;
        let mut x0 = first.x0;
        let mut x1 = first.x1;
        while let Some(Some(r)) = row_runs.get(y).copied() {
            x0 = x0.min(r.x0);
            x1 = x1.max(r.x1);
            y += 1;
        }
        let re = y;
        let thickness = re.saturating_sub(rs);
        let in_top_edge = re <= edge_band;
        let in_bot_edge = rs >= hu.saturating_sub(edge_band);
        if thickness == 0
            || thickness > MAX_RULE_THICKNESS_PX
            || (!in_top_edge && !in_bot_edge)
        {
            continue;
        }
        // Require a clean light gap row immediately adjacent to the rule span so glyph
        // horizontal strokes attached to vertical stems (e.g. Т, Г, П, Е, 5, 7) never match.
        let top_gap_ok = rs == 0 || row_span_is_light(crop, rs - 1, x0, x1);
        let bot_gap_ok = re >= hu || row_span_is_light(crop, re, x0, x1);
        let separated_from_interior = if in_top_edge {
            re < hu && top_gap_ok && bot_gap_ok
        } else {
            rs > 0 && top_gap_ok && bot_gap_ok
        };
        if separated_from_interior {
            accepted.push((rs, re));
        }
    }
    accepted
}

fn row_span_is_light(crop: &RgbImageBuf, row: usize, x0: u32, x1: u32) -> bool {
    let Ok(y) = u32::try_from(row) else {
        return false;
    };
    for x in x0..x1.min(crop.width) {
        if is_dark_pixel(crop, x, y) {
            return false;
        }
    }
    true
}

fn erase_rule_pixels(
    img: &mut RgbImageBuf,
    rs: usize,
    re: usize,
    row_runs: &[Option<RuleRun>],
) {
    for row in rs..re {
        let Some(run) = row_runs.get(row).copied().flatten() else {
            continue;
        };
        let Ok(y) = u32::try_from(row) else {
            continue;
        };
        for x in run.x0..run.x1.min(img.width) {
            img.set_pixel(x, y, [255, 255, 255]);
        }
    }
}

/// Preserves 100% of remaining non-rule dark ink rows verbatim, trimming only pure-white
/// empty margin left behind by erased horizontal rules to keep native glyph proportions.
fn recenter_preserving_all_ink(cleaned: &RgbImageBuf) -> RgbImageBuf {
    let mut min_y: Option<u32> = None;
    let mut max_y: Option<u32> = None;
    for y in 0..cleaned.height {
        if (0..cleaned.width).any(|x| is_dark_pixel(cleaned, x, y)) {
            if min_y.is_none() {
                min_y = Some(y);
            }
            max_y = Some(y);
        }
    }
    let (Some(top), Some(bot_inc)) = (min_y, max_y) else {
        return cleaned.clone();
    };
    let content_h = bot_inc.saturating_sub(top).saturating_add(1);
    let pad_y = (content_h / 4).max(3);
    let pad_x = 2_u32;
    let out_w = cleaned.width.saturating_add(pad_x.saturating_mul(2));
    let out_h = content_h.saturating_add(pad_y.saturating_mul(2));
    let Ok(mut out) = RgbImageBuf::new(out_w, out_h, [255, 255, 255]) else {
        return cleaned.clone();
    };
    for dy in 0..content_h {
        let sy = top.saturating_add(dy);
        let ty = pad_y.saturating_add(dy);
        for x in 0..cleaned.width {
            if let Some(px) = cleaned.get_pixel(x, sy) {
                out.set_pixel(x.saturating_add(pad_x), ty, px);
            }
        }
    }
    out
}
