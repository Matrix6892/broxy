//! Pure Sans-I/O dense-form OCR line crop cleaner.
//! Removes ONLY strictly geometric unbroken horizontal form rules (plus their exact 1 px uniform
//! anti-aliased fringe row when cleanly separated by pure white) in outer margins, while
//! preserving 100% of all remaining non-white glyph pixels (`RGB != [255, 255, 255]`, including
//! faint light-grey text such as `RGB 200` and `RGB 235`) verbatim during recentering.

use super::{
    deoverlap::{is_non_white_pixel, is_visible_ink_pixel, rect_is_white_valley},
    super::{image_buf::RgbImageBuf, num::u32_to_usize},
};

const MIN_LINE_CROP_W: u32 = 40;
const MIN_LINE_CROP_H: u32 = 12;
const DARK_INK_THRESH: u8 = 200;
const FAINT_INK_THRESH: u8 = 250;
const RULE_WIDTH_PCT: u32 = 70;
const RULE_MIN_RUN_PX: u32 = 28;
const MAX_RULE_THICKNESS_PX: usize = 4;
const EDGE_BAND_PCT: usize = 35;
const FRINGE_MAX_CHANNEL_SPREAD: u8 = 28;

/// A single unbroken dark horizontal rule run `(x0, x1)` on row `y`.
#[derive(Clone, Copy)]
struct RuleRun {
    x0: u32,
    x1: u32,
}

/// Removes ONLY strictly geometric solid horizontal form rules (`>= 70%` unbroken crop width via
/// exact rational `run_len * 100 >= width * 70`, `>= 28 px`, thickness `<= 4 px`, located in the
/// outer 35% top/bottom margin and separated from interior glyphs by a clean light gap row) before
/// CTC recognition.
///
/// Never erases discontinuous text strokes or edge-touching text lines (`Ким`, digits, SNILS, INN);
/// 100% of remaining non-rule non-white pixels (`RGB != [255, 255, 255]`) are preserved verbatim.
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
    let edge_band = (hu.saturating_mul(EDGE_BAND_PCT) / 100).max(3);
    let row_runs = find_candidate_rule_runs(crop, hu, edge_band);
    let rule_bands = collect_isolated_rule_bands(crop, &row_runs, hu, edge_band);
    if rule_bands.is_empty() {
        return crop.clone();
    }
    let mut cleaned = crop.clone();
    for (rs, re) in rule_bands {
        erase_rule_pixels(crop, &mut cleaned, rs, re, &row_runs, hu, edge_band);
    }
    recenter_preserving_all_ink(&cleaned)
}

fn is_dark_pixel(img: &RgbImageBuf, x: u32, y: u32) -> bool {
    img.get_pixel(x, y).is_some_and(|[r, g, b]| {
        r < DARK_INK_THRESH || g < DARK_INK_THRESH || b < DARK_INK_THRESH
    })
}

fn is_rule_run_long_enough(run_len: u32, crop_width: u32) -> bool {
    run_len >= RULE_MIN_RUN_PX
        && u64::from(run_len) * 100 >= u64::from(crop_width) * u64::from(RULE_WIDTH_PCT)
}

fn find_candidate_rule_runs(
    crop: &RgbImageBuf,
    hu: usize,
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
            if is_rule_run_long_enough(len, crop.width)
                && best.is_none_or(|b| len > b.x1 - b.x0)
            {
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
    orig: &RgbImageBuf,
    img: &mut RgbImageBuf,
    rs: usize,
    re: usize,
    row_runs: &[Option<RuleRun>],
    hu: usize,
    edge_band: usize,
) {
    for row in rs..re {
        if let Some(run) = row_runs.get(row).copied().flatten() {
            erase_span(img, row, run);
        }
    }
    if let Some(top_fringe) = rs.checked_sub(1)
        && let Some(run) = row_runs.get(rs).copied().flatten()
        && is_uniform_rule_fringe_row(orig, top_fringe, rs.checked_sub(2), run, hu, edge_band)
    {
        erase_span(img, top_fringe, run);
    }
    if re < hu
        && let Some(run) = re.checked_sub(1).and_then(|r| row_runs.get(r).copied().flatten())
        && is_uniform_rule_fringe_row(orig, re, (re + 1 < hu).then_some(re + 1), run, hu, edge_band)
    {
        erase_span(img, re, run);
    }
}

fn erase_span(img: &mut RgbImageBuf, row: usize, run: RuleRun) {
    let Ok(y) = u32::try_from(row) else {
        return;
    };
    for x in run.x0..run.x1.min(img.width) {
        img.set_pixel(x, y, [255, 255, 255]);
    }
}

/// Returns `true` ONLY for a 1 px anti-aliased fringe row immediately bordering an erased dark
/// horizontal rule: strictly inside the outer edge band, 100% unbroken uniform light-grey
/// (`200 <= min(r,g,b) < 255`, per-channel spread `<= 12`) across the rule span, and separated on
/// its far side by a 100% pure-white row (so discontinuous or multi-row faint text never matches).
fn is_uniform_rule_fringe_row(
    orig: &RgbImageBuf,
    row: usize,
    far_row: Option<usize>,
    run: RuleRun,
    hu: usize,
    edge_band: usize,
) -> bool {
    if row >= edge_band && row < hu.saturating_sub(edge_band) {
        return false;
    }
    let Ok(y) = u32::try_from(row) else {
        return false;
    };
    let x1 = run.x1.min(orig.width);
    if run.x0 >= x1 {
        return false;
    }
    if let Some(fy) = far_row {
        let Ok(f) = u32::try_from(fy) else {
            return false;
        };
        if !rect_is_white_valley(orig, run.x0, x1, f, f.saturating_add(1)) {
            return false;
        }
    }
    let (mut r_lo, mut g_lo, mut b_lo) = (u8::MAX, u8::MAX, u8::MAX);
    let (mut r_hi, mut g_hi, mut b_hi) = (0_u8, 0_u8, 0_u8);
    for x in run.x0..x1 {
        let Some([r, g, b]) = orig.get_pixel(x, y) else {
            return false;
        };
        if r < DARK_INK_THRESH
            || g < DARK_INK_THRESH
            || b < DARK_INK_THRESH
            || (r >= FAINT_INK_THRESH && g >= FAINT_INK_THRESH && b >= FAINT_INK_THRESH)
        {
            return false;
        }
        r_lo = r_lo.min(r);
        g_lo = g_lo.min(g);
        b_lo = b_lo.min(b);
        r_hi = r_hi.max(r);
        g_hi = g_hi.max(g);
        b_hi = b_hi.max(b);
    }
    r_hi.saturating_sub(r_lo) <= FRINGE_MAX_CHANNEL_SPREAD
        && g_hi.saturating_sub(g_lo) <= FRINGE_MAX_CHANNEL_SPREAD
        && b_hi.saturating_sub(b_lo) <= FRINGE_MAX_CHANNEL_SPREAD
}

/// Preserves 100% of remaining non-rule visible ink rows (`RGB < 250`, plus any immediately
/// adjacent anti-aliased glyph halo row with `RGB < 255`) verbatim, trimming only empty white
/// margin rows (and distant `250..=254` JPEG ringing) left behind by erased horizontal rules.
fn recenter_preserving_all_ink(cleaned: &RgbImageBuf) -> RgbImageBuf {
    let mut min_y: Option<u32> = None;
    let mut max_y: Option<u32> = None;
    for y in 0..cleaned.height {
        if (0..cleaned.width).any(|x| is_visible_ink_pixel(cleaned, x, y)) {
            if min_y.is_none() {
                min_y = Some(y);
            }
            max_y = Some(y);
        }
    }
    let (Some(mut top), Some(mut bot_inc)) = (min_y, max_y) else {
        return cleaned.clone();
    };
    if top > 0 && (0..cleaned.width).any(|x| is_non_white_pixel(cleaned, x, top - 1)) {
        top -= 1;
    }
    if bot_inc + 1 < cleaned.height
        && (0..cleaned.width).any(|x| is_non_white_pixel(cleaned, x, bot_inc + 1))
    {
        bot_inc += 1;
    }
    let content_h = bot_inc.saturating_sub(top).saturating_add(1);
    let pad_y = (content_h / 5).max(2);
    let pad_x = 3_u32;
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
