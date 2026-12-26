//! Pure Sans-I/O lossless vertical DBNet box de-overlapper.
//! Splits overlapping vertically-stacked DBNet boxes strictly along white (`>= 250` per channel,
//! preserving every visible ink pixel down to `RGB 249`) inter-line valleys ONLY when every pixel
//! excluded from `A ∪ B` is also white (`>= 250`), guaranteeing by induction that 100% of dark
//! and faint light-grey glyphs (`RGB 0..=249`) remain intact inside individual output crops.

use super::super::image_buf::{Rect, RgbImageBuf};

const MIN_DEOVERLAP_BOX_H: u32 = 8;
const MIN_WHITE_VALLEY_H: u32 = 2;
const FAINT_INK_THRESH: u8 = 250;

/// Returns `true` when pixel `(x, y)` differs from pure white `[255, 255, 255]`.
pub(super) fn is_non_white_pixel(img: &RgbImageBuf, x: u32, y: u32) -> bool {
    img.get_pixel(x, y)
        .is_some_and(|[r, g, b]| r < u8::MAX || g < u8::MAX || b < u8::MAX)
}

/// Returns `true` when every pixel in `[x0, x1) × [y0, y1)` is strictly `[255, 255, 255]`.
pub(super) fn rect_is_pure_white(
    img: &RgbImageBuf,
    x0: u32,
    x1: u32,
    y0: u32,
    y1: u32,
) -> bool {
    for y in y0..y1.min(img.height) {
        for x in x0..x1.min(img.width) {
            if is_non_white_pixel(img, x, y) {
                return false;
            }
        }
    }
    true
}

/// Returns `true` when pixel `(x, y)` has any channel below `250` (preserves dark and faint
/// light-grey/pastel text such as `RGB 200`, `230`, `235`, `249` while ignoring `250..=255`
/// high-quality JPEG background ringing).
pub(super) fn is_visible_ink_pixel(img: &RgbImageBuf, x: u32, y: u32) -> bool {
    img.get_pixel(x, y).is_some_and(|[r, g, b]| {
        r < FAINT_INK_THRESH || g < FAINT_INK_THRESH || b < FAINT_INK_THRESH
    })
}

/// Returns `true` when every pixel in `[x0, x1) × [y0, y1)` has all channels `>= 250`.
pub(super) fn rect_is_white_valley(
    img: &RgbImageBuf,
    x0: u32,
    x1: u32,
    y0: u32,
    y1: u32,
) -> bool {
    for y in y0..y1.min(img.height) {
        for x in x0..x1.min(img.width) {
            if is_visible_ink_pixel(img, x, y) {
                return false;
            }
        }
    }
    true
}

/// Clamps vertically overlapping adjacent DBNet boxes strictly at the center of a white
/// (`>= 2` consecutive rows with `0` pixels having any channel `< 250`) inter-line valley inside
/// their overlap, ONLY when every pixel excluded from `A ∪ B` also has all channels `>= 250`.
/// Refuses splitting on 1 px intra-glyph gaps (e.g., Cyrillic `ё`/`й` diacritics) or whenever no
/// `< 250` valley exists so faint glyphs (`RGB 0..=249`) are never cut across crops.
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
    if !excluded_strips_are_white(img, top, bot, split_y) {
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
        if !rect_is_white_valley(img, x0, x1, y, y.saturating_add(1)) {
            y = y.saturating_add(1);
            continue;
        }
        let start = y;
        while y < y1 && rect_is_white_valley(img, x0, x1, y, y.saturating_add(1)) {
            y = y.saturating_add(1);
        }
        let len = y.saturating_sub(start);
        if len >= MIN_WHITE_VALLEY_H && best.is_none_or(|(bs, be)| len > be.saturating_sub(bs)) {
            best = Some((start, y));
        }
    }
    best.map(|(s, e)| s.saturating_add(e.saturating_sub(s) / 2))
}

fn excluded_strips_are_white(img: &RgbImageBuf, top: Rect, bot: Rect, split_y: u32) -> bool {
    let max_w = img.width;
    let max_h = img.height;
    let top_bot = top.bottom().min(max_h);
    let top_left_ok =
        rect_is_white_valley(img, top.x, bot.x.min(top.right()).min(max_w), split_y, top_bot);
    let top_right_ok = rect_is_white_valley(
        img,
        bot.right().max(top.x).min(max_w),
        top.right().min(max_w),
        split_y,
        top_bot,
    );
    let bot_left_ok =
        rect_is_white_valley(img, bot.x, top.x.min(bot.right()).min(max_w), bot.y, split_y);
    let bot_right_ok = rect_is_white_valley(
        img,
        top.right().max(bot.x).min(max_w),
        bot.right().min(max_w),
        bot.y,
        split_y,
    );
    top_left_ok && top_right_ok && bot_left_ok && bot_right_ok
}
