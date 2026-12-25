//! Pure Sans-I/O emitted-PDF mask-box pixel variance audit and fail-closed verification tally.

use super::super::{
    image_buf::{Rect, RgbImageBuf},
    num::{f32_ceil_clamped, f32_round_clamped, u32_to_f32},
    visual_vault::{BoxLabelStatus, RenderedMaskBox},
};

const DARK_FILL_LUMA_MAX: u8 = 75;
const BRIGHT_PAPER_LUMA_MIN: u8 = 180;
const MAX_COLLAPSED_LUMA_VARIANCE: f64 = 256.0;

/// Pixel-integrity verification result across all redacted bounding boxes on an emitted page.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MaskPixelAudit {
    pub checked_boxes: usize,
    pub failed_boxes: usize,
    pub max_unlabeled_variance: f64,
    pub min_dark_fraction: f64,
}

impl Default for MaskPixelAudit {
    fn default() -> Self {
        Self {
            checked_boxes: 0,
            failed_boxes: 0,
            max_unlabeled_variance: 0.0,
            min_dark_fraction: 1.0,
        }
    }
}

/// Maps `rect` proportionally from `(src_w, src_h)` to `(dst_w, dst_h)` without `as` casts.
#[must_use]
pub fn map_rect_between_dims(
    rect: Rect,
    src_dims: (u32, u32),
    dst_dims: (u32, u32),
) -> Option<Rect> {
    let (src_w, src_h) = src_dims;
    let (dst_w, dst_h) = dst_dims;
    if src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 {
        return None;
    }
    let sx = u32_to_f32(dst_w) / u32_to_f32(src_w);
    let sy = u32_to_f32(dst_h) / u32_to_f32(src_h);
    let x0 = f32_round_clamped(u32_to_f32(rect.x) * sx, dst_w.saturating_sub(1));
    let y0 = f32_round_clamped(u32_to_f32(rect.y) * sy, dst_h.saturating_sub(1));
    let x1 = f32_round_clamped(u32_to_f32(rect.right()) * sx, dst_w).max(x0.saturating_add(1));
    let y1 = f32_round_clamped(u32_to_f32(rect.bottom()) * sy, dst_h).max(y0.saturating_add(1));
    Some(Rect {
        x: x0,
        y: y0,
        w: x1.saturating_sub(x0).max(1),
        h: y1.saturating_sub(y0).max(1),
    })
}

/// Verifies that every redacted bounding box in `emitted_page` (mapped from `(src_w, src_h)`)
/// retains solid opaque dark fill and collapsed luma variance (no unmasked paper or original text).
#[must_use]
pub fn verify_mask_boxes_pixels(
    emitted_page: &RgbImageBuf,
    src_w: u32,
    src_h: u32,
    boxes: &[RenderedMaskBox],
) -> MaskPixelAudit {
    let mut audit = MaskPixelAudit::default();
    if boxes.is_empty() {
        return audit;
    }
    if src_w == 0 || src_h == 0 || emitted_page.width == 0 || emitted_page.height == 0 {
        audit.checked_boxes = boxes.len();
        audit.failed_boxes = boxes.len();
        audit.min_dark_fraction = 0.0;
        return audit;
    }
    let sy = u32_to_f32(emitted_page.height) / u32_to_f32(src_h);
    for mbox in boxes {
        audit.checked_boxes = audit.checked_boxes.saturating_add(1);
        let Some(mapped) = map_rect_between_dims(
            mbox.bbox,
            (src_w, src_h),
            (emitted_page.width, emitted_page.height),
        ) else {
            audit.failed_boxes = audit.failed_boxes.saturating_add(1);
            continue;
        };
        let mapped_pill = mbox.pill_rect.and_then(|pr| {
            map_rect_between_dims(
                pr,
                (src_w, src_h),
                (emitted_page.width, emitted_page.height),
            )
        });
        let unlabeled = mbox.status == BoxLabelStatus::OpaqueUnrecoverable
            || mbox.placeholders.is_empty()
            || mapped_pill.is_none();
        let (ok, var, dark_frac) = match mapped_pill {
            Some(mp) if !unlabeled => inspect_labeled_pill_box(emitted_page, mapped, mp, sy),
            _ => inspect_unlabeled_box(emitted_page, mapped),
        };
        if unlabeled {
            audit.max_unlabeled_variance = audit.max_unlabeled_variance.max(var);
        }
        audit.min_dark_fraction = audit.min_dark_fraction.min(dark_frac);
        if !ok {
            audit.failed_boxes = audit.failed_boxes.saturating_add(1);
        }
    }
    audit
}

fn inspect_unlabeled_box(page: &RgbImageBuf, mapped: Rect) -> (bool, f64, f64) {
    let inset_x = if mapped.w >= 10 {
        2
    } else if mapped.w >= 5 {
        1
    } else {
        0
    };
    let inset_y = if mapped.h >= 6 {
        2
    } else if mapped.h >= 3 {
        1
    } else {
        0
    };
    let ix0 = mapped.x.saturating_add(inset_x);
    let ix1 = mapped.right().saturating_sub(inset_x).max(ix0 + 1);
    let iy0 = mapped.y.saturating_add(inset_y);
    let iy1 = mapped.bottom().saturating_sub(inset_y).max(iy0 + 1);
    let stats = sample_rect_luma(page, ix0, ix1, iy0, iy1);
    if stats.total == 0 {
        return (false, 0.0, 0.0);
    }
    let total_f = f64::from(stats.total);
    let mean = stats.sum / total_f;
    let variance = (stats.sum_sq / total_f - mean * mean).max(0.0);
    let dark_frac = f64::from(stats.dark_cnt) / total_f;
    let bright_frac = f64::from(stats.bright_cnt) / total_f;
    if ix1.saturating_sub(ix0) < 3 || iy1.saturating_sub(iy0) < 2 {
        return (mean <= 95.0 && bright_frac <= 0.25, variance, dark_frac);
    }
    let ok = mean <= 60.0 && variance <= MAX_COLLAPSED_LUMA_VARIANCE && dark_frac >= 0.80;
    (ok, variance, dark_frac)
}

/// Verifies a labeled badge box rendered as an opaque `[18, 22, 32]` dark frame enclosing an
/// exact `mapped_pill` `[244, 246, 250]` inner pill with dark placeholder text:
/// - Left and right dark wings outside `mapped_pill` MUST retain solid dark fill
///   (`dark_frac >= 0.65`, `mean <= 85.0`), and the interior bottom dark edge MUST stay dark
///   (`mean <= 110.0`, `dark_frac >= 0.55`), rejecting unmasked white paper immediately.
/// - Exact `mapped_pill` interior MUST retain uniform bright pill background (`bright_frac >= 0.35`,
///   collapsed bright luma variance `<= 256.0`).
fn inspect_labeled_pill_box(
    page: &RgbImageBuf,
    mapped: Rect,
    mapped_pill: Rect,
    sy: f32,
) -> (bool, f64, f64) {
    let top_bdr = f32_ceil_clamped(2.0 * sy, mapped.h)
        .saturating_add(1)
        .min(mapped.h.saturating_sub(1));
    let body_y0 = mapped.y.saturating_add(top_bdr);
    let body_y1 = mapped.bottom().saturating_sub(1).max(body_y0 + 1);

    let left_x0 = mapped.x.saturating_add(1).min(mapped_pill.x);
    let left_x1 = mapped_pill.x.saturating_sub(1).max(left_x0 + 1);
    let left_s = sample_rect_luma(page, left_x0, left_x1, body_y0, body_y1);

    let right_x0 = mapped_pill
        .right()
        .saturating_add(1)
        .min(mapped.right().saturating_sub(1));
    let right_x1 = mapped.right().saturating_sub(1).max(right_x0 + 1);
    let right_s = sample_rect_luma(page, right_x0, right_x1, body_y0, body_y1);

    let bot_y0 = mapped_pill
        .bottom()
        .min(mapped.bottom().saturating_sub(1));
    let bot_y1 = if mapped.bottom().saturating_sub(bot_y0) >= 2 {
        mapped.bottom().saturating_sub(1)
    } else {
        mapped.bottom().max(bot_y0 + 1)
    };
    let bot_s = sample_rect_luma(
        page,
        mapped.x.saturating_add(1),
        mapped.right().saturating_sub(1).max(mapped.x + 2),
        bot_y0,
        bot_y1,
    );

    let mut min_frame_dark = 1.0_f64;
    let mut frame_ok = true;
    for s in [&left_s, &right_s] {
        let (ok, df) = check_dark_strip(s, 85.0, 0.65);
        min_frame_dark = min_frame_dark.min(df);
        frame_ok &= ok;
    }
    let (bot_ok, bot_df) = check_dark_strip(&bot_s, 110.0, 0.55);
    min_frame_dark = min_frame_dark.min(bot_df);
    frame_ok &= bot_ok;

    let px_in = if mapped_pill.w >= 8 { 2 } else { 0 };
    let py_in = if mapped_pill.h >= 6 { 1 } else { 0 };
    let px0 = mapped_pill.x.saturating_add(px_in);
    let px1 = mapped_pill.right().saturating_sub(px_in).max(px0 + 1);
    let py0 = mapped_pill.y.saturating_add(py_in);
    let py1 = mapped_pill.bottom().saturating_sub(py_in).max(py0 + 1);
    let pill = sample_rect_luma(page, px0, px1, py0, py1);
    let pill_ok = if pill.total > 0 && pill.bright_cnt > 0 {
        let bf = f64::from(pill.bright_cnt) / f64::from(pill.total);
        let bm = pill.bright_sum / f64::from(pill.bright_cnt);
        let bvar = (pill.bright_sum_sq / f64::from(pill.bright_cnt) - bm * bm).max(0.0);
        bf >= 0.35 && bvar <= MAX_COLLAPSED_LUMA_VARIANCE
    } else {
        false
    };
    (frame_ok && pill_ok, 0.0, min_frame_dark)
}

fn check_dark_strip(s: &RectLumaStats, max_mean: f64, min_dark: f64) -> (bool, f64) {
    if s.total == 0 {
        return (false, 0.0);
    }
    let tf = f64::from(s.total);
    let m = s.sum / tf;
    let df = f64::from(s.dark_cnt) / tf;
    (m <= max_mean && df >= min_dark, df)
}

#[derive(Default)]
struct RectLumaStats {
    total: u32,
    sum: f64,
    sum_sq: f64,
    dark_cnt: u32,
    bright_cnt: u32,
    bright_sum: f64,
    bright_sum_sq: f64,
}

fn sample_rect_luma(
    page: &RgbImageBuf,
    x0: u32,
    x1: u32,
    y0: u32,
    y1: u32,
) -> RectLumaStats {
    let mut s = RectLumaStats::default();
    let ex1 = x1.min(page.width);
    let ey1 = y1.min(page.height);
    for y in y0..ey1 {
        for x in x0..ex1 {
            let Some([r, g, b]) = page.get_pixel(x, y) else {
                continue;
            };
            let luma_u16 = (u16::from(r) * 77 + u16::from(g) * 150 + u16::from(b) * 29) >> 8;
            let luma = u8::try_from(luma_u16.min(255)).unwrap_or(u8::MAX);
            let lf = f64::from(luma);
            s.total = s.total.saturating_add(1);
            s.sum += lf;
            s.sum_sq += lf * lf;
            if luma <= DARK_FILL_LUMA_MAX {
                s.dark_cnt = s.dark_cnt.saturating_add(1);
            }
            if luma >= BRIGHT_PAPER_LUMA_MIN {
                s.bright_cnt = s.bright_cnt.saturating_add(1);
                s.bright_sum += lf;
                s.bright_sum_sq += lf * lf;
            }
        }
    }
    s
}
