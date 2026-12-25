//! Pure Sans-I/O opaque mask renderer with pre-draw label width legibility verification.

use super::{RedactionRegion, coalesce_overlapping_rects};
use crate::{
    Failure, Result,
    domain::{
        image_buf::{Rect, RgbImageBuf},
        num::{f32_floor_clamped, f32_to_u8_clamped, u32_to_f32},
    },
};
use ab_glyph::{Font, FontRef, PxScale, ScaleFont, point};

/// Minimum mask box width (px) required before attempting to draw any placeholder label.
pub const MIN_LEGIBLE_BOX_WIDTH: u32 = 16;
/// Minimum mask box height (px) required before attempting to draw any placeholder label
/// (leaves room for the 2 px top accent border plus legible glyph height).
pub const MIN_LEGIBLE_BOX_HEIGHT: u32 = 14;
/// Minimum font size (px) considered legible for `[V<16hex>_<n>]` placeholder recovery.
pub const MIN_LEGIBLE_LABEL_PX: f32 = 10.0;
const MAX_LABEL_PX: f32 = 25.0;
const LABEL_PAD_X: u32 = 12;
const LABEL_TRACKING_PX: f32 = 1.4;
const PILL_INSET_X: u32 = 6;
const PILL_TEXT_PAD_X: u32 = 18;

/// Per-box legibility verdict returned by [`apply_opaque_mask`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoxLabelStatus {
    /// The complete placeholder label fits legibly inside `bbox` without horizontal clipping.
    Legible,
    /// Box is too small/narrow to render the placeholder legibly; masked opaquely without drawing
    /// a clipped reversible tag.
    OpaqueUnrecoverable,
}

/// Outcome of rendering one coalesced opaque mask box.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedMaskBox {
    pub bbox: Rect,
    pub pill_rect: Option<Rect>,
    pub placeholders: Vec<String>,
    pub status: BoxLabelStatus,
}

/// Aggregate legibility report returned by [`apply_opaque_mask`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MaskRenderReport {
    pub boxes: Vec<RenderedMaskBox>,
    pub unrecoverable_placeholders: Vec<String>,
}

impl MaskRenderReport {
    #[must_use]
    pub fn all_legible(&self) -> bool {
        self.unrecoverable_placeholders.is_empty()
    }
}

/// Visual rendering parameters for `ab_glyph` text rasterization.
#[derive(Clone, Copy, Debug)]
pub struct TextStyle {
    pub px_size: f32,
    pub clip: Rect,
    pub color: [u8; 3],
}

/// Measures the exact rendered pixel width (advance + rightmost glyph ink extent) of `text` at
/// `px_size` before drawing.
#[must_use]
pub fn measure_text_width(font: &FontRef<'_>, text: &str, px_size: f32) -> f32 {
    measure_tracked_width(font, text, px_size, 0.0)
}

fn measure_tracked_width(font: &FontRef<'_>, text: &str, px_size: f32, tracking: f32) -> f32 {
    if text.is_empty() || !px_size.is_finite() || px_size <= 0.0 {
        return 0.0;
    }
    let scaled = font.as_scaled(PxScale::from(px_size));
    let mut caret_x = 0.0_f32;
    let mut max_right = 0.0_f32;
    let mut prev_id = None;
    for ch in text.chars() {
        let gid = font.glyph_id(ch);
        if let Some(prev) = prev_id {
            caret_x += scaled.kern(prev, gid) + tracking;
        }
        let glyph = gid.with_scale_and_position(PxScale::from(px_size), point(caret_x, 0.0));
        if let Some(outlined) = font.outline_glyph(glyph) {
            max_right = max_right.max(outlined.px_bounds().max.x);
        }
        caret_x += scaled.h_advance(gid);
        max_right = max_right.max(caret_x);
        prev_id = Some(gid);
    }
    max_right.max(0.0)
}

/// Computes a legible font size (`>= MIN_LEGIBLE_LABEL_PX`) whose measured tracked label width fits
/// inside `box_rect` with horizontal padding, or returns `None` when it cannot fit legibly.
#[must_use]
pub fn fit_label_px_size(font: &FontRef<'_>, label: &str, box_rect: Rect) -> Option<f32> {
    if label.is_empty() {
        return None;
    }
    if box_rect.w <= MIN_LEGIBLE_BOX_WIDTH || box_rect.h < MIN_LEGIBLE_BOX_HEIGHT {
        return None;
    }
    let avail_w_u32 = box_rect.w.saturating_sub(LABEL_PAD_X.saturating_mul(2));
    if avail_w_u32 == 0 {
        return None;
    }
    let avail_w = u32_to_f32(avail_w_u32);
    let inner_h = pill_inner_height(box_rect.h);
    let max_fit_h = (u32_to_f32(inner_h) * 0.96).min(MAX_LABEL_PX);
    if max_fit_h < MIN_LEGIBLE_LABEL_PX {
        return None;
    }
    let desired_h = (u32_to_f32(inner_h) * 0.94).clamp(MIN_LEGIBLE_LABEL_PX, max_fit_h);
    let w_desired = measure_tracked_width(font, label, desired_h, LABEL_TRACKING_PX);
    if w_desired <= avail_w {
        return Some(desired_h);
    }
    if w_desired <= 0.0 || !w_desired.is_finite() {
        return None;
    }
    let scaled_h = desired_h * (avail_w / w_desired) * 0.96;
    if scaled_h >= MIN_LEGIBLE_LABEL_PX
        && measure_tracked_width(font, label, scaled_h, LABEL_TRACKING_PX) <= avail_w
    {
        return Some(scaled_h);
    }
    if measure_tracked_width(font, label, MIN_LEGIBLE_LABEL_PX, LABEL_TRACKING_PX) <= avail_w {
        return Some(MIN_LEGIBLE_LABEL_PX);
    }
    None
}

/// Renders opaque pairwise-disjoint mask boxes with white placeholder labels when the measured
/// label width fits legibly inside the box; boxes too narrow to fit legibly remain uniform solid
/// `[18, 22, 32]` (no accent stripe, no clipped tag) and are surfaced in [`MaskRenderReport`].
pub fn apply_opaque_mask(
    img: &mut RgbImageBuf,
    regions: &[RedactionRegion],
    ttf_bytes: &[u8],
) -> Result<MaskRenderReport> {
    let font = FontRef::try_from_slice(ttf_bytes).map_err(|_| Failure::Oracle)?;
    let mut clamped_pairs: Vec<(Rect, &str)> = Vec::with_capacity(regions.len());
    for reg in regions {
        let clamped = reg
            .bbox
            .clamp_to(img.width, img.height)
            .ok_or(Failure::Restore)?;
        clamped_pairs.push((clamped, reg.placeholder.as_str()));
    }
    let raw_rects: Vec<Rect> = clamped_pairs.iter().map(|(r, _)| *r).collect();
    let disjoint = coalesce_overlapping_rects(&raw_rects);
    let mut report = MaskRenderReport::default();

    for box_rect in disjoint {
        img.fill_rect(box_rect, [18, 22, 32]);
        let placeholders: Vec<String> = clamped_pairs
            .iter()
            .filter(|(r, ph)| !ph.is_empty() && r.intersects(box_rect))
            .map(|(_, ph)| (*ph).to_owned())
            .collect();
        if placeholders.is_empty() {
            report.boxes.push(RenderedMaskBox {
                bbox: box_rect,
                pill_rect: None,
                placeholders,
                status: BoxLabelStatus::Legible,
            });
            continue;
        }
        let label = placeholders.join(" / ");
        if let Some(text_h) = fit_label_px_size(&font, &label, box_rect) {
            let pill_rect = draw_legible_badge(img, &font, box_rect, &label, text_h)?;
            report.boxes.push(RenderedMaskBox {
                bbox: box_rect,
                pill_rect: Some(pill_rect),
                placeholders,
                status: BoxLabelStatus::Legible,
            });
        } else {
            report
                .unrecoverable_placeholders
                .extend(placeholders.iter().cloned());
            report.boxes.push(RenderedMaskBox {
                bbox: box_rect,
                pill_rect: None,
                placeholders,
                status: BoxLabelStatus::OpaqueUnrecoverable,
            });
        }
    }
    Ok(report)
}

/// Renders the 2 px blue accent stripe + tight-fit light inner pill `[244, 246, 250]` centered
/// inside the opaque dark navy box `[18, 22, 32]` with dark text `[15, 18, 28]` so OCR crops stay
/// well below `rec_max_w` (zero horizontal squishing on wide boxes) and read `[V<16hex>_n]` cleanly.
fn draw_legible_badge(
    img: &mut RgbImageBuf,
    font: &FontRef<'_>,
    box_rect: Rect,
    label: &str,
    text_h: f32,
) -> Result<Rect> {
    let border_h = box_rect.h.min(2);
    let border = Rect::new(box_rect.x, box_rect.y, box_rect.w, border_h)?;
    img.fill_rect(border, [64, 156, 255]);
    let (top_inset, bot_inset) = pill_vertical_insets(box_rect.h);
    let max_pill_w = box_rect.w.saturating_sub(PILL_INSET_X.saturating_mul(2)).max(1);
    let label_w = f32_floor_clamped(
        measure_tracked_width(font, label, text_h, LABEL_TRACKING_PX),
        max_pill_w,
    );
    let pill_w = label_w
        .saturating_add(PILL_TEXT_PAD_X.saturating_mul(2))
        .min(max_pill_w)
        .max(1);
    let pill_x = box_rect
        .x
        .saturating_add(box_rect.w.saturating_sub(pill_w) / 2);
    let pill_h = box_rect
        .h
        .saturating_sub(top_inset.saturating_add(bot_inset))
        .max(1);
    let pill_rect = Rect::new(pill_x, box_rect.y.saturating_add(top_inset), pill_w, pill_h)?;
    img.fill_rect(pill_rect, [244, 246, 250]);
    let pad_x = pill_rect
        .x
        .saturating_add(pill_rect.w.saturating_sub(label_w) / 2);
    let scaled = font.as_scaled(PxScale::from(text_h));
    let (ink_min_y, ink_max_y) = measure_ink_y_bounds(font, label, text_h);
    let ink_h = (ink_max_y - ink_min_y).max(1.0);
    let target_top = (u32_to_f32(pill_h) - ink_h).max(0.0) * 0.5;
    let baseline_y = u32_to_f32(pill_rect.y) + target_top - ink_min_y;
    let pad_y = f32_floor_clamped(baseline_y - scaled.ascent(), img.height);
    let style = TextStyle {
        px_size: text_h,
        clip: pill_rect,
        color: [15, 18, 28],
    };
    draw_text_tracked_clipped(img, font, pad_x, pad_y, label, style, LABEL_TRACKING_PX);
    Ok(pill_rect)
}

fn measure_ink_y_bounds(font: &FontRef<'_>, text: &str, px_size: f32) -> (f32, f32) {
    let mut min_y = f32::INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for ch in text.chars() {
        let glyph = font
            .glyph_id(ch)
            .with_scale_and_position(PxScale::from(px_size), point(0.0, 0.0));
        if let Some(outlined) = font.outline_glyph(glyph) {
            let b = outlined.px_bounds();
            min_y = min_y.min(b.min.y);
            max_y = max_y.max(b.max.y);
        }
    }
    if min_y.is_finite() && max_y.is_finite() && max_y > min_y {
        (min_y, max_y)
    } else {
        (-px_size * 0.72, px_size * 0.10)
    }
}

fn pill_vertical_insets(box_h: u32) -> (u32, u32) {
    if box_h >= 20 { (3, 3) } else { (2, 2) }
}

fn pill_inner_height(box_h: u32) -> u32 {
    let (top, bot) = pill_vertical_insets(box_h);
    box_h.saturating_sub(top.saturating_add(bot)).max(1)
}

/// Renders UTF-8 Cyrillic/Latin text with `ab_glyph` clipped inside `style.clip`.
pub fn draw_text_clipped(
    img: &mut RgbImageBuf,
    font: &FontRef<'_>,
    x: u32,
    y: u32,
    text: &str,
    style: TextStyle,
) {
    draw_text_tracked_clipped(img, font, x, y, text, style, 0.0);
}

fn draw_text_tracked_clipped(
    img: &mut RgbImageBuf,
    font: &FontRef<'_>,
    x: u32,
    y: u32,
    text: &str,
    style: TextStyle,
    tracking: f32,
) {
    let scaled = font.as_scaled(PxScale::from(style.px_size));
    let mut caret_x = u32_to_f32(x);
    let baseline = u32_to_f32(y) + scaled.ascent();
    let mut prev_id = None;
    for ch in text.chars() {
        let gid = font.glyph_id(ch);
        if let Some(prev) = prev_id {
            caret_x += scaled.kern(prev, gid) + tracking;
        }
        let glyph =
            gid.with_scale_and_position(PxScale::from(style.px_size), point(caret_x, baseline));
        if let Some(outlined) = font.outline_glyph(glyph) {
            let bounds = outlined.px_bounds();
            outlined.draw(|gx, gy, cov| {
                let px_f = bounds.min.x + u32_to_f32(gx);
                let py_f = bounds.min.y + u32_to_f32(gy);
                if px_f < 0.0 || py_f < 0.0 || cov <= 0.02 {
                    return;
                }
                let px = f32_floor_clamped(px_f, img.width);
                let py = f32_floor_clamped(py_f, img.height);
                if px >= style.clip.x
                    && px < style.clip.right()
                    && py >= style.clip.y
                    && py < style.clip.bottom()
                    && let Some(bg) = img.get_pixel(px, py)
                {
                    let a = cov.clamp(0.0, 1.0);
                    let inv = 1.0 - a;
                    let blend = [
                        f32_to_u8_clamped(f32::from(style.color[0]) * a + f32::from(bg[0]) * inv),
                        f32_to_u8_clamped(f32::from(style.color[1]) * a + f32::from(bg[1]) * inv),
                        f32_to_u8_clamped(f32::from(style.color[2]) * a + f32::from(bg[2]) * inv),
                    ];
                    img.set_pixel(px, py, blend);
                }
            });
        }
        caret_x += scaled.h_advance(gid);
        prev_id = Some(gid);
    }
}
