//! Pure Sans-I/O reversible visual patch codec and opaque placeholder mask renderer.

use super::{
    image_buf::{Rect, RgbImageBuf},
    num::{f32_floor_clamped, f32_to_u8_clamped, u32_to_f32, u32_to_usize},
};
use crate::{Failure, Result};
use ab_glyph::{Font, FontRef, PxScale, ScaleFont, point};
use broxy_vault::Zeroizing;
use std::collections::BTreeSet;

const RECORD_MAGIC: &[u8; 4] = b"BVW3";

/// One sensitive region sealed inside the local mlock Vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactionRegion {
    pub bbox: Rect,
    pub placeholder: String,
    pub original_text: String,
}

/// Merges any intersecting rectangles until all resulting boxes are pairwise disjoint.
/// Every input rectangle is 100% contained in exactly one returned box.
#[must_use]
pub fn coalesce_overlapping_rects(rects: &[Rect]) -> Vec<Rect> {
    let mut out: Vec<Rect> = Vec::with_capacity(rects.len());
    for &rect in rects {
        let mut merged = rect;
        while let Some(pos) = out.iter().position(|r| r.intersects(merged)) {
            let other = out.swap_remove(pos);
            merged = merged.union(other);
        }
        out.push(merged);
    }
    out.sort_by_key(|r| (r.y, r.x, r.w, r.h));
    out
}

fn validate_and_clamp_regions(img: &RgbImageBuf, regions: &[RedactionRegion]) -> Result<Vec<Rect>> {
    let mut clamped_rects = Vec::with_capacity(regions.len());
    let mut seen_placeholders = BTreeSet::new();
    for reg in regions {
        if !reg.placeholder.is_empty() && !seen_placeholders.insert(reg.placeholder.as_str()) {
            return Err(Failure::Restore);
        }
        let clamped = reg
            .bbox
            .clamp_to(img.width, img.height)
            .ok_or(Failure::Restore)?;
        clamped_rects.push(clamped);
    }
    Ok(clamped_rects)
}

/// Encodes disjoint coalesced RGB pixel patches + all unique placeholder/original texts into a zeroizing Vault record.
pub fn encode_regions(
    img: &RgbImageBuf,
    regions: &[RedactionRegion],
) -> Result<Zeroizing<Vec<u8>>> {
    if regions.is_empty() {
        return Err(Failure::Restore);
    }
    let clamped_rects = validate_and_clamp_regions(img, regions)?;
    let disjoint = coalesce_overlapping_rects(&clamped_rects);

    let mut out = Zeroizing::new(Vec::new());
    out.extend_from_slice(RECORD_MAGIC);
    out.extend_from_slice(&img.width.to_le_bytes());
    out.extend_from_slice(&img.height.to_le_bytes());
    let patch_count = u32::try_from(disjoint.len()).map_err(|_| Failure::Restore)?;
    out.extend_from_slice(&patch_count.to_le_bytes());
    for rect in &disjoint {
        let patch = img.crop(*rect)?;
        out.extend_from_slice(&rect.x.to_le_bytes());
        out.extend_from_slice(&rect.y.to_le_bytes());
        out.extend_from_slice(&rect.w.to_le_bytes());
        out.extend_from_slice(&rect.h.to_le_bytes());
        out.extend_from_slice(&patch.data);
    }
    let text_count = u32::try_from(regions.len()).map_err(|_| Failure::Restore)?;
    out.extend_from_slice(&text_count.to_le_bytes());
    for reg in regions {
        push_len_str(&mut out, &reg.placeholder)?;
        push_len_str(&mut out, &reg.original_text)?;
    }
    Ok(out)
}

fn push_len_str(buf: &mut Vec<u8>, s: &str) -> Result<()> {
    let len = u32::try_from(s.len()).map_err(|_| Failure::Restore)?;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

/// Renders opaque pairwise-disjoint mask boxes with white placeholder labels (`$реквизиты_компании_1` / `@O1`).
pub fn apply_opaque_mask(
    img: &mut RgbImageBuf,
    regions: &[RedactionRegion],
    ttf_bytes: &[u8],
) -> Result<()> {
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
    for box_rect in disjoint {
        img.fill_rect(box_rect, [18, 22, 32]);
        let border = Rect::new(box_rect.x, box_rect.y, box_rect.w, box_rect.h.min(2))?;
        img.fill_rect(border, [64, 156, 255]);
        let label = clamped_pairs
            .iter()
            .filter(|(r, ph)| !ph.is_empty() && r.intersects(box_rect))
            .map(|(_, ph)| *ph)
            .collect::<Vec<_>>()
            .join(" / ");
        let text_h = (u32_to_f32(box_rect.h) * 0.55).clamp(14.0, 26.0);
        let pad_x = box_rect.x.saturating_add(6);
        let pad_y = box_rect.y.saturating_add(
            box_rect
                .h
                .saturating_sub(f32_floor_clamped(text_h, box_rect.h))
                / 2,
        );
        let style = TextStyle {
            px_size: text_h,
            clip: box_rect,
            color: [255, 255, 255],
        };
        draw_text_clipped(img, &font, pad_x, pad_y, &label, style);
    }
    Ok(())
}

/// Verifies masked image invariants, restores every disjoint pixel patch byte-exact, and rehydrates reply text.
pub fn restore_regions(
    masked: &mut RgbImageBuf,
    vault_bytes: &[u8],
    reply: &str,
) -> Result<Zeroizing<String>> {
    let mut cursor = 0_usize;
    let magic = take_bytes(vault_bytes, &mut cursor, 4)?;
    if magic != RECORD_MAGIC {
        return Err(Failure::Restore);
    }
    let rec_w = take_u32(vault_bytes, &mut cursor)?;
    let rec_h = take_u32(vault_bytes, &mut cursor)?;
    if rec_w != masked.width || rec_h != masked.height {
        return Err(Failure::Restore);
    }
    let candidate = decode_and_blit_patches(masked, vault_bytes, &mut cursor)?;
    let mut replacements = decode_replacements(vault_bytes, &mut cursor)?;
    if cursor != vault_bytes.len() {
        return Err(Failure::Restore);
    }
    let restored_reply = replace_placeholders_single_pass(reply, &mut replacements);
    *masked = candidate;
    Ok(restored_reply)
}

fn decode_and_blit_patches(
    masked: &RgbImageBuf,
    vault_bytes: &[u8],
    cursor: &mut usize,
) -> Result<RgbImageBuf> {
    let patch_count = take_u32(vault_bytes, cursor)?;
    if patch_count == 0 {
        return Err(Failure::Restore);
    }
    let mut candidate = masked.clone();
    let mut seen_patches: Vec<Rect> = Vec::with_capacity(u32_to_usize(patch_count)?);
    for _ in 0..patch_count {
        let x = take_u32(vault_bytes, cursor)?;
        let y = take_u32(vault_bytes, cursor)?;
        let w = take_u32(vault_bytes, cursor)?;
        let h = take_u32(vault_bytes, cursor)?;
        let patch_rect = Rect::new(x, y, w, h)?;
        if patch_rect.clamp_to(masked.width, masked.height) != Some(patch_rect)
            || seen_patches.iter().any(|p| p.intersects(patch_rect))
        {
            return Err(Failure::Restore);
        }
        seen_patches.push(patch_rect);
        let patch_len = u32_to_usize(w)?
            .checked_mul(u32_to_usize(h)?)
            .and_then(|p| p.checked_mul(3))
            .ok_or(Failure::Restore)?;
        let patch_bytes = take_bytes(vault_bytes, cursor, patch_len)?;
        // Verify top-left mask border was actually opaque before restoring.
        if masked.get_pixel(x, y) != Some([64, 156, 255]) {
            return Err(Failure::Restore);
        }
        let patch_img = RgbImageBuf::from_raw(w, h, patch_bytes.to_vec())?;
        candidate.blit(x, y, &patch_img);
    }
    Ok(candidate)
}

fn decode_replacements(vault_bytes: &[u8], cursor: &mut usize) -> Result<Vec<(String, String)>> {
    let text_count = take_u32(vault_bytes, cursor)?;
    let mut replacements: Vec<(String, String)> = Vec::new();
    let mut seen_placeholders = BTreeSet::new();
    for _ in 0..text_count {
        let placeholder = take_string(vault_bytes, cursor)?;
        let original_text = take_string(vault_bytes, cursor)?;
        if !placeholder.is_empty() {
            if !seen_placeholders.insert(placeholder.clone()) {
                return Err(Failure::Restore);
            }
            replacements.push((placeholder, original_text));
        }
    }
    Ok(replacements)
}

fn replace_placeholders_single_pass(
    reply: &str,
    replacements: &mut [(String, String)],
) -> Zeroizing<String> {
    replacements.sort_by_key(|(ph, _)| std::cmp::Reverse(ph.len()));
    let mut out = Zeroizing::new(String::with_capacity(reply.len()));
    let mut pos = 0_usize;
    while let Some(rest) = reply.get(pos..) {
        if rest.is_empty() {
            break;
        }
        if let Some((ph, orig)) = replacements
            .iter()
            .find(|(ph, _)| !ph.is_empty() && rest.starts_with(ph.as_str()))
        {
            out.push_str(orig);
            pos += ph.len();
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            pos += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn take_bytes<'a>(buf: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = cursor.checked_add(len).ok_or(Failure::Restore)?;
    let slice = buf.get(*cursor..end).ok_or(Failure::Restore)?;
    *cursor = end;
    Ok(slice)
}

fn take_u32(buf: &[u8], cursor: &mut usize) -> Result<u32> {
    let bytes = take_bytes(buf, cursor, 4)?;
    let arr: [u8; 4] = bytes.try_into().map_err(|_| Failure::Restore)?;
    Ok(u32::from_le_bytes(arr))
}

fn take_string(buf: &[u8], cursor: &mut usize) -> Result<String> {
    let len = u32_to_usize(take_u32(buf, cursor)?)?;
    let bytes = take_bytes(buf, cursor, len)?;
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| Failure::Restore)
}

/// Visual rendering parameters for `ab_glyph` text rasterization.
#[derive(Clone, Copy, Debug)]
pub struct TextStyle {
    pub px_size: f32,
    pub clip: Rect,
    pub color: [u8; 3],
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
    let scaled = font.as_scaled(PxScale::from(style.px_size));
    let mut caret_x = u32_to_f32(x);
    let baseline = u32_to_f32(y) + scaled.ascent();
    let mut prev_id = None;
    for ch in text.chars() {
        let gid = font.glyph_id(ch);
        if let Some(prev) = prev_id {
            caret_x += scaled.kern(prev, gid);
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
