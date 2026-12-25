//! Pure Sans-I/O reversible visual patch codec and opaque placeholder mask renderer.

mod render;

pub use render::{
    BoxLabelStatus, MIN_LEGIBLE_BOX_HEIGHT, MIN_LEGIBLE_BOX_WIDTH, MIN_LEGIBLE_LABEL_PX,
    MaskRenderReport, RenderedMaskBox, TextStyle, apply_opaque_mask, draw_text_clipped,
    fit_label_px_size, measure_text_width,
};

use super::{
    image_buf::{Rect, RgbImageBuf},
    num::u32_to_usize,
};
use crate::{Failure, Result};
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
        // Verify top-left pixel was actually opaquely masked (blue border or uniform fill).
        if !matches!(masked.get_pixel(x, y), Some([64, 156, 255] | [18, 22, 32])) {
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
