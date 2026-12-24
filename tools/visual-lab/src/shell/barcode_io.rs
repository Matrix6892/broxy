//! Pure-Rust barcode scanner & generator (`rxing` 0.9.4, Apache-2.0): GOST QR & DataMatrix.

use crate::{
    Failure, Result,
    domain::{
        barcode::{
            BarcodeVerdict, DecodedBarcode, decode_datamatrix_payload, decode_qr_gost_bytes,
            detect_unreadable_qr_patterns,
        },
        image_buf::{Rect, RgbImageBuf},
        num::{f32_ceil_clamped, f32_floor_clamped, u32_to_usize},
    },
};
use rxing::{
    BarcodeFormat, BinaryBitmap, DecodeHintValue, DecodeHints, EncodeHintValue, EncodeHints,
    Luma8LuminanceSource, Point, RXingResult, RXingResultMetadataType, RXingResultMetadataValue,
    Reader, Writer,
    common::{BitMatrix, GlobalHistogramBinarizer, HybridBinarizer},
    datamatrix::{DataMatrixReader, DataMatrixWriter},
    multi::{MultipleBarcodeReader, qrcode::QRCodeMultiReader},
    qrcode::{QRCodeReader, QRCodeWriter},
};

/// Scans an RGB image for all QR codes (multi + isolated island crops) and DataMatrix symbols,
/// plus fail-closed 2D unreadable QR pattern check outside `excluded_boxes` (e.g. detected faces).
pub fn scan_barcodes(img: &RgbImageBuf, excluded_boxes: &[Rect]) -> Result<BarcodeVerdict> {
    let mut found: Vec<DecodedBarcode> = Vec::new();
    let hints = DecodeHints::default().with(DecodeHintValue::TryHarder(true));

    // 1. Multi-QR pass on full page.
    let qr_source = Luma8LuminanceSource::new(img.to_luma(), img.width, img.height)
        .map_err(|_| Failure::Ocr)?;
    let mut qr_bitmap = BinaryBitmap::new(HybridBinarizer::new(qr_source));
    let mut multi = QRCodeMultiReader::default();
    if let Ok(results) = multi.decode_multiple_with_hints(&mut qr_bitmap, &hints) {
        for res in results {
            let bbox = qr_points_to_rect(res.getPoints(), img.width, img.height)?;
            let raw = extract_byte_segments(&res);
            push_unique(&mut found, decode_qr_gost_bytes(&raw, res.getText(), bbox));
        }
    }

    // 2. Dense ink-island proposal: isolates each QR / DataMatrix block cleanly from neighbors.
    let islands = find_dense_square_islands(img, excluded_boxes)?;
    let mut single_qr = QRCodeReader::new();
    let mut dm_reader = DataMatrixReader;
    for win in islands {
        if let Some(hit) = try_qr_crop(&mut single_qr, img, win, &hints)? {
            push_unique(&mut found, hit);
            continue;
        }
        if let Some(hit) = try_dm_crop(&mut dm_reader, img, win, &hints)? {
            push_unique(&mut found, hit);
        }
    }

    // 3. Fallback full-page DataMatrix check with decoded QRs masked white.
    if !found.iter().any(|b| {
        matches!(
            b.kind,
            crate::domain::barcode::BarcodeKind::DataMatrixGs1
                | crate::domain::barcode::BarcodeKind::DataMatrixGeneric
        )
    }) {
        let mut dm_img = img.clone();
        for qr in &found {
            if let Some(exp) = qr.bbox.expand(14, 14, dm_img.width, dm_img.height) {
                dm_img.fill_rect(exp, [255, 255, 255]);
            }
        }
        let full = Rect::new(0, 0, dm_img.width, dm_img.height)?;
        if let Some(hit) = try_dm_crop(&mut dm_reader, &dm_img, full, &hints)? {
            push_unique(&mut found, hit);
        }
    }

    // 4. Fail-closed check: any un-decoded 2D QR finder square outside decoded/face boxes blocks.
    let suspected = detect_unreadable_qr_patterns(img, &found, excluded_boxes);
    if !suspected.is_empty() {
        return Ok(BarcodeVerdict::FailClosedCorruptPattern {
            suspected_boxes: suspected,
        });
    }
    Ok(BarcodeVerdict::Clear(found))
}

fn find_dense_square_islands(img: &RgbImageBuf, excluded: &[Rect]) -> Result<Vec<Rect>> {
    let tile = 16_u32;
    let gw = img.width.div_ceil(tile);
    let gh = img.height.div_ceil(tile);
    let gw_u = u32_to_usize(gw)?;
    let gh_u = u32_to_usize(gh)?;
    let luma = img.to_luma();
    let w_u = u32_to_usize(img.width)?;
    let mut active = vec![false; gw_u * gh_u];
    for gy in 0..gh {
        for gx in 0..gw {
            let mut dark = 0_u32;
            let y1 = (gy * tile + tile).min(img.height);
            let x1 = (gx * tile + tile).min(img.width);
            for y in gy * tile..y1 {
                let row_off = u32_to_usize(y)? * w_u;
                for x in gx * tile..x1 {
                    if luma.get(row_off + u32_to_usize(x)?).copied().unwrap_or(255) < 140 {
                        dark = dark.saturating_add(1);
                    }
                }
            }
            if dark >= 24
                && let Some(slot) = active.get_mut(u32_to_usize(gy)? * gw_u + u32_to_usize(gx)?)
            {
                *slot = true;
            }
        }
    }
    let mut seen = vec![false; gw_u * gh_u];
    let mut stack = Vec::new();
    let mut islands = Vec::new();
    for sy in 0..gh_u {
        for sx in 0..gw_u {
            let idx = sy * gw_u + sx;
            if seen.get(idx).copied().unwrap_or(true) || !active.get(idx).copied().unwrap_or(false)
            {
                continue;
            }
            let (mut x0, mut y0, mut x1, mut y1) = (sx, sy, sx, sy);
            stack.push((sx, sy));
            if let Some(s) = seen.get_mut(idx) {
                *s = true;
            }
            while let Some((cx, cy)) = stack.pop() {
                x0 = x0.min(cx);
                y0 = y0.min(cy);
                x1 = x1.max(cx);
                y1 = y1.max(cy);
                for dy in -1_isize..=1 {
                    for dx in -1_isize..=1 {
                        if let (Some(nx), Some(ny)) =
                            (cx.checked_add_signed(dx), cy.checked_add_signed(dy))
                            && nx < gw_u
                            && ny < gh_u
                        {
                            let nidx = ny * gw_u + nx;
                            if !seen.get(nidx).copied().unwrap_or(true)
                                && active.get(nidx).copied().unwrap_or(false)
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
            let px0 = u32::try_from(x0).unwrap_or(0).saturating_mul(tile);
            let py0 = u32::try_from(y0).unwrap_or(0).saturating_mul(tile);
            let px1 = u32::try_from(x1 + 1)
                .unwrap_or(gw)
                .saturating_mul(tile)
                .min(img.width);
            let py1 = u32::try_from(y1 + 1)
                .unwrap_or(gh)
                .saturating_mul(tile)
                .min(img.height);
            let bw = px1.saturating_sub(px0);
            let bh = py1.saturating_sub(py0);
            if bw >= 64
                && bh >= 64
                && bw <= bh.saturating_mul(3)
                && bh <= bw.saturating_mul(3)
                && let Ok(raw) = Rect::new(px0, py0, bw, bh)
                && !excluded.iter().any(|e| e.iou(raw) > 0.3)
                && let Some(padded) = raw.expand(24, 24, img.width, img.height)
            {
                islands.push(padded);
            }
        }
    }
    Ok(islands)
}

fn push_unique(list: &mut Vec<DecodedBarcode>, item: DecodedBarcode) {
    let dup = list.iter().any(|e| {
        let overlap = e.bbox.iou(item.bbox) > 0.25
            || e.bbox.covered_by_ratio(item.bbox) > 0.5
            || item.bbox.covered_by_ratio(e.bbox) > 0.5;
        (overlap && e.decoded_text == item.decoded_text) || e.bbox.iou(item.bbox) > 0.65
    });
    if !dup {
        list.push(item);
    }
}

fn try_qr_crop(
    reader: &mut QRCodeReader,
    img: &RgbImageBuf,
    win: Rect,
    hints: &DecodeHints,
) -> Result<Option<DecodedBarcode>> {
    let crop = img.crop(win)?;
    let luma = crop.to_luma();
    let src1 = Luma8LuminanceSource::new(luma.clone(), crop.width, crop.height)
        .map_err(|_| Failure::Ocr)?;
    let mut bm1 = BinaryBitmap::new(HybridBinarizer::new(src1));
    let decoded = reader.decode_with_hints(&mut bm1, hints).or_else(|_| {
        let src2 = Luma8LuminanceSource::new(luma, crop.width, crop.height)?;
        let mut bm2 = BinaryBitmap::new(GlobalHistogramBinarizer::new(src2));
        reader.decode_with_hints(&mut bm2, hints)
    });
    let Ok(res) = decoded else {
        return Ok(None);
    };
    let local_rect = qr_points_to_rect(res.getPoints(), crop.width, crop.height)?;
    let global = Rect::new(
        win.x.saturating_add(local_rect.x),
        win.y.saturating_add(local_rect.y),
        local_rect.w,
        local_rect.h,
    )?;
    let clamped = global.clamp_to(img.width, img.height).ok_or(Failure::Ocr)?;
    let raw = extract_byte_segments(&res);
    Ok(Some(decode_qr_gost_bytes(&raw, res.getText(), clamped)))
}

fn try_dm_crop(
    reader: &mut DataMatrixReader,
    img: &RgbImageBuf,
    win: Rect,
    hints: &DecodeHints,
) -> Result<Option<DecodedBarcode>> {
    let crop = img.crop(win)?;
    let luma = crop.to_luma();
    let src1 = Luma8LuminanceSource::new(luma.clone(), crop.width, crop.height)
        .map_err(|_| Failure::Ocr)?;
    let mut bm1 = BinaryBitmap::new(HybridBinarizer::new(src1));
    let decoded = reader.decode_with_hints(&mut bm1, hints).or_else(|_| {
        let src2 = Luma8LuminanceSource::new(luma, crop.width, crop.height)?;
        let mut bm2 = BinaryBitmap::new(GlobalHistogramBinarizer::new(src2));
        reader.decode_with_hints(&mut bm2, hints)
    });
    let Ok(res) = decoded else {
        return Ok(None);
    };
    let local_rect = points_to_rect(res.getPoints(), crop.width, crop.height, 16)?;
    let global = Rect::new(
        win.x.saturating_add(local_rect.x),
        win.y.saturating_add(local_rect.y),
        local_rect.w,
        local_rect.h,
    )?;
    let clamped = global.clamp_to(img.width, img.height).ok_or(Failure::Ocr)?;
    Ok(Some(decode_datamatrix_payload(res.getText(), clamped)))
}

fn extract_byte_segments(res: &RXingResult) -> Vec<u8> {
    if let Some(RXingResultMetadataValue::ByteSegments(segs)) = res
        .getRXingResultMetadata()
        .get(&RXingResultMetadataType::BYTE_SEGMENTS)
    {
        let mut combined = Vec::new();
        for seg in segs {
            combined.extend_from_slice(seg);
        }
        return combined;
    }
    Vec::new()
}

fn qr_points_to_rect(points: &[Point], img_w: u32, img_h: u32) -> Result<Rect> {
    let base = points_to_rect(points, img_w, img_h, 0)?;
    let pad = (base.w.max(base.h) * 30 / 100).max(20);
    base.expand(pad, pad, img_w, img_h).ok_or(Failure::Ocr)
}

fn points_to_rect(points: &[Point], img_w: u32, img_h: u32, pad: u32) -> Result<Rect> {
    if points.is_empty() {
        return Rect::new(0, 0, img_w.min(64), img_h.min(64));
    }
    let (mut min_x, mut min_y, mut max_x, mut max_y) =
        (f32::INFINITY, f32::INFINITY, 0.0_f32, 0.0_f32);
    for p in points {
        min_x = min_x.min(p.x);
        min_y = min_y.min(p.y);
        max_x = max_x.max(p.x);
        max_y = max_y.max(p.y);
    }
    let x1 = f32_floor_clamped(min_x, img_w.saturating_sub(1));
    let y1 = f32_floor_clamped(min_y, img_h.saturating_sub(1));
    let x2 = f32_ceil_clamped(max_x, img_w).max(x1.saturating_add(1));
    let y2 = f32_ceil_clamped(max_y, img_h).max(y1.saturating_add(1));
    let raw = Rect::new(x1, y1, x2 - x1, y2 - y1)?;
    raw.expand(pad, pad, img_w, img_h).ok_or(Failure::Ocr)
}

/// Generates a crisp RGB QR code bitmap using `charset` (e.g. `"windows-1251"` or `"utf-8"`).
pub fn encode_qr_rgb(payload: &str, charset: &str, size: i32) -> Result<RgbImageBuf> {
    let hints = EncodeHints::default()
        .with(EncodeHintValue::CharacterSet(charset.to_owned()))
        .with(EncodeHintValue::ErrorCorrection("M".to_owned()))
        .with(EncodeHintValue::Margin("3".to_owned()));
    let matrix = QRCodeWriter
        .encode_with_hints(payload, &BarcodeFormat::QR_CODE, size, size, &hints)
        .map_err(|_| Failure::Oracle)?;
    bitmatrix_to_rgb(&matrix, 1, 0)
}

/// Generates a crisp RGB DataMatrix ECC 200 bitmap scaled by `scale` with white quiet zone.
pub fn encode_datamatrix_rgb(payload: &str, scale: u32, quiet: u32) -> Result<RgbImageBuf> {
    let matrix = DataMatrixWriter
        .encode(payload, &BarcodeFormat::DATA_MATRIX, 0, 0)
        .map_err(|_| Failure::Oracle)?;
    bitmatrix_to_rgb(&matrix, scale, quiet)
}

fn bitmatrix_to_rgb(matrix: &BitMatrix, scale: u32, quiet: u32) -> Result<RgbImageBuf> {
    let mw = matrix.getWidth();
    let mh = matrix.getHeight();
    let out_w = mw
        .checked_mul(scale)
        .and_then(|v| v.checked_add(quiet.saturating_mul(2)))
        .ok_or(Failure::Oracle)?;
    let out_h = mh
        .checked_mul(scale)
        .and_then(|v| v.checked_add(quiet.saturating_mul(2)))
        .ok_or(Failure::Oracle)?;
    let mut img = RgbImageBuf::new(out_w, out_h, [255, 255, 255])?;
    for y in 0..mh {
        for x in 0..mw {
            if matrix.get(x, y) {
                let rect = Rect::new(quiet + x * scale, quiet + y * scale, scale, scale)?;
                img.fill_rect(rect, [0, 0, 0]);
            }
        }
    }
    let _check = u32_to_usize(out_w)?;
    Ok(img)
}
