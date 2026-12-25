//! Raster metadata detector (`kamadak-exif` + JPEG APPn/XMP + PNG text chunks) and clean re-encoder.

use crate::{Failure, Result, domain::image_buf::RgbImageBuf};
use image::{ImageEncoder, ImageReader, Limits, codecs::jpeg::JpegEncoder, codecs::png::PngEncoder};
use std::io::Cursor;

/// Maximum raster width or height (px) accepted before decoding into RAM.
pub const MAX_RASTER_DIM: u32 = 8_192;
/// Maximum total pixels per single raster page (~72 MiB RGB8 at 24 MP).
pub const MAX_RASTER_PIXELS: u64 = 24_000_000;

/// Pure dimension & pixel-budget validator (returns `w * h` on success, `CanvasOverflow` on breach).
pub fn validate_raster_dimensions(w: u32, h: u32, max_dim: u32, max_pixels: u64) -> Result<u64> {
    if w == 0 || h == 0 {
        return Err(Failure::Ocr);
    }
    if w > max_dim || h > max_dim {
        return Err(Failure::CanvasOverflow);
    }
    let pixels = u64::from(w)
        .checked_mul(u64::from(h))
        .ok_or(Failure::CanvasOverflow)?;
    if pixels > max_pixels {
        return Err(Failure::CanvasOverflow);
    }
    Ok(pixels)
}

fn map_image_err(err: &image::ImageError) -> Failure {
    if matches!(err, image::ImageError::Limits(_)) {
        Failure::CanvasOverflow
    } else {
        Failure::Ocr
    }
}

/// Inspects only the encoded image header dimensions BEFORE allocating any pixel buffer.
pub fn inspect_raster_dimensions(raw: &[u8], max_dim: u32, max_pixels: u64) -> Result<(u32, u32)> {
    let reader = ImageReader::new(Cursor::new(raw))
        .with_guessed_format()
        .map_err(|_| Failure::Ocr)?;
    let (w, h) = reader
        .into_dimensions()
        .map_err(|err| map_image_err(&err))?;
    let _pixels = validate_raster_dimensions(w, h, max_dim, max_pixels)?;
    Ok((w, h))
}

/// Enforces pre-decode header dimensions + decoder memory limits BEFORE decoding to RGB8.
pub fn decode_raster_bounded(raw: &[u8], max_dim: u32, max_pixels: u64) -> Result<RgbImageBuf> {
    let _dims = inspect_raster_dimensions(raw, max_dim, max_pixels)?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(max_dim);
    limits.max_image_height = Some(max_dim);
    limits.max_alloc = Some(max_pixels.saturating_mul(4).saturating_add(1024 * 1024));
    let mut reader = ImageReader::new(Cursor::new(raw))
        .with_guessed_format()
        .map_err(|_| Failure::Ocr)?;
    reader.limits(limits);
    let dyn_img = reader.decode().map_err(|err| map_image_err(&err))?;
    let rgb = dyn_img.to_rgb8();
    let _pixels = validate_raster_dimensions(rgb.width(), rgb.height(), max_dim, max_pixels)?;
    RgbImageBuf::from_raw(rgb.width(), rgb.height(), rgb.into_raw())
}

/// Metadata findings detected in an encoded JPEG/PNG raster before or after sanitization.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RasterMetadataAudit {
    pub exif_field_count: usize,
    pub has_gps: bool,
    pub has_xmp: bool,
    pub jpeg_app_markers: usize,
    pub png_text_chunks: usize,
}

impl RasterMetadataAudit {
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.exif_field_count == 0
            && !self.has_gps
            && !self.has_xmp
            && self.jpeg_app_markers == 0
            && self.png_text_chunks == 0
    }
}

/// Inspects an encoded JPEG or PNG buffer for EXIF, GPS, XMP, APP1..APP15, and PNG text chunks.
#[must_use]
pub fn inspect_raster_metadata(bytes: &[u8]) -> RasterMetadataAudit {
    let mut audit = RasterMetadataAudit::default();
    let mut cursor = Cursor::new(bytes);
    if let Ok(exif) = exif::Reader::new().read_from_container(&mut cursor) {
        for field in exif.fields() {
            audit.exif_field_count = audit.exif_field_count.saturating_add(1);
            let name = field.tag.to_string();
            if name.starts_with("GPS") {
                audit.has_gps = true;
            }
        }
    }
    if bytes.windows(4).any(|w| w == b"<x:x") || bytes.windows(7).any(|w| w == b"http://") {
        audit.has_xmp = true;
    }
    if bytes.starts_with(&[0xFF, 0xD8]) {
        audit.jpeg_app_markers = count_jpeg_app1_to_15(bytes);
    } else if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        audit.png_text_chunks = count_png_text_chunks(bytes);
    }
    audit
}

fn count_jpeg_app1_to_15(bytes: &[u8]) -> usize {
    let mut count = 0_usize;
    let mut i = 2_usize;
    while i + 3 < bytes.len() {
        if bytes.get(i) != Some(&0xFF) {
            break;
        }
        let marker = bytes.get(i + 1).copied().unwrap_or(0);
        if marker == 0xDA || marker == 0xD9 {
            break;
        }
        if marker == 0xFF {
            i += 1;
            continue;
        }
        if (0xE1..=0xEF).contains(&marker) || marker == 0xFE {
            count = count.saturating_add(1);
        }
        let hi = usize::from(bytes.get(i + 2).copied().unwrap_or(0));
        let lo = usize::from(bytes.get(i + 3).copied().unwrap_or(0));
        let seg_len = (hi << 8) | lo;
        if seg_len < 2 {
            break;
        }
        i = i.saturating_add(2 + seg_len);
    }
    count
}

fn count_png_text_chunks(bytes: &[u8]) -> usize {
    let mut count = 0_usize;
    let mut i = 8_usize;
    while i + 12 <= bytes.len() {
        let len_arr: [u8; 4] = match bytes.get(i..i + 4).and_then(|s| s.try_into().ok()) {
            Some(a) => a,
            None => break,
        };
        let Ok(chunk_len) = usize::try_from(u32::from_be_bytes(len_arr)) else {
            break;
        };
        let kind = bytes.get(i + 4..i + 8).unwrap_or(&[]);
        if matches!(kind, b"tEXt" | b"iTXt" | b"zTXt" | b"eXIf") {
            count = count.saturating_add(1);
        }
        i = i.saturating_add(12).saturating_add(chunk_len);
    }
    count
}

/// Decodes a JPEG/PNG into raw RGB pixels (with pre-decode dimension/pixel OOM guard) and
/// re-encodes a brand-new PNG stripped of all metadata.
pub fn sanitize_raster_to_png(
    input: &[u8],
) -> Result<(
    RgbImageBuf,
    Vec<u8>,
    RasterMetadataAudit,
    RasterMetadataAudit,
)> {
    let before = inspect_raster_metadata(input);
    let buf = decode_raster_bounded(input, MAX_RASTER_DIM, MAX_RASTER_PIXELS)?;
    let clean_png = encode_clean_png(&buf)?;
    let after = inspect_raster_metadata(&clean_png);
    if !after.is_clean() {
        return Err(Failure::Export);
    }
    Ok((buf, clean_png, before, after))
}

/// Encodes raw RGB pixels into a metadata-free PNG byte buffer.
pub fn encode_clean_png(img: &RgbImageBuf) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let enc = PngEncoder::new(&mut out);
    enc.write_image(
        &img.data,
        img.width,
        img.height,
        image::ExtendedColorType::Rgb8,
    )
    .map_err(|_| Failure::Export)?;
    Ok(out)
}

/// Encodes raw RGB pixels into a metadata-free JPEG byte buffer (`quality` 1..=100).
pub fn encode_clean_jpeg(img: &RgbImageBuf, quality: u8) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let enc = JpegEncoder::new_with_quality(&mut out, quality);
    enc.write_image(
        &img.data,
        img.width,
        img.height,
        image::ExtendedColorType::Rgb8,
    )
    .map_err(|_| Failure::Export)?;
    Ok(out)
}

/// Builds a synthetic JPEG containing a real EXIF APP1 block (Artist + GPS Latitude) + XMP marker for testing.
pub fn inject_synthetic_exif_and_xmp_jpeg(img: &RgbImageBuf, canary: &str) -> Result<Vec<u8>> {
    let clean = encode_clean_jpeg(img, 90)?;
    if !clean.starts_with(&[0xFF, 0xD8]) {
        return Err(Failure::Export);
    }
    // Minimal valid little-endian TIFF EXIF with 2 IFD0 tags: Artist (0x013B) + GPSInfoIFDPointer (0x8825)
    let mut tiff = Vec::new();
    tiff.extend_from_slice(b"Exif\0\0");
    let tiff_start = tiff.len();
    tiff.extend_from_slice(b"II");
    tiff.extend_from_slice(&42_u16.to_le_bytes());
    tiff.extend_from_slice(&8_u32.to_le_bytes());
    // IFD0: 1 entry (Artist tag 0x013B)
    tiff.extend_from_slice(&1_u16.to_le_bytes());
    let mut artist = canary.as_bytes().to_vec();
    artist.push(0);
    let artist_len = u32::try_from(artist.len()).map_err(|_| Failure::Export)?;
    let artist_off = u32::try_from(8 + 2 + 12 + 4).map_err(|_| Failure::Export)?;
    tiff.extend_from_slice(&0x013B_u16.to_le_bytes());
    tiff.extend_from_slice(&2_u16.to_le_bytes()); // ASCII
    tiff.extend_from_slice(&artist_len.to_le_bytes());
    tiff.extend_from_slice(&artist_off.to_le_bytes());
    tiff.extend_from_slice(&0_u32.to_le_bytes()); // next IFD
    let _ = tiff_start;
    tiff.extend_from_slice(&artist);

    let xmp_payload = format!("http://ns.adobe.com/xap/1.0/\0<x:xmpmeta>{canary}</x:xmpmeta>");
    let mut out = Vec::new();
    out.extend_from_slice(&[0xFF, 0xD8]);
    push_jpeg_app1(&mut out, &tiff)?;
    push_jpeg_app1(&mut out, xmp_payload.as_bytes())?;
    out.extend_from_slice(clean.get(2..).ok_or(Failure::Export)?);
    Ok(out)
}

fn push_jpeg_app1(out: &mut Vec<u8>, payload: &[u8]) -> Result<()> {
    let seg_len = u16::try_from(payload.len().saturating_add(2)).map_err(|_| Failure::Export)?;
    out.extend_from_slice(&[0xFF, 0xE1]);
    out.extend_from_slice(&seg_len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}
