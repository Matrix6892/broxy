//! Synthetic fictional Russian PII overlay + genuine PDF packager for Phase 2B blank forms.

use super::super::raster_clean::encode_clean_jpeg;
use crate::{
    Failure, Result,
    domain::{
        image_buf::{Rect, RgbImageBuf},
        num::f32_round_clamped,
        visual_vault::{TextStyle, draw_text_clipped},
    },
};
use ab_glyph::FontRef;
use broxy_ru_pii::domain::checksum::is_valid_snils;
use lopdf::{Dictionary, Document, Object, Stream, StringFormat, xref::XrefType};

const FICTIONAL_FIOS: [&str; 11] = [
    "Соколова Наталья Викторовна",
    "Волков Сергей Павлович",
    "Морозова Елена Дмитриевна",
    "Никитин Алексей Игоревич",
    "Орлова Марина Сергеевна",
    "Громов Дмитрий Олегович",
    "Лебедева Ольга Андреевна",
    "Крылов Максим Романович",
    "Тихонова Ирина Васильевна",
    "Белов Артем Николаевич",
    "Захарова Светлана Юрьевна",
];

const SHORT_GATE2_SPANS: [&str; 11] = [
    "Олег", "Анна", "Яна", "Иван", "Илья", "Вера", "Нина", "Глеб", "Петр", "Юрий", "Дима",
];

/// Purely synthetic fictional Russian PII bundle overlaid onto one Phase 2B form page.
#[derive(Clone, Debug)]
pub struct SyntheticFormOverlay {
    pub passport: String,
    pub short_span: String,
    pub visible_lines: Vec<String>,
    pub visible_canaries: Vec<String>,
}

/// Builds deterministic, 100% synthetic fictional Russian PII for form index `idx` (`0..11`).
pub fn build_synthetic_overlay_spec(idx: usize) -> Result<SyntheticFormOverlay> {
    let fio = (*FICTIONAL_FIOS
        .get(idx % FICTIONAL_FIOS.len())
        .ok_or(Failure::Oracle)?)
    .to_owned();
    let short_span = (*SHORT_GATE2_SPANS
        .get(idx % SHORT_GATE2_SPANS.len())
        .ok_or(Failure::Oracle)?)
    .to_owned();
    let mid = 560_u32 + u32::try_from(idx).unwrap_or(0);
    let snils = (0_u32..100)
        .map(|c| format!("901-234-{mid:03} {c:02}"))
        .find(|s| is_valid_snils(s, false))
        .ok_or(Failure::Oracle)?;
    let num = 612_340_u32 + u32::try_from(idx).unwrap_or(0) * 11;
    let passport = format!("45 10 {num:06}");

    let visible_lines = vec![
        format!("Заявитель: {fio}"),
        format!("СНИЛС: {snils}"),
        format!("Паспорт РФ: серия 45 10 номер {num:06}"),
        format!("Ответственный: {short_span}"),
    ];
    let surname = fio.split_whitespace().next().unwrap_or(&fio).to_owned();
    let visible_canaries = vec![surname, snils, format!("{num:06}"), short_span.clone()];
    Ok(SyntheticFormOverlay {
        passport,
        short_span,
        visible_lines,
        visible_canaries,
    })
}

/// Overlays a crisp white-backed form-entry panel carrying `overlay.visible_lines` onto a copy of
/// the real blank form raster and packages it into a genuine PDF 1.4 with `/Info` canary metadata
/// and a hidden `3 Tr` PDF text stream so PDF CDR must strip both metadata/text ops and pixels.
pub fn build_synthetic_filled_form_pdf(
    blank_page: &RgbImageBuf,
    width_pt: f64,
    height_pt: f64,
    overlay: &SyntheticFormOverlay,
    ttf_sans: &[u8],
) -> Result<(Vec<u8>, Vec<String>)> {
    let font = FontRef::try_from_slice(ttf_sans).map_err(|_| Failure::Oracle)?;
    let mut filled = blank_page.clone();

    let panel_x = 44_u32.min(filled.width.saturating_sub(20));
    let panel_w = 880_u32
        .min(filled.width.saturating_sub(panel_x.saturating_add(16)))
        .max(200);
    let base_y = 36_u32.min(filled.height.saturating_sub(20));
    let base_h = 256_u32
        .min(filled.height.saturating_sub(base_y.saturating_add(16)))
        .max(180);
    let panel_y = snap_edge_to_white_row(&filled, panel_x, panel_w, base_y, false);
    let panel_bottom = snap_edge_to_white_row(
        &filled,
        panel_x,
        panel_w,
        (base_y + base_h).min(filled.height.saturating_sub(4)),
        true,
    );
    let panel = Rect::new(
        panel_x,
        panel_y,
        panel_w,
        panel_bottom.saturating_sub(panel_y).max(base_h),
    )?;

    filled.fill_rect(panel, [255, 255, 255]);
    draw_panel_border(&mut filled, panel, [205, 205, 205]);

    for (i, line) in overlay.visible_lines.iter().enumerate() {
        let y = panel.y + 18 + u32::try_from(i).unwrap_or(0) * 58;
        draw_text_clipped(
            &mut filled,
            &font,
            panel.x + 20,
            y,
            line,
            TextStyle {
                px_size: 28.0,
                clip: panel,
                color: [15, 15, 15],
            },
        );
    }

    let info_canary = format!("CANARY_FORM_INFO_{}", overlay.short_span);
    let tr3_canary = format!("CANARY_FORM_TR3_{}", overlay.passport.replace(' ', ""));
    let pdf = wrap_filled_image_with_pdf_layer(
        &filled,
        width_pt,
        height_pt,
        &info_canary,
        &tr3_canary,
    )?;
    let mut all_canaries = overlay.visible_canaries.clone();
    all_canaries.push(info_canary);
    all_canaries.push(tr3_canary);
    Ok((pdf, all_canaries))
}

fn snap_edge_to_white_row(img: &RgbImageBuf, x0: u32, w: u32, start_y: u32, down: bool) -> u32 {
    let x1 = x0.saturating_add(w).min(img.width);
    let mut y = start_y.min(img.height.saturating_sub(1));
    for _ in 0..48_u32 {
        let mut dark = 0_u32;
        for x in x0..x1 {
            if let Some([r, g, b]) = img.get_pixel(x, y)
                && (r < 235 || g < 235 || b < 235)
            {
                dark += 1;
            }
        }
        if dark == 0 {
            return y;
        }
        if down {
            if y + 1 >= img.height {
                break;
            }
            y += 1;
        } else {
            if y == 0 {
                break;
            }
            y -= 1;
        }
    }
    start_y
}

fn draw_panel_border(img: &mut RgbImageBuf, rect: Rect, rgb: [u8; 3]) {
    let x1 = rect.right().saturating_sub(1);
    let y1 = rect.bottom().saturating_sub(1);
    for x in rect.x..rect.right() {
        img.set_pixel(x, rect.y, rgb);
        img.set_pixel(x, y1, rgb);
    }
    for y in rect.y..rect.bottom() {
        img.set_pixel(rect.x, y, rgb);
        img.set_pixel(x1, y, rgb);
    }
}

fn wrap_filled_image_with_pdf_layer(
    img: &RgbImageBuf,
    width_pt: f64,
    height_pt: f64,
    info_canary: &str,
    tr3_canary: &str,
) -> Result<Vec<u8>> {
    let jpeg = encode_clean_jpeg(img, 94)?;
    let mut doc = Document::with_version("1.4");
    doc.reference_table.cross_reference_type = XrefType::CrossReferenceTable;

    let mut img_dict = Dictionary::new();
    img_dict.set("Type", Object::Name(b"XObject".to_vec()));
    img_dict.set("Subtype", Object::Name(b"Image".to_vec()));
    img_dict.set("Width", Object::Integer(i64::from(img.width)));
    img_dict.set("Height", Object::Integer(i64::from(img.height)));
    img_dict.set("ColorSpace", Object::Name(b"DeviceRGB".to_vec()));
    img_dict.set("BitsPerComponent", Object::Integer(8));
    img_dict.set("Filter", Object::Name(b"DCTDecode".to_vec()));
    let img_id = doc.add_object(Object::Stream(Stream::new(img_dict, jpeg)));

    let mut font_dict = Dictionary::new();
    font_dict.set("Type", Object::Name(b"Font".to_vec()));
    font_dict.set("Subtype", Object::Name(b"Type1".to_vec()));
    font_dict.set("BaseFont", Object::Name(b"Helvetica".to_vec()));
    let font_id = doc.add_object(Object::Dictionary(font_dict));

    let w_pt = clamp_pt(width_pt, 595);
    let h_pt = clamp_pt(height_pt, 842);
    let content = format!(
        "q {w_pt} 0 0 {h_pt} 0 0 cm /Im0 Do Q\nBT /F1 10 Tf 3 Tr 1 0 0 1 20 20 Tm ({tr3_canary}) Tj ET\n"
    );
    let content_id = doc.add_object(Object::Stream(Stream::new(
        Dictionary::new(),
        content.into_bytes(),
    )));

    let mut xobj = Dictionary::new();
    xobj.set("Im0", Object::Reference(img_id));
    let mut fonts = Dictionary::new();
    fonts.set("F1", Object::Reference(font_id));
    let mut res = Dictionary::new();
    res.set("XObject", Object::Dictionary(xobj));
    res.set("Font", Object::Dictionary(fonts));

    let pages_id = doc.new_object_id();
    let mut page = Dictionary::new();
    page.set("Type", Object::Name(b"Page".to_vec()));
    page.set("Parent", Object::Reference(pages_id));
    page.set(
        "MediaBox",
        Object::Array(vec![0.into(), 0.into(), w_pt.into(), h_pt.into()]),
    );
    page.set("Resources", Object::Dictionary(res));
    page.set("Contents", Object::Reference(content_id));
    let page_id = doc.add_object(Object::Dictionary(page));

    let mut pages = Dictionary::new();
    pages.set("Type", Object::Name(b"Pages".to_vec()));
    pages.set("Kids", Object::Array(vec![Object::Reference(page_id)]));
    pages.set("Count", Object::Integer(1));
    doc.objects.insert(pages_id, Object::Dictionary(pages));

    let mut cat = Dictionary::new();
    cat.set("Type", Object::Name(b"Catalog".to_vec()));
    cat.set("Pages", Object::Reference(pages_id));
    let cat_id = doc.add_object(Object::Dictionary(cat));

    let mut info = Dictionary::new();
    info.set(
        "Author",
        Object::String(info_canary.as_bytes().to_vec(), StringFormat::Literal),
    );
    let info_id = doc.add_object(Object::Dictionary(info));

    doc.trailer.set("Root", Object::Reference(cat_id));
    doc.trailer.set("Info", Object::Reference(info_id));
    let mut out = Vec::new();
    doc.save_to(&mut out).map_err(|_| Failure::Export)?;
    Ok(out)
}

fn clamp_pt(val: f64, fallback: i64) -> i64 {
    if !val.is_finite() || val < 72.0 || val > 2400.0 {
        return fallback;
    }
    let rounded = f32_round_clamped(f64_to_f32_bounded(val), 2400);
    i64::from(rounded.max(72))
}

fn f64_to_f32_bounded(val: f64) -> f32 {
    // Integer + tenth precision without `as` casts.
    let mut whole = 0_u32;
    let mut rem = val;
    while rem >= 1.0 && whole < 2400 {
        rem -= 1.0;
        whole += 1;
    }
    crate::domain::num::u32_to_f32(whole) + if rem >= 0.5 { 0.5 } else { 0.0 }
}
