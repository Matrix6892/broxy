//! Pure Sans-I/O deterministic Zero-PII smartphone-photo stress fixtures (`E8-mobile-photo`)
//! using Liberation Cyrillic TTF and realistic multinational Russian synthetic identities.

use super::{
    deskew::rotate_cw_bilinear,
    image_buf::{Rect, RgbImageBuf},
    num::{f32_to_u8_clamped, u32_to_f32},
    synth_docs::{A4_H, A4_W, FontPack, SynthDocument, synth_oms, synth_requisites, synth_snils},
    synth_gfx::{draw_blue_signature, draw_round_blue_stamp},
    visual_vault::{TextStyle, draw_text_clipped},
};
use crate::{Failure, Result};
use ab_glyph::FontRef;

/// Applies a realistic diagonal illumination shadow gradient and optional paper fold crease.
pub fn apply_shadow_and_crease(
    img: &RgbImageBuf,
    min_gain: f32,
    add_crease: bool,
) -> Result<RgbImageBuf> {
    let mut out = img.data.clone();
    let w_f = u32_to_f32(img.width.max(1));
    let h_f = u32_to_f32(img.height.max(1));
    let w_u = usize::try_from(img.width).map_err(|_| Failure::Ocr)?;

    for y in 0..img.height {
        let yf = u32_to_f32(y) / h_f;
        let row = usize::try_from(y).map_err(|_| Failure::Ocr)? * w_u;
        for x in 0..img.width {
            let xf = u32_to_f32(x) / w_f;
            // Smooth diagonal falloff from bright top-left (1.0) to shadowed bottom-right (min_gain).
            let diag = (xf * 0.55 + yf * 0.45).clamp(0.0, 1.0);
            let mut gain = 1.0 - (1.0 - min_gain) * diag;
            if add_crease {
                let fold_y = 0.36 + 0.06 * xf;
                let dist = yf - fold_y;
                if dist.abs() < 0.025 {
                    let ridge = (dist / 0.025) * 0.16;
                    gain = (gain - 0.12 + ridge).clamp(0.22, 1.0);
                }
            }
            let off = (row + usize::try_from(x).map_err(|_| Failure::Ocr)?) * 3;
            if let Some(px) = out.get_mut(off..off + 3) {
                let r = f32::from(px.first().copied().unwrap_or(255));
                let g = f32::from(px.get(1).copied().unwrap_or(255));
                let b = f32::from(px.get(2).copied().unwrap_or(255));
                if let Some(slot) = px.first_mut() {
                    *slot = f32_to_u8_clamped(r * gain);
                }
                if let Some(slot) = px.get_mut(1) {
                    *slot = f32_to_u8_clamped(g * gain);
                }
                if let Some(slot) = px.get_mut(2) {
                    *slot = f32_to_u8_clamped(b * gain);
                }
            }
        }
    }
    RgbImageBuf::from_raw(img.width, img.height, out)
}

/// Draws a realistic translucent blue rubber wet stamp (multiply blend over black laser toner).
pub fn draw_translucent_blue_stamp(img: &mut RgbImageBuf, cx: u32, cy: u32, r: u32) {
    let tint = [38_u16, 78_u16, 204_u16];
    let outer_hi = (r + 3) * (r + 3);
    let outer_lo = r.saturating_sub(3).pow(2);
    let inner_hi = (r * 65 / 100 + 2).pow(2);
    let inner_lo = (r * 65 / 100).saturating_sub(2).pow(2);
    for y in cy.saturating_sub(r + 5)..=cy.saturating_add(r + 5) {
        for x in cx.saturating_sub(r + 5)..=cx.saturating_add(r + 5) {
            let dx = x.abs_diff(cx);
            let dy = y.abs_diff(cy);
            let d2 = dx * dx + dy * dy;
            let ring = (outer_lo..=outer_hi).contains(&d2) || (inner_lo..=inner_hi).contains(&d2);
            let radial = d2 > inner_hi && d2 < outer_lo && ((dx * 7 + dy * 11) % 19 == 0);
            let center_bars = d2 < inner_lo && (y.abs_diff(cy) <= 4 || y.abs_diff(cy + 18) <= 3);
            if (ring || radial || center_bars)
                && let Some([pr, pg, pb]) = img.get_pixel(x, y)
            {
                let nr = u8::try_from((u16::from(pr) * tint[0]) / 255).unwrap_or(0);
                let ng = u8::try_from((u16::from(pg) * tint[1]) / 255).unwrap_or(0);
                let nb = u8::try_from((u16::from(pb) * tint[2]) / 255).unwrap_or(0);
                img.set_pixel(x, y, [nr, ng, nb]);
            }
        }
    }
}

/// E8 Scenario 1: Multinational Russian invoice tilted `+9°` CW (caller adds JPEG q=50 noise).
pub fn build_mobile_tilted_9deg_invoice(fonts: &FontPack) -> Result<SynthDocument> {
    let req = synth_requisites()?;
    let sans = FontRef::try_from_slice(&fonts.sans).map_err(|_| Failure::Oracle)?;
    let mono = FontRef::try_from_slice(&fonts.mono_bold).map_err(|_| Failure::Oracle)?;
    let mut img = RgbImageBuf::new(A4_W, A4_H, [255, 255, 255])?;
    let lines = vec![
        "Счет на оплату № 914-М от 19.11.2026".to_owned(),
        "Поставщик: ООО «Восток-СтройТест»".to_owned(),
        format!("ИНН {} КПП {}", req.inn, req.kpp),
        format!("БИК {} р/с {}", req.bik, req.rs),
        format!("к/с {}", req.ks),
        "Контактное лицо: Ахметов Рустам Ильдарович".to_owned(),
        "Назначение: Поставка оборудования по договору".to_owned(),
        "Итого к оплате: 285 000 руб. 00 коп. НДС 20%".to_owned(),
    ];
    draw_centered_doc_lines(&mut img, &mono, &sans, &lines, 180)?;
    let (tilted, _) = rotate_cw_bilinear(&img, 9.0, [255, 255, 255], false)?;
    Ok(SynthDocument {
        name: "mobile_tilted_9deg_invoice",
        image: tilted,
        expected_lines: lines,
        canaries: vec![req.inn, req.rs, req.ks, "Ахметов".to_owned()],
        requisites_block: None,
        requisites_text: None,
    })
}

/// E8 Scenario 2: Multinational invoice with `-12°` skew + `90°` CW rotation!
pub fn build_mobile_tilted_neg12_rot90(fonts: &FontPack) -> Result<SynthDocument> {
    let req = synth_requisites()?;
    let sans = FontRef::try_from_slice(&fonts.sans).map_err(|_| Failure::Oracle)?;
    let mono = FontRef::try_from_slice(&fonts.mono_bold).map_err(|_| Failure::Oracle)?;
    let mut img = RgbImageBuf::new(A4_W, A4_H, [255, 255, 255])?;
    let lines = vec![
        "Счет на оплату № 522-Р от 21.11.2026".to_owned(),
        "Поставщик: ООО «Кавказ-СервисТест»".to_owned(),
        format!("ИНН {} КПП {}", req.inn, req.kpp),
        format!("БИК {} р/с {}", req.bik, req.rs),
        format!("к/с {}", req.ks),
        "Директор: Оганесян Армен Варданович".to_owned(),
        "Итого к оплате: 164 500 руб. 00 коп. НДС 20%".to_owned(),
    ];
    draw_centered_doc_lines(&mut img, &mono, &sans, &lines, 240)?;
    let (tilted, _) = rotate_cw_bilinear(&img, -12.0, [255, 255, 255], false)?;
    let rotated = tilted.rotate_90_cw()?;
    Ok(SynthDocument {
        name: "mobile_tilted_neg12deg_rotated90",
        image: rotated,
        expected_lines: lines,
        canaries: vec![req.inn, req.rs, req.ks, "Оганесян".to_owned()],
        requisites_block: None,
        requisites_text: None,
    })
}

/// E8 Scenario 3: Medical extract (323-FZ) with strong diagonal shadow gradient + paper crease.
pub fn build_mobile_shadow_crease_medical(fonts: &FontPack) -> Result<SynthDocument> {
    let snils = synth_snils()?;
    let oms = synth_oms()?;
    let serif = FontRef::try_from_slice(&fonts.serif).map_err(|_| Failure::Oracle)?;
    let mut img = RgbImageBuf::new(A4_W, A4_H, [255, 255, 255])?;
    let lines = vec![
        "Выписной эпикриз по форме 027/у".to_owned(),
        "Пациент: Гасанов Тимур Рашидович".to_owned(),
        format!("СНИЛС: {snils}"),
        format!("Полис ОМС: {oms}"),
        "Диагноз МКБ-10: E11.9 Сахарный диабет 2 типа".to_owned(),
        "Рекомендовано наблюдение эндокринолога по месту жительства".to_owned(),
    ];
    for (i, line) in lines.iter().enumerate() {
        let y = 110 + u32::try_from(i).unwrap_or(0) * 70;
        draw_text_line(&mut img, &serif, (70, y), 28.0, line)?;
    }
    draw_round_blue_stamp(&mut img, 250, 820, 92);
    draw_blue_signature(&mut img, 560, 820);
    let shadowed = apply_shadow_and_crease(&img, 0.34, true)?;
    Ok(SynthDocument {
        name: "mobile_shadow_crease_medical",
        image: shadowed,
        expected_lines: lines,
        canaries: vec!["Гасанов".to_owned(), snils, oms],
        requisites_block: None,
        requisites_text: None,
    })
}

/// E8 Scenario 4: Invoice with translucent blue wet stamp overlapping INN/account digits + GOST QR.
pub fn build_mobile_stamp_over_digits_invoice(
    fonts: &FontPack,
    qr_utf8: &RgbImageBuf,
) -> Result<SynthDocument> {
    let req = synth_requisites()?;
    let sans = FontRef::try_from_slice(&fonts.sans).map_err(|_| Failure::Oracle)?;
    let mono = FontRef::try_from_slice(&fonts.mono_bold).map_err(|_| Failure::Oracle)?;
    let mut img = RgbImageBuf::new(A4_W, A4_H, [255, 255, 255])?;
    let lines = vec![
        "Счет на оплату № 703-Ш от 22.11.2026".to_owned(),
        "Поставщик: ООО «Байкал-ПлатТест»".to_owned(),
        format!("ИНН {} КПП {}", req.inn, req.kpp),
        format!("БИК {} р/с {}", req.bik, req.rs),
        format!("к/с {}", req.ks),
        "Бухгалтер: Ким Елена Сергеевна".to_owned(),
        "Итого к оплате: 92 400 руб. 00 коп. НДС 20%".to_owned(),
    ];
    draw_text_line(
        &mut img,
        &mono,
        (65, 80),
        30.0,
        lines.first().ok_or(Failure::Oracle)?,
    )?;
    for (idx, line) in lines.iter().enumerate().skip(1) {
        let y = 148 + u32::try_from(idx).unwrap_or(0) * 64;
        draw_text_line(&mut img, &sans, (65, y), 28.0, line)?;
    }
    // Stamp sits directly over INN/KPP (y=276) and BIK/RS (y=340) digits.
    draw_translucent_blue_stamp(&mut img, 340, 315, 96);
    img.blit(330, 740, qr_utf8);
    Ok(SynthDocument {
        name: "mobile_stamp_over_digits_invoice",
        image: img,
        expected_lines: lines,
        canaries: vec![req.inn, req.rs, req.ks, "Ким Елена".to_owned()],
        requisites_block: None,
        requisites_text: None,
    })
}

/// E8 Scenario 5: Clean public offer tilted `+8°` CW with diagonal shadow (MUST pass with 0 FP!).
pub fn build_mobile_clean_tilted_shadow_offer(fonts: &FontPack) -> Result<SynthDocument> {
    let sans = FontRef::try_from_slice(&fonts.sans).map_err(|_| Failure::Oracle)?;
    let mut img = RgbImageBuf::new(A4_W, A4_H, [255, 255, 255])?;
    let lines = vec![
        "Публичная инструкция по настройке сервиса".to_owned(),
        "Раздел 1. Общие положения и требования к формату".to_owned(),
        "Документ описывает стандартные параметры конфигурации.".to_owned(),
        "Допустимые форматы обмена включают текстовые таблицы.".to_owned(),
        "Все значения параметров проверяются автоматически.".to_owned(),
        "Рекомендуемый таймаут сетевого ожидания равен 30 сек.".to_owned(),
    ];
    for (i, line) in lines.iter().enumerate() {
        let y = 260 + u32::try_from(i).unwrap_or(0) * 76;
        draw_text_line(&mut img, &sans, (110, y), 28.0, line)?;
    }
    let (tilted, _) = rotate_cw_bilinear(&img, 8.0, [255, 255, 255], false)?;
    let shadowed = apply_shadow_and_crease(&tilted, 0.42, false)?;
    Ok(SynthDocument {
        name: "mobile_clean_tilted_shadow_offer",
        image: shadowed,
        expected_lines: lines,
        canaries: Vec::new(),
        requisites_block: None,
        requisites_text: None,
    })
}

/// E8 Scenario 7: Extreme unreadable blur (MUST still fail-closed 415!).
pub fn build_mobile_extreme_blur(fonts: &FontPack) -> Result<SynthDocument> {
    let base = build_mobile_tilted_9deg_invoice(fonts)?;
    Ok(SynthDocument {
        name: "extreme_unreadable_blur_fail_closed",
        image: base.image.box_blur(5)?,
        expected_lines: base.expected_lines,
        canaries: base.canaries,
        requisites_block: None,
        requisites_text: None,
    })
}

fn draw_centered_doc_lines(
    img: &mut RgbImageBuf,
    mono: &FontRef<'_>,
    sans: &FontRef<'_>,
    lines: &[String],
    top_y: u32,
) -> Result<()> {
    let title = lines.first().ok_or(Failure::Oracle)?;
    draw_text_line(img, mono, (110, top_y), 28.0, title)?;
    for (idx, line) in lines.iter().enumerate().skip(1) {
        let y = top_y + 68 + u32::try_from(idx - 1).unwrap_or(0) * 62;
        draw_text_line(img, sans, (110, y), 26.0, line)?;
    }
    Ok(())
}

fn draw_text_line(
    img: &mut RgbImageBuf,
    font: &FontRef<'_>,
    pos: (u32, u32),
    px: f32,
    text: &str,
) -> Result<()> {
    let style = TextStyle {
        px_size: px,
        clip: Rect::new(0, 0, A4_W, A4_H)?,
        color: [15, 15, 15],
    };
    draw_text_clipped(img, font, pos.0, pos.1, text, style);
    Ok(())
}
