//! Pure Sans-I/O deterministic Zero-PII Cyrillic A4 synthetic document suite for Wave 3.

pub use super::synth_gfx::build_procedural_face;
use super::{
    image_buf::{Rect, RgbImageBuf},
    synth_gfx::{draw_blue_signature, draw_round_blue_stamp},
    visual_vault::{TextStyle, draw_text_clipped},
};
use crate::{Failure, Result};
use ab_glyph::FontRef;
use broxy_ru_pii::domain::checksum::{
    is_valid_bik, is_valid_correspondent_account, is_valid_inn_10, is_valid_oms_enp,
    is_valid_settlement_account, is_valid_snils, tax::compute_inn_10_check,
};

pub const A4_W: u32 = 1000;
pub const A4_H: u32 = 1400;

/// Owned system TTF buffers loaded once by `shell` and passed into pure `domain`.
pub struct FontPack {
    pub sans: Vec<u8>,
    pub serif: Vec<u8>,
    pub mono_bold: Vec<u8>,
}

/// One synthetic Wave 3 document with its ground-truth text lines, canaries, and key regions.
#[derive(Clone, Debug)]
pub struct SynthDocument {
    pub name: &'static str,
    pub image: RgbImageBuf,
    pub expected_lines: Vec<String>,
    pub canaries: Vec<String>,
    pub requisites_block: Option<Rect>,
    pub requisites_text: Option<String>,
}

/// Deterministic valid synthetic company tax/bank identifiers (100% synthetic, RF checksum valid).
pub struct SynthRequisites {
    pub org: &'static str,
    pub inn: String,
    pub kpp: &'static str,
    pub bik: &'static str,
    pub rs: String,
    pub ks: String,
    pub address: &'static str,
    pub accountant: &'static str,
}

pub fn synth_requisites() -> Result<SynthRequisites> {
    let prefix = [9, 9, 0, 1, 2, 3, 4, 5, 6];
    let check = compute_inn_10_check(&prefix);
    let inn: String = prefix
        .into_iter()
        .chain([check])
        .map(|d| char::from(b'0' + d))
        .collect();
    let bik = "044525999";
    let rs = solve_cbr_account(bik, "40702810000000123456", false)?;
    let ks = solve_cbr_account(bik, "30101810000000000999", true)?;
    if !is_valid_inn_10(&inn)
        || !is_valid_bik(bik)
        || !is_valid_settlement_account(bik, &rs)
        || !is_valid_correspondent_account(bik, &ks)
    {
        return Err(Failure::Oracle);
    }
    Ok(SynthRequisites {
        org: "ООО «Синтез-Тест»",
        inn,
        kpp: "770101001",
        bik,
        rs,
        ks,
        address: "г. Москва, ул. Тестовая, д. 12, оф. 405",
        accountant: "Петров Иван Николаевич",
    })
}

fn solve_cbr_account(bik: &str, template: &str, correspondent: bool) -> Result<String> {
    let bytes = template.as_bytes();
    if bytes.len() != 20 {
        return Err(Failure::Oracle);
    }
    for digit in b'0'..=b'9' {
        let mut cand = bytes.to_vec();
        if let Some(slot) = cand.get_mut(8) {
            *slot = digit;
        }
        let s = std::str::from_utf8(&cand).map_err(|_| Failure::Oracle)?;
        let ok = if correspondent {
            is_valid_correspondent_account(bik, s)
        } else {
            is_valid_settlement_account(bik, s)
        };
        if ok {
            return Ok(s.to_owned());
        }
    }
    Err(Failure::Oracle)
}

/// Generates a deterministic synthetic valid SNILS (`XXX-XXX-XXX YY`) or OMS ENP.
pub fn synth_snils() -> Result<String> {
    (0_u32..100)
        .map(|c| format!("901-234-567 {c:02}"))
        .find(|s| is_valid_snils(s, false))
        .ok_or(Failure::Oracle)
}

pub fn synth_oms() -> Result<String> {
    (0_u32..10)
        .map(|c| format!("770000123456789{c}"))
        .find(|s| is_valid_oms_enp(s))
        .ok_or(Failure::Oracle)
}

/// Scenario 1: Company invoice with full requisites block for reversible `$реквизиты_компании_1` / `@O1`.
pub fn build_invoice_doc(fonts: &FontPack) -> Result<SynthDocument> {
    let req = synth_requisites()?;
    let sans = FontRef::try_from_slice(&fonts.sans).map_err(|_| Failure::Oracle)?;
    let mono = FontRef::try_from_slice(&fonts.mono_bold).map_err(|_| Failure::Oracle)?;
    let mut img = RgbImageBuf::new(A4_W, A4_H, [255, 255, 255])?;

    let lines = vec![
        "Счет на оплату № 407-С от 15.10.2026".to_owned(),
        format!("Поставщик: {}", req.org),
        format!("ИНН {} КПП {}", req.inn, req.kpp),
        format!("БИК {} р/с {}", req.bik, req.rs),
        format!("к/с {}", req.ks),
        format!("Адрес: {}", req.address),
        format!("Главный бухгалтер: {}", req.accountant),
        "Назначение: Оплата лицензии программного обеспечения".to_owned(),
        "Итого к оплате: 120 000 руб. 00 коп. НДС 20%".to_owned(),
    ];

    let title = lines.first().ok_or(Failure::Oracle)?;
    draw_line(&mut img, &mono, (60, 70), 30.0, title)?;
    for (idx, line) in lines.iter().enumerate().skip(1) {
        let y = 140 + u32::try_from(idx).unwrap_or(0) * 62;
        draw_line(&mut img, &sans, (60, y), 28.0, line)?;
    }
    let requisites_block = Rect::new(50, 195, 890, 260)?;
    let requisites_text = format!(
        "{}, ИНН {}, КПП {}, БИК {}, р/с {}, к/с {}",
        req.org, req.inn, req.kpp, req.bik, req.rs, req.ks
    );
    let canaries = vec![
        req.inn.clone(),
        req.rs.clone(),
        req.ks.clone(),
        req.accountant.to_owned(),
    ];
    Ok(SynthDocument {
        name: "invoice_requisites",
        image: img,
        expected_lines: lines,
        canaries,
        requisites_block: Some(requisites_block),
        requisites_text: Some(requisites_text),
    })
}

/// Scenario 2: Payment document embedding real GOST QR (Win-1251 + UTF-8) and DataMatrix bitmaps.
pub fn build_payment_barcodes_doc(
    fonts: &FontPack,
    qr_win1251: &RgbImageBuf,
    qr_utf8: &RgbImageBuf,
    datamatrix: &RgbImageBuf,
) -> Result<SynthDocument> {
    let req = synth_requisites()?;
    let sans = FontRef::try_from_slice(&fonts.sans).map_err(|_| Failure::Oracle)?;
    let mut img = RgbImageBuf::new(A4_W, A4_H, [255, 255, 255])?;
    let lines = vec![
        "Платежный документ с кодами ГОСТ и маркировкой".to_owned(),
        format!("Получатель: {} ИНН {}", req.org, req.inn),
        "Сумма к перечислению: 45 500 руб. 00 коп.".to_owned(),
    ];
    for (i, line) in lines.iter().enumerate() {
        let y = 70 + u32::try_from(i).unwrap_or(0) * 64;
        draw_line(&mut img, &sans, (60, y), 28.0, line)?;
    }
    img.blit(70, 320, qr_win1251);
    img.blit(520, 320, qr_utf8);
    img.blit(320, 820, datamatrix);
    Ok(SynthDocument {
        name: "payment_qr_datamatrix",
        image: img,
        expected_lines: lines,
        canaries: vec![req.inn, req.rs],
        requisites_block: None,
        requisites_text: None,
    })
}

/// Scenario 3: Medical extract (323-FZ) with synthetic diagnosis, patient FIO, SNILS, OMS, blue wet stamp & signature.
pub fn build_medical_doc(fonts: &FontPack) -> Result<SynthDocument> {
    let snils = synth_snils()?;
    let oms = synth_oms()?;
    let serif = FontRef::try_from_slice(&fonts.serif).map_err(|_| Failure::Oracle)?;
    let mut img = RgbImageBuf::new(A4_W, A4_H, [255, 255, 255])?;
    let lines = vec![
        "Выписной эпикриз по форме 027/у".to_owned(),
        "Пациент: Смирнов Алексей Викторович".to_owned(),
        format!("СНИЛС: {snils}"),
        format!("Полис ОМС: {oms}"),
        "Диагноз МКБ-10: I11.9 Гипертоническая болезнь".to_owned(),
        "Рекомендовано наблюдение терапевта по месту жительства".to_owned(),
    ];
    for (i, line) in lines.iter().enumerate() {
        let y = 80 + u32::try_from(i).unwrap_or(0) * 68;
        draw_line(&mut img, &serif, (60, y), 28.0, line)?;
    }
    draw_round_blue_stamp(&mut img, 250, 760, 95);
    draw_blue_signature(&mut img, 560, 760);
    Ok(SynthDocument {
        name: "medical_323fz_stamp_sig",
        image: img,
        expected_lines: lines,
        canaries: vec!["Смирнов".to_owned(), snils, oms],
        requisites_block: None,
        requisites_text: None,
    })
}

/// Scenario 4a: Document embedding a zero-PII synthetic headshot for YuNet face detection positive test.
pub fn build_face_doc(
    fonts: &FontPack,
    face: &RgbImageBuf,
    name: &'static str,
) -> Result<SynthDocument> {
    let sans = FontRef::try_from_slice(&fonts.sans).map_err(|_| Failure::Oracle)?;
    let mut img = RgbImageBuf::new(A4_W, A4_H, [255, 255, 255])?;
    let lines = vec![
        "КАРТОЧКА СОТРУДНИКА (СИНТЕТИЧЕСКИЙ ТЕСТ)".to_owned(),
        "ФИО: Козлов Дмитрий Андреевич".to_owned(),
        "Отдел: Информационная безопасность".to_owned(),
    ];
    for (i, line) in lines.iter().enumerate() {
        let y = 70 + u32::try_from(i).unwrap_or(0) * 64;
        draw_line(&mut img, &sans, (60, y), 28.0, line)?;
    }
    let resized = face.resize_bilinear(320, 320)?;
    img.blit(80, 300, &resized);
    Ok(SynthDocument {
        name,
        image: img,
        expected_lines: lines,
        canaries: vec!["Козлов".to_owned()],
        requisites_block: None,
        requisites_text: None,
    })
}

/// Scenario 6: Clean public instruction with ZERO PII, ZERO stamps, ZERO faces, ZERO QR.
pub fn build_clean_public_doc(fonts: &FontPack) -> Result<SynthDocument> {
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
        let y = 90 + u32::try_from(i).unwrap_or(0) * 74;
        draw_line(&mut img, &sans, (70, y), 28.0, line)?;
    }
    Ok(SynthDocument {
        name: "clean_public_offer",
        image: img,
        expected_lines: lines,
        canaries: Vec::new(),
        requisites_block: None,
        requisites_text: None,
    })
}

fn draw_line(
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
