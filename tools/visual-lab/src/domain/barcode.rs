//! Pure Sans-I/O GOST R 56042-2014 payment QR decoder, DataMatrix parser, and 2D unreadable-pattern guard.

mod finder;

pub use finder::detect_unreadable_qr_patterns;

use super::image_buf::Rect;
use encoding_rs::{KOI8_R, WINDOWS_1251};

/// Supported barcode symbologies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarcodeKind {
    QrGostWin1251,
    QrGostUtf8,
    QrGostUtf8FallbackWin1251,
    QrGostKoi8R,
    QrGeneric,
    DataMatrixGs1,
    DataMatrixGeneric,
}

/// Decoded barcode payload with pixel bbox that must always be masked opaquely.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedBarcode {
    pub kind: BarcodeKind,
    pub bbox: Rect,
    pub decoded_text: String,
    pub guard_text: String,
}

/// Fail-closed barcode scan verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BarcodeVerdict {
    Clear(Vec<DecodedBarcode>),
    FailClosedCorruptPattern { suspected_boxes: Vec<Rect> },
}

/// Decodes QR payload per GOST R 56042-2014 (`ST00011` Win-1251, `ST00012` UTF-8 + Win-1251
/// fallback, `ST00013` KOI8-R) while preserving mixed alphanumeric+byte or numeric-only segments.
#[must_use]
pub fn decode_qr_gost_bytes(raw: &[u8], fallback_text: &str, bbox: Rect) -> DecodedBarcode {
    let (kind, text) = decode_qr_kind_and_text(raw, fallback_text);
    let guard_text = format_gost_for_gate(&text);
    DecodedBarcode {
        kind,
        bbox,
        decoded_text: text,
        guard_text,
    }
}

fn decode_qr_kind_and_text(raw: &[u8], fb: &str) -> (BarcodeKind, String) {
    let raw_utf8 = (!raw.is_empty())
        .then(|| std::str::from_utf8(raw).ok())
        .flatten();
    let clean_fb = !fb.is_empty() && !fb.contains('\u{FFFD}');
    let need_raw = !raw.is_empty() && (!clean_fb || raw_utf8.is_none());
    if raw.starts_with(b"ST00011") {
        return (
            BarcodeKind::QrGostWin1251,
            WINDOWS_1251.decode(raw).0.into_owned(),
        );
    }
    if raw.starts_with(b"ST00012") {
        return match raw_utf8 {
            Some(v) if fb_matches_utf8_bytes(fb, v) => (BarcodeKind::QrGostUtf8, fb.to_owned()),
            Some(v) => (BarcodeKind::QrGostUtf8, v.to_owned()),
            None => (
                BarcodeKind::QrGostUtf8FallbackWin1251,
                WINDOWS_1251.decode(raw).0.into_owned(),
            ),
        };
    }
    if raw.starts_with(b"ST00013") {
        return (BarcodeKind::QrGostKoi8R, KOI8_R.decode(raw).0.into_owned());
    }
    if fb.starts_with("ST00011") {
        let t = if need_raw {
            merge_gost_prefix(fb, &WINDOWS_1251.decode(raw).0)
        } else {
            fb.to_owned()
        };
        return (BarcodeKind::QrGostWin1251, t);
    }
    if fb.starts_with("ST00012") {
        return if need_raw {
            (
                BarcodeKind::QrGostUtf8FallbackWin1251,
                merge_gost_prefix(fb, &WINDOWS_1251.decode(raw).0),
            )
        } else {
            (BarcodeKind::QrGostUtf8, fb.to_owned())
        };
    }
    if fb.starts_with("ST00013") {
        let t = if need_raw {
            merge_gost_prefix(fb, &KOI8_R.decode(raw).0)
        } else {
            fb.to_owned()
        };
        return (BarcodeKind::QrGostKoi8R, t);
    }
    if clean_fb && (raw.is_empty() || raw_utf8.is_some()) {
        (BarcodeKind::QrGeneric, fb.to_owned())
    } else if let Some(v) = raw_utf8 {
        (BarcodeKind::QrGeneric, v.to_owned())
    } else if !raw.is_empty() {
        (
            BarcodeKind::QrGeneric,
            WINDOWS_1251.decode(raw).0.into_owned(),
        )
    } else {
        (BarcodeKind::QrGeneric, fb.to_owned())
    }
}

fn fb_matches_utf8_bytes(fb: &str, raw_utf8: &str) -> bool {
    !fb.is_empty()
        && !fb.contains('\u{FFFD}')
        && raw_utf8
            .chars()
            .filter(|c| !c.is_ascii())
            .all(|c| fb.contains(c))
}

fn merge_gost_prefix(fb: &str, seg: &str) -> String {
    let prefix = fb
        .get(..fb.find('|').unwrap_or_else(|| fb.len().min(7)))
        .unwrap_or("");
    if seg.starts_with(prefix) {
        seg.to_owned()
    } else if seg.starts_with('|') {
        format!("{prefix}{seg}")
    } else {
        format!("{prefix}|{seg}")
    }
}

/// Decodes DataMatrix (`ECC 200` / GS1 / Honest SIGN) payload into structured text for Gate 1 + Gate 2.
#[must_use]
pub fn decode_datamatrix_payload(raw_text: &str, bbox: Rect) -> DecodedBarcode {
    let cleaned = raw_text.trim_start_matches('\u{001D}');
    let is_gs1 = cleaned.starts_with("01")
        && cleaned.len() >= 18
        && cleaned
            .get(2..16)
            .is_some_and(|gtin| gtin.bytes().all(|b| b.is_ascii_digit()));
    let kind = if is_gs1 {
        BarcodeKind::DataMatrixGs1
    } else {
        BarcodeKind::DataMatrixGeneric
    };
    let readable = cleaned.replace('\u{001D}', " | ");
    DecodedBarcode {
        kind,
        bbox,
        decoded_text: readable.clone(),
        guard_text: format!("Маркировка DataMatrix: {readable}"),
    }
}

/// Formats GOST pipe-delimited `Key=Value` fields into natural Russian lines for Gate 1 + Gate 2.
#[must_use]
pub fn format_gost_for_gate(payload: &str) -> String {
    let mut lines = Vec::new();
    for part in payload.split('|') {
        let Some((key, val)) = part.split_once('=') else {
            continue;
        };
        let label = match key {
            "Name" => "Получатель",
            "PersonalAcc" => "р/с",
            "BankName" => "Банк",
            "BIC" => "БИК",
            "CorrespAcc" => "к/с",
            "PayeeINN" => "ИНН",
            "KPP" => "КПП",
            "LastName" => "Фамилия",
            "FirstName" => "Имя",
            "MiddleName" => "Отчество",
            "PayerAddress" => "Адрес",
            "Purpose" => "Назначение платежа",
            _ => key,
        };
        lines.push(format!("{label}: {val}"));
    }
    if lines.is_empty() {
        return payload.to_owned();
    }
    lines.join("\n")
}
