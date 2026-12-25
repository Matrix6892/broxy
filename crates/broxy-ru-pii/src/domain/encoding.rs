//! Lossless Windows-1251 decoder, fail-closed binary magic detector, and 1C +2000-year date normalizer.

/// Known binary payload kinds that may embed burned-in PHI/PII pixels or archives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryKind {
    Pdf,
    Dicom,
    Png,
    Jpeg,
    Tiff,
    ZipOffice,
}

impl BinaryKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pdf => "PDF",
            Self::Dicom => "DICOM",
            Self::Png => "PNG",
            Self::Jpeg => "JPEG",
            Self::Tiff => "TIFF",
            Self::ZipOffice => "ZIP_OFFICE",
        }
    }
}

/// Detected input character encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceEncoding {
    Utf8,
    Windows1251,
}

impl SourceEncoding {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Utf8 => "utf-8",
            Self::Windows1251 => "windows-1251",
        }
    }
}

/// Records a 1C PostgreSQL `+2000`-year date rewrite (e.g., `4026-03-14` -> `2026-03-14`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Date1cMapping {
    pub original: String,
    pub normalized: String,
    pub byte_start: usize,
    pub byte_end: usize,
}

/// Result of decoding raw input bytes before lexical scanning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedText {
    pub text: String,
    pub source_encoding: SourceEncoding,
    pub is_client_bank: bool,
    pub dates_1c: Vec<Date1cMapping>,
}

/// Fail-closed outcome of raw byte inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedInput {
    BinaryBlocked(BinaryKind),
    Text(DecodedText),
}

// Official Windows-1251 mapping for bytes 0x80..=0xFF.
const CP1251_HIGH: [char; 128] = [
    '\u{0402}', '\u{0403}', '\u{201A}', '\u{0453}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{20AC}', '\u{2030}', '\u{0409}', '\u{2039}', '\u{040A}', '\u{040C}', '\u{040B}', '\u{040F}',
    '\u{0452}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{FFFD}', '\u{2122}', '\u{0459}', '\u{203A}', '\u{045A}', '\u{045C}', '\u{045B}', '\u{045F}',
    '\u{00A0}', '\u{040E}', '\u{045E}', '\u{0408}', '\u{00A4}', '\u{0490}', '\u{00A6}', '\u{00A7}',
    '\u{0401}', '\u{00A9}', '\u{0404}', '\u{00AB}', '\u{00AC}', '\u{00AD}', '\u{00AE}', '\u{0407}',
    '\u{00B0}', '\u{00B1}', '\u{0406}', '\u{0456}', '\u{0491}', '\u{00B5}', '\u{00B6}', '\u{00B7}',
    '\u{0451}', '\u{2116}', '\u{0454}', '\u{00BB}', '\u{0458}', '\u{0405}', '\u{0455}', '\u{0457}',
    '\u{0410}', '\u{0411}', '\u{0412}', '\u{0413}', '\u{0414}', '\u{0415}', '\u{0416}', '\u{0417}',
    '\u{0418}', '\u{0419}', '\u{041A}', '\u{041B}', '\u{041C}', '\u{041D}', '\u{041E}', '\u{041F}',
    '\u{0420}', '\u{0421}', '\u{0422}', '\u{0423}', '\u{0424}', '\u{0425}', '\u{0426}', '\u{0427}',
    '\u{0428}', '\u{0429}', '\u{042A}', '\u{042B}', '\u{042C}', '\u{042D}', '\u{042E}', '\u{042F}',
    '\u{0430}', '\u{0431}', '\u{0432}', '\u{0433}', '\u{0434}', '\u{0435}', '\u{0436}', '\u{0437}',
    '\u{0438}', '\u{0439}', '\u{043A}', '\u{043B}', '\u{043C}', '\u{043D}', '\u{043E}', '\u{043F}',
    '\u{0440}', '\u{0441}', '\u{0442}', '\u{0443}', '\u{0444}', '\u{0445}', '\u{0446}', '\u{0447}',
    '\u{0448}', '\u{0449}', '\u{044A}', '\u{044B}', '\u{044C}', '\u{044D}', '\u{044E}', '\u{044F}',
];

/// Checks magic bytes for binary containers carrying potential burned-in PHI.
#[must_use]
pub fn detect_binary(bytes: &[u8]) -> Option<BinaryKind> {
    if bytes.starts_with(b"%PDF-") {
        return Some(BinaryKind::Pdf);
    }
    if bytes.get(128..132) == Some(b"DICM") {
        return Some(BinaryKind::Dicom);
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some(BinaryKind::Png);
    }
    if bytes.starts_with(b"\xFF\xD8\xFF") {
        return Some(BinaryKind::Jpeg);
    }
    if bytes.starts_with(b"II*\x00") || bytes.starts_with(b"MM\x00*") {
        return Some(BinaryKind::Tiff);
    }
    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
    {
        return Some(BinaryKind::ZipOffice);
    }
    None
}

/// Decodes Windows-1251 bytes into a UTF-8 `String` without failing or panicking.
#[must_use]
pub fn decode_cp1251(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        if b < 0x80 {
            out.push(char::from(b));
        } else {
            let idx = usize::from(b - 0x80);
            let ch = CP1251_HIGH.get(idx).copied().unwrap_or('\u{FFFD}');
            out.push(ch);
        }
    }
    out
}

/// Decodes raw bytes with fail-closed binary detection and UTF-8 / cp1251 selection.
#[must_use]
pub fn decode_bytes(bytes: &[u8]) -> DecodedInput {
    if let Some(kind) = detect_binary(bytes) {
        return DecodedInput::BinaryBlocked(kind);
    }
    let (raw_text, source_encoding) = match std::str::from_utf8(bytes) {
        Ok(valid) => (valid.to_owned(), SourceEncoding::Utf8),
        Err(_) => (decode_cp1251(bytes), SourceEncoding::Windows1251),
    };
    let is_client_bank = raw_text.starts_with("1CClientBankExchange")
        || raw_text.contains("\n1CClientBankExchange");
    let (text, dates_1c) = normalize_1c_dates(&raw_text);
    DecodedInput::Text(DecodedText {
        text,
        source_encoding,
        is_client_bank,
        dates_1c,
    })
}

/// Normalizes 1C PostgreSQL `+2000`-year timestamps (`4026-03-14` -> `2026-03-14`).
#[must_use]
pub fn normalize_1c_dates(input: &str) -> (String, Vec<Date1cMapping>) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut mappings = Vec::new();
    let mut cursor = 0;
    let mut i = 0;

    while i + 10 <= bytes.len() {
        if let Some(rewritten) = parse_plus2000_date(bytes, i) {
            if let Some(prefix) = input.get(cursor..i) {
                out.push_str(prefix);
            }
            let original = input.get(i..i + 10).unwrap_or_default().to_owned();
            mappings.push(Date1cMapping {
                original,
                normalized: rewritten.clone(),
                byte_start: i,
                byte_end: i + 10,
            });
            out.push_str(&rewritten);
            cursor = i + 10;
            i += 10;
        } else {
            i += 1;
        }
    }

    if let Some(tail) = input.get(cursor..) {
        out.push_str(tail);
    }
    (out, mappings)
}

fn parse_plus2000_date(bytes: &[u8], start: usize) -> Option<String> {
    if start > 0 && bytes.get(start - 1).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    if bytes.get(start + 10).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let slice = bytes.get(start..start + 10)?;
    if slice.get(4) != Some(&b'-') || slice.get(7) != Some(&b'-') {
        return None;
    }
    let year = parse_ascii_digits(slice.get(0..4)?)?;
    let month = parse_ascii_digits(slice.get(5..7)?)?;
    let day = parse_ascii_digits(slice.get(8..10)?)?;
    if !(3900..=4100).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let fixed_year = year - 2000;
    Some(format!("{fixed_year:04}-{month:02}-{day:02}"))
}

fn parse_ascii_digits(slice: &[u8]) -> Option<u32> {
    let mut val = 0u32;
    for &b in slice {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val * 10 + u32::from(b - b'0');
    }
    Some(val)
}
