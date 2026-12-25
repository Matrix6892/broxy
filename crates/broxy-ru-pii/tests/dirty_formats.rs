//! Integration tests for consolidated real-world ugly Russian formats in `broxy-ru-pii`:
//! `windows-1251` ClientBank, `+2000` 1C PostgreSQL dates, Cyrillic/Latin homoglyphs,
//! zero-width evasion, and fail-closed binary magic detection (PDF/DICOM/PNG/ZIP-Office).

use broxy_ru_pii::{
    AuditDay, BinaryKind, RawBytesOutcome, RuEntityKind, RuPiiSession, SessionDictionaryBuilder,
    SourceEncoding,
};
use broxy_vault::{Vault, VaultConfig};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sample_session() -> Result<RuPiiSession, Box<dyn std::error::Error>> {
    let vault = Vault::new(VaultConfig::default())?;
    let mut builder = SessionDictionaryBuilder::new();
    builder.add_person(RuEntityKind::EmployeeName, "Иванов Иван Иванович")?;
    builder.add_organization("ООО «Вектор-Сервис»")?;
    Ok(RuPiiSession::new(vault, builder.build()?))
}

#[test]
fn binary_magic_headers_fail_closed() -> TestResult {
    let mut session = sample_session()?;
    let day = AuditDay::from_ymd(2026, 12, 19)?;

    let mut dicom = vec![0u8; 140];
    dicom
        .get_mut(128..132)
        .ok_or("short DICOM header")?
        .copy_from_slice(b"DICM");

    let traps: &[(&[u8], BinaryKind)] = &[
        (b"%PDF-1.7\n%synthetic\n", BinaryKind::Pdf),
        (&dicom, BinaryKind::Dicom),
        (b"\x89PNG\r\n\x1a\n\x00\x00", BinaryKind::Png),
        (b"\xFF\xD8\xFF\xE0JFIF", BinaryKind::Jpeg),
        (b"PK\x03\x04\x14\x00", BinaryKind::ZipOffice),
    ];

    for &(payload, expected) in traps {
        let outcome = session.pseudonymize_raw_bytes(payload, 100, day)?;
        assert_eq!(outcome, RawBytesOutcome::BinaryBlocked(expected));
    }
    Ok(())
}

#[test]
fn cp1251_client_bank_and_plus2000_1c_dates_pseudonymized() -> TestResult {
    let mut session = sample_session()?;
    let day = AuditDay::from_ymd(2026, 12, 19)?;

    // "1CClientBankExchange\nПлательщикИНН=7707083893\nИванову 4026-03-14" in genuine cp1251 bytes.
    let mut cp1251 = Vec::new();
    cp1251.extend_from_slice(b"1CClientBankExchange\n");
    cp1251.extend_from_slice(&[
        0xCF, 0xEB, 0xE0, 0xF2, 0xE5, 0xEB, 0xFC, 0xF9, 0xE8, 0xEA, 0xC8, 0xCD, 0xCD, b'=',
    ]);
    cp1251.extend_from_slice(b"7707083893\n");
    cp1251.extend_from_slice(&[0xC8, 0xE2, 0xE0, 0xED, 0xEE, 0xE2, 0xF3, b' ']);
    cp1251.extend_from_slice(b"4026-03-14");

    let outcome = session.pseudonymize_raw_bytes(&cp1251, 200, day)?;
    let RawBytesOutcome::Pseudonymized { decoded, output } = outcome else {
        return Err("expected text pseudonymization".into());
    };
    assert_eq!(decoded.source_encoding, SourceEncoding::Windows1251);
    assert!(decoded.is_client_bank);
    assert_eq!(decoded.dates_1c.len(), 1);
    assert_eq!(
        decoded
            .dates_1c
            .first()
            .ok_or("missing 1C date")?
            .normalized,
        "2026-03-14"
    );
    assert!(output.text.contains("2026-03-14"));
    assert!(!output.text.contains("7707083893"));
    assert!(!output.text.contains("Иванову"));
    assert!(output.replacements >= 2);
    Ok(())
}

#[test]
fn homoglyphs_and_zero_width_evasions_are_caught_on_exact_spans() -> TestResult {
    let mut session = sample_session()?;
    let day = AuditDay::from_ymd(2026, 12, 19)?;

    // Latin 'a', 'o', 'B', 'C' confusables inside Cyrillic + ZWSP inside valid INN-10.
    let obfuscated = "Оплата Ивaнoву по ИНН 7707\u{200B}083893 и ООО Bектop-Cервис без НДС";
    let res = session.pseudonymize_for_cloud(obfuscated, 300, day)?;

    assert!(
        !res.text.contains("Ивaнoву"),
        "homoglyph FIO leaked: {}",
        res.text
    );
    assert!(!res.text.contains("7707"), "ZWSP INN leaked: {}", res.text);
    assert!(
        !res.text.contains("Bектop"),
        "homoglyph org leaked: {}",
        res.text
    );
    assert!(res.text.contains("НДС"), "accounting term must survive");
    assert!(res.replacements >= 3);
    Ok(())
}
