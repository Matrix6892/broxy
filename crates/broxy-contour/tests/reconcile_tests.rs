use broxy_contour::{
    AnomalyKind, ClassificationPolicy, Kopecks, LedgerEntry, LedgerSide, ReconcileConfig, VatRate,
    reconcile_ledgers,
    shell::io::{inspect_odata_metadata_file, reconcile_ledger_files},
};
use std::fs;

fn entry(
    cp: &str,
    doc: &str,
    day: i32,
    acc: &str,
    rubles: &str,
    vat_rate: VatRate,
    vat_rubles: &str,
) -> LedgerEntry {
    LedgerEntry::new(
        cp,
        doc,
        day,
        acc,
        Kopecks::from_rubles_str(rubles).unwrap(),
        vat_rate,
        Kopecks::from_rubles_str(vat_rubles).unwrap(),
    )
    .unwrap()
}

#[test]
fn exact_kopeck_math_avoids_float_drift_and_verifies_russian_vat() {
    let a = Kopecks::from_rubles_str("0.10").unwrap();
    let b = Kopecks::from_rubles_str("0.20").unwrap();
    let c = Kopecks::from_rubles_str("0.30").unwrap();
    assert_eq!(a.checked_add(b).unwrap(), c);
    assert_eq!(c.to_string(), "0.30");

    let neg = Kopecks::from_rubles_str("-42.05").unwrap();
    assert_eq!(neg.raw(), -4205);
    assert_eq!(neg.to_string(), "-42.05");

    // 120.00 RUB @ VAT 20% => exact 20.00 RUB
    let vat20 = VatRate::Vat20
        .expected_inclusive_vat(Kopecks::from_rubles_str("120.00").unwrap())
        .unwrap();
    assert_eq!(vat20.raw(), 2000);

    // 105.00 RUB @ USN VAT 5% => exact 5.00 RUB
    let vat5 = VatRate::Vat5
        .expected_inclusive_vat(Kopecks::from_rubles_str("105.00").unwrap())
        .unwrap();
    assert_eq!(vat5.raw(), 500);

    // Overflow & invalid decimal rejected cleanly
    assert!(Kopecks::new(i64::MAX).checked_add(Kopecks::new(1)).is_err());
    assert!(Kopecks::from_rubles_str("12.345").is_err());
}

#[test]
fn detects_amount_vat_missing_duplicate_and_date_skew_without_leaking_names() {
    let secret_cp_a = "ООО Ромашка-Секрет ИНН 7701234567";
    let secret_cp_b = "АО Вектор-Мед ИНН 7807654321";

    let internal = vec![
        // Matched cleanly
        entry(secret_cp_a, "УПД-001", 10, "60.01", "12000.00", VatRate::Vat20, "2000.00"),
        // Amount mismatch (100.01 RUB difference)
        entry(secret_cp_a, "УПД-002", 12, "60.01", "24000.00", VatRate::Vat20, "4000.00"),
        // VAT mismatch on internal side (billed 1000 instead of 2000)
        entry(secret_cp_a, "УПД-003", 14, "60.01", "12000.00", VatRate::Vat20, "1000.00"),
        // Missing in external
        entry(secret_cp_b, "АКТ-010", 15, "62.01", "5500.00", VatRate::Vat10, "500.00"),
        // Duplicate in internal
        entry(secret_cp_b, "АКТ-011", 16, "62.01", "1050.00", VatRate::Vat5, "50.00"),
        entry(secret_cp_b, "АКТ-011", 16, "62.01", "1050.00", VatRate::Vat5, "50.00"),
    ];

    let external = vec![
        // Matched cleanly
        entry(secret_cp_a, "упд-001", 10, "60.01", "12000.00", VatRate::Vat20, "2000.00"),
        // Amount mismatch + Date skew (+3 days)
        entry(secret_cp_a, "УПД-002", 15, "60.01", "23899.99", VatRate::Vat20, "3983.33"),
        // Matches amount, valid VAT
        entry(secret_cp_a, "УПД-003", 14, "60.01", "12000.00", VatRate::Vat20, "2000.00"),
        // Single entry on external vs duplicate on internal
        entry(secret_cp_b, "АКТ-011", 16, "62.01", "1050.00", VatRate::Vat5, "50.00"),
        // Missing in internal
        entry(secret_cp_b, "АКТ-099", 20, "62.01", "3300.00", VatRate::NoVat, "0.00"),
    ];

    let cfg = ReconcileConfig::new(0xA1B2_C3D4, 32, 1).unwrap();
    let digest = reconcile_ledgers(&internal, &external, cfg).unwrap();

    assert_eq!(digest.internal_rows, 6);
    assert_eq!(digest.external_rows, 5);
    assert_eq!(digest.matched_rows, 2); // УПД-001 and УПД-003

    let has = |pred: fn(&AnomalyKind) -> bool| digest.anomalies.iter().any(|a| pred(&a.kind));
    assert!(has(|k| matches!(k, AnomalyKind::AmountMismatch { delta_kopecks: 10_001, .. })));
    assert!(has(|k| matches!(k, AnomalyKind::VatMismatch { side: LedgerSide::Internal1C, expected_vat_kopecks: 200_000, actual_vat_kopecks: 100_000, .. })));
    assert!(has(|k| matches!(k, AnomalyKind::MissingInExternal { internal_kopecks: 550_000 })));
    assert!(has(|k| matches!(k, AnomalyKind::MissingInInternal { external_kopecks: 330_000 })));
    assert!(has(|k| matches!(k, AnomalyKind::DuplicateEntry { side: LedgerSide::Internal1C, count: 2, .. })));
    assert!(has(|k| matches!(k, AnomalyKind::DateSkew { skew_days: -3, .. })));

    // Zero raw counterparty leakage in serialized JSON digest!
    let json = serde_json::to_string(&digest).unwrap();
    assert!(!json.contains("Ромашка"));
    assert!(!json.contains("7701234567"));
    assert!(!json.contains("Вектор-Мед"));
    assert!(!json.contains("7807654321"));
    // Structural account codes and semantic aliases ARE preserved
    assert!(json.contains("60.01"));
    assert!(json.contains("62.01"));
    assert!(json.contains("cp_01_"));
    assert!(json.contains("cp_02_"));

    // Session salt rotates semantic aliases cleanly
    let digest_other_salt =
        reconcile_ledgers(&internal, &external, ReconcileConfig::new(0xDEAD_BEEF, 32, 1).unwrap())
            .unwrap();
    assert_ne!(
        digest.counterparty_rollups[0].counterparty_id,
        digest_other_salt.counterparty_rollups[0].counterparty_id
    );
}

#[test]
fn large_ledger_reconciliation_compresses_at_least_25x_with_exact_delta() {
    let mut internal = Vec::with_capacity(1000);
    let mut external = Vec::with_capacity(1000);

    for i in 0..1000usize {
        let cp = format!("ООО Поставщик-{} ИНН 770100{:04}", i % 20, i % 20);
        let doc = format!("INV-2026-{i:05}");
        let day = i32::try_from((i % 90) + 1).unwrap();
        let gross = Kopecks::new(120_000 + i64::try_from((i % 17) * 1_200).unwrap());
        let vat = VatRate::Vat20.expected_inclusive_vat(gross).unwrap();
        internal.push(
            LedgerEntry::new(&cp, &doc, day, "60.01", gross, VatRate::Vat20, vat).unwrap(),
        );
        // Inject 3 exact discrepancies out of 1,000 rows
        if i == 42 {
            // 15.75 RUB mismatch
            let alt = gross.checked_sub(Kopecks::new(1_575)).unwrap();
            let alt_vat = VatRate::Vat20.expected_inclusive_vat(alt).unwrap();
            external.push(
                LedgerEntry::new(&cp, &doc, day, "60.01", alt, VatRate::Vat20, alt_vat).unwrap(),
            );
        } else if i == 500 {
            // Missing in external
            continue;
        } else if i == 777 {
            // Extra duplicate in external
            external.push(
                LedgerEntry::new(&cp, &doc, day, "60.01", gross, VatRate::Vat20, vat).unwrap(),
            );
            external.push(
                LedgerEntry::new(&cp, &doc, day, "60.01", gross, VatRate::Vat20, vat).unwrap(),
            );
        } else {
            external.push(
                LedgerEntry::new(&cp, &doc, day, "60.01", gross, VatRate::Vat20, vat).unwrap(),
            );
        }
    }

    let raw_bytes = serde_json::to_string(&internal).unwrap().len()
        + serde_json::to_string(&external).unwrap().len();
    let digest = reconcile_ledgers(
        &internal,
        &external,
        ReconcileConfig::new(2026, 32, 1).unwrap(),
    )
    .unwrap();
    let digest_json = serde_json::to_string(&digest).unwrap();

    let compression_ratio = raw_bytes / digest_json.len();
    assert!(
        compression_ratio >= 25,
        "expected >=25x compression, got {compression_ratio}x (raw={raw_bytes}, digest={})",
        digest_json.len()
    );
    assert_eq!(digest.matched_rows, 997);
    assert!(!digest_json.contains("Поставщик"));
    assert!(!digest_json.contains("770100"));

    // Checked Deserialize negative tests
    assert!(serde_json::from_str::<ReconcileConfig>(
        r#"{"session_salt":1,"max_anomalies":0,"vat_tolerance_kopecks":1}"#
    )
    .is_err());
    assert!(serde_json::from_str::<ReconcileConfig>(
        r#"{"session_salt":1,"max_anomalies":10,"vat_tolerance_kopecks":-1}"#
    )
    .is_err());
    assert!(serde_json::from_str::<LedgerEntry>(
        r#"{"counterparty_raw":"","doc_number":"1","day_offset":1,"account_code":"60.01","amount_kopecks":100,"vat_rate":"no_vat","vat_kopecks":0}"#
    )
    .is_err());
}

#[test]
fn shell_io_loads_metadata_and_reconciles_ledger_files() {
    let dir = std::env::temp_dir().join(format!("broxy-contour-io-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();

    let edmx_path = dir.join("metadata.xml");
    fs::write(
        &edmx_path,
        r#"<Schema><EntityType Name="Catalog_Сотрудники"><Property Name="СНИЛС" Type="Edm.String"/><Property Name="СтавкаНДС" Type="Edm.String"/></EntityType></Schema>"#,
    )
    .unwrap();
    let report = inspect_odata_metadata_file(&edmx_path, ClassificationPolicy::standard()).unwrap();
    assert_eq!(report.field_count, 2);

    let int_path = dir.join("internal.json");
    let ext_path = dir.join("external.json");
    let rows = vec![entry("ООО Альфа", "DOC-1", 1, "60.01", "120.00", VatRate::Vat20, "20.00")];
    fs::write(&int_path, serde_json::to_string(&rows).unwrap()).unwrap();
    fs::write(&ext_path, serde_json::to_string(&rows).unwrap()).unwrap();

    let digest = reconcile_ledger_files(
        &int_path,
        &ext_path,
        ReconcileConfig::new(7, 16, 1).unwrap(),
    )
    .unwrap();
    assert_eq!(digest.net_delta_kopecks, 0);
    assert_eq!(digest.total_anomalies, 0);

    let _ = fs::remove_dir_all(&dir);
}
