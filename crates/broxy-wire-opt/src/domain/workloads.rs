//! Shared realistic 5-turn workloads modeled on dirty 1C OData, SHA-256/UUID, and FHIR/МИС payloads.

use serde::{Deserialize, Serialize};

/// Benchmark workload families evaluated across all 5 encoding arms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WorkloadId {
    /// 64-hex SHA-256 + 1C `Ref_Key` UUID integrity comparison (reproduces screenshot pathology).
    HashUuid,
    /// 50-invoice 1C OData bank reconciliation + Turn 4 settlement batch (append-only growth).
    Odata1c,
    /// FHIR / 1C:Медицина clinical lab dynamics with СЭМД dates mapped to `T+Nd`.
    MisClinical,
}

impl WorkloadId {
    #[must_use]
    pub const fn all() -> [Self; 3] {
        [Self::HashUuid, Self::Odata1c, Self::MisClinical]
    }

    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::HashUuid => "hash_uuid",
            Self::Odata1c => "odata_1c",
            Self::MisClinical => "mis_clinical",
        }
    }

    #[must_use]
    pub const fn title_ru(self) -> &'static str {
        match self {
            Self::HashUuid => "Сверка SHA-256 и 1C Ref_Key UUID",
            Self::Odata1c => "Сверка 1С OData (50 счетов + доп. реестр)",
            Self::MisClinical => "Динамика анализов МИС / СЭМД (T+Nd)",
        }
    }
}

use super::workloads_hash::{HashPair, build_hash_pairs};

/// Single 1C OData invoice record with exact integer kopeck amounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvoiceRow {
    pub batch: u8,
    pub number: String,
    pub date_iso: String,
    pub ref_key: String,
    pub entity_tag: String,
    pub entity_kind: EntityRole,
    pub counterparty_name: String,
    pub inn: String,
    pub kpp: String,
    pub bank_account: String,
    pub account_tag: String,
    pub sum_invoice_kop: i64,
    pub sum_bank_kop: i64,
    pub vat_label: String,
    pub status: String,
    pub comment: String,
}

/// Legal entity category matching `AliasKind` semantics without coupling workloads to the aliaser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntityRole {
    Company,
    Proprietor,
    Person,
}

/// Single clinical lab observation stored in exact integer tenths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabSample {
    pub batch: u8,
    pub patient_tag: String,
    pub patient_uuid: String,
    pub oms_number: String,
    pub encounter_uuid: String,
    pub semd_iso: String,
    pub day_offset: u16,
    pub marker: String,
    pub unit: String,
    pub value_tenths: i64,
    pub ref_low_tenths: i64,
    pub ref_high_tenths: i64,
    pub flag: String,
    pub note: String,
}

/// Turn prompt question and deterministic ground-truth grading oracle for live LLM evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleQuestion {
    pub turn: u32,
    pub question: String,
    pub simulated_assistant_reply: String,
    pub expected_substrings: Vec<String>,
    pub exact_answer_summary: String,
}

/// Shared deterministic dataset backing all 5 arms for a single benchmark run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadBundle {
    pub hash_pairs: Vec<HashPair>,
    pub invoices_initial: Vec<InvoiceRow>,
    pub invoices_followup: Vec<InvoiceRow>,
    pub lab_samples: Vec<LabSample>,
}

/// Constructs all 3 deterministic workloads used in both Rust benchmarks and Python live runs.
#[must_use]
pub fn build_workloads() -> WorkloadBundle {
    let (invoices_initial, invoices_followup) = build_invoices();
    WorkloadBundle {
        hash_pairs: build_hash_pairs(),
        invoices_initial,
        invoices_followup,
        lab_samples: build_lab_samples(),
    }
}

struct EntitySeed {
    tag: &'static str,
    role: EntityRole,
    name: &'static str,
    inn: &'static str,
    kpp: &'static str,
    account: &'static str,
    acct_tag: &'static str,
}

fn entity_seeds() -> [EntitySeed; 10] {
    [
        EntitySeed { tag: "env_a101", role: EntityRole::Company, name: "ООО «СеверЛогистик»",
            inn: "7701234567", kpp: "770101001", account: "40702810938000012345", acct_tag: "env_b201" },
        EntitySeed { tag: "env_a102", role: EntityRole::Company, name: "ООО «ПромСнаб-М»",
            inn: "7702987654", kpp: "770201001", account: "40702810400000054321", acct_tag: "env_b202" },
        EntitySeed { tag: "env_a103", role: EntityRole::Company, name: "ООО «МедТехСервис»",
            inn: "7804112233", kpp: "780401001", account: "40702810155000099881", acct_tag: "env_b203" },
        EntitySeed { tag: "env_a104", role: EntityRole::Company, name: "ООО «ТехноВектор»",
            inn: "5024556677", kpp: "502401001", account: "40702810938000012345", acct_tag: "env_b201" },
        EntitySeed { tag: "env_a105", role: EntityRole::Company, name: "ООО «АльфаФарм»",
            inn: "6671334455", kpp: "667101001", account: "40702810616000077112", acct_tag: "env_b204" },
        EntitySeed { tag: "env_a106", role: EntityRole::Proprietor, name: "ИП Соколов А.В.",
            inn: "771501234567", kpp: "", account: "40802810338000011223", acct_tag: "env_b205" },
        EntitySeed { tag: "env_a107", role: EntityRole::Proprietor, name: "ИП Морозова Е.Н.",
            inn: "500198765432", kpp: "", account: "40802810840000044556", acct_tag: "env_b206" },
        EntitySeed { tag: "env_a108", role: EntityRole::Person, name: "Кузнецов Д.И.",
            inn: "772011223344", kpp: "", account: "40817810238000066778", acct_tag: "env_b207" },
        EntitySeed { tag: "env_a109", role: EntityRole::Company, name: "ООО «НовыйГоризонт»",
            inn: "7709665544", kpp: "770901001", account: "40702810777000033449", acct_tag: "env_b208" },
        EntitySeed { tag: "env_a110", role: EntityRole::Proprietor, name: "ИП Волков П.С.",
            inn: "781044332211", kpp: "", account: "40802810511000088990", acct_tag: "env_b209" },
    ]
}

fn build_invoices() -> (Vec<InvoiceRow>, Vec<InvoiceRow>) {
    let seeds = entity_seeds();
    let mut initial = Vec::with_capacity(50);
    for i in 0..50usize {
        let Some(seed) = seeds.get(i % 8) else {
            break;
        };
        let base_kop: i64 = 1_250_000 + i64::try_from(i).unwrap_or(0) * 347_500;
        let (delta_kop, status, comment) = invoice_anomaly(i);
        let day = 1 + (i % 28);
        initial.push(InvoiceRow {
            batch: 1,
            number: format!("СЧ-{:04}", i + 1),
            date_iso: format!("2026-10-{day:02}T10:{:02}:00+03:00", i % 60),
            ref_key: format!("a1000000-0000-4000-8000-{:012x}", i + 1),
            entity_tag: seed.tag.to_string(),
            entity_kind: seed.role,
            counterparty_name: seed.name.to_string(),
            inn: seed.inn.to_string(),
            kpp: seed.kpp.to_string(),
            bank_account: seed.account.to_string(),
            account_tag: seed.acct_tag.to_string(),
            sum_invoice_kop: base_kop,
            sum_bank_kop: base_kop + delta_kop,
            vat_label: if matches!(seed.role, EntityRole::Company) { "НДС 20%" } else { "без НДС" }.to_string(),
            status: status.to_string(),
            comment: comment.to_string(),
        });
    }
    let mut followup = Vec::with_capacity(10);
    for j in 0..10usize {
        let Some(seed) = seeds.get(if j < 5 { 8 } else { 9 }) else {
            break;
        };
        let base_kop: i64 = 2_000_000 + i64::try_from(j).unwrap_or(0) * 150_000;
        let delta_kop: i64 = if j == 3 { -50_000 } else { 0 };
        followup.push(InvoiceRow {
            batch: 2,
            number: format!("ДОП-{:04}", j + 1),
            date_iso: format!("2026-11-{:02}T14:20:00+03:00", j + 1),
            ref_key: format!("b2000000-0000-4000-8000-{:012x}", j + 1),
            entity_tag: seed.tag.to_string(),
            entity_kind: seed.role,
            counterparty_name: seed.name.to_string(),
            inn: seed.inn.to_string(),
            kpp: seed.kpp.to_string(),
            bank_account: seed.account.to_string(),
            account_tag: seed.acct_tag.to_string(),
            sum_invoice_kop: base_kop,
            sum_bank_kop: base_kop + delta_kop,
            vat_label: if matches!(seed.role, EntityRole::Company) { "НДС 20%" } else { "без НДС" }.to_string(),
            status: if delta_kop == 0 { "Проведен" } else { "ЧастичнаяОплата" }.to_string(),
            comment: if j == 3 { "Удержана комиссия 500.00 руб".to_string() } else { "Дополнительный реестр".to_string() },
        });
    }
    (initial, followup)
}

fn invoice_anomaly(i: usize) -> (i64, &'static str, &'static str) {
    match i {
        3 => (-1, "Расхождение", "Округление НДС -0.01 руб"),
        11 => (47, "Расхождение", "Переплата по счету +0.47 руб"),
        17 => (-120_050, "Расхождение", "Комиссия банка 1200.50 руб; уведомить @O1 и audit@example.ru"),
        23 => (0, "ПроверкаРекв", "Дубль р/с с ООО СеверЛогистик"),
        29 => (-500_000, "ЧастичнаяОплата", "Частичное погашение -5000.00 руб"),
        34 => (-2, "Расхождение", "Расхождение копеек -0.02 руб"),
        41 => (15_000, "Расхождение", "Лишнее перечисление +150.00 руб"),
        46 => (-30_000, "Расхождение", "Сторно позиции -300.00 руб"),
        _ => (0, "Проведен", "Оплачен полностью"),
    }
}

fn build_lab_samples() -> Vec<LabSample> {
    let patients = [
        ("env_c301", "c1000000-0000-4000-8000-000000000101", "7745123456789012"),
        ("env_c302", "c1000000-0000-4000-8000-000000000102", "7745987654321098"),
        ("env_c303", "c1000000-0000-4000-8000-000000000103", "5012345678901234"),
        ("env_c304", "c1000000-0000-4000-8000-000000000104", "7809112233445566"),
    ];
    let specs: [(&str, &str, i64, i64, [i64; 5]); 4] = [
        ("СРБ (CRP)", "мг/л", 0, 50, [680, 420, 210, 85, 32]),
        ("Креатинин", "мкмоль/л", 620, 1060, [940, 1020, 1180, 1290, 1010]),
        ("Лейкоциты", "10^9/л", 40, 90, [142, 118, 96, 81, 68]),
        ("Глюкоза", "ммоль/л", 39, 61, [74, 69, 62, 57, 54]),
    ];
    let days: [(u16, &str, u8); 5] = [
        (0, "2026-10-03T08:15:00+03:00", 1),
        (3, "2026-10-06T08:20:00+03:00", 1),
        (7, "2026-10-10T09:00:00+03:00", 2),
        (14, "2026-10-17T08:45:00+03:00", 2),
        (21, "2026-10-24T10:10:00+03:00", 3),
    ];
    let mut rows = Vec::new();
    for (p_idx, (ptag, puuid, oms)) in patients.iter().enumerate() {
        for (d_idx, (offset, iso, batch)) in days.iter().enumerate() {
            if p_idx == 3 && *batch == 1 {
                continue;
            }
            for (m_idx, (marker, unit, lo, hi, curve)) in specs.iter().enumerate() {
                let adj = match (p_idx, m_idx) {
                    (0, 1) => 0,
                    (1, 1) if d_idx >= 2 => 260,
                    (2, 0) => -220,
                    (3, 2) => 35,
                    _ => i64::try_from(p_idx).unwrap_or(0) * 5,
                };
                let Some(&base_val) = curve.get(d_idx) else {
                    continue;
                };
                let val = (base_val + adj).max(10);
                let flag = if val > *hi {
                    if val > *hi * 2 { "HH" } else { "H" }
                } else if val < *lo {
                    "L"
                } else {
                    "N"
                };
                rows.push(LabSample {
                    batch: *batch,
                    patient_tag: (*ptag).to_string(),
                    patient_uuid: (*puuid).to_string(),
                    oms_number: (*oms).to_string(),
                    encounter_uuid: format!("d2000000-0000-4000-8000-00000000{:02}{:02}", p_idx + 1, offset),
                    semd_iso: (*iso).to_string(),
                    day_offset: *offset,
                    marker: (*marker).to_string(),
                    unit: (*unit).to_string(),
                    value_tenths: val,
                    ref_low_tenths: *lo,
                    ref_high_tenths: *hi,
                    flag: flag.to_string(),
                    note: if flag == "HH" { "Выраженное отклонение по СЭМД" } else { "Плановый контроль" }.to_string(),
                });
            }
        }
    }
    rows
}
