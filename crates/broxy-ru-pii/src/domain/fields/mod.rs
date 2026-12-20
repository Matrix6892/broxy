//! Cyrillic & Latin 1C / HR / Accounting / MIS field name classifier + preservation whitelist.

pub mod whitelist;

pub use whitelist::{
    PreservedKind, classify_preserved_value, is_bsl_identifier, is_chart_of_accounts_code,
    is_document_date, is_valid_safe_field_value, is_vat_rate,
};

use crate::domain::types::RuEntityKind;

/// Outcome of classifying a structured field/column name (1C OData, SQL, JSON, XML, CSV).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FieldClassification {
    /// Regulated 152-FZ / banking / corporate PII field whose value must be pseudonymized.
    Pii(RuEntityKind),
    /// Non-PII accounting/tax/BSL metadata field preserved verbatim for LLM reasoning.
    SafePreserved(SafeFieldReason),
    /// Unclassified field: value-level deterministic detectors still scan its contents.
    Unknown,
}

/// Reason a structured field name is explicitly whitelisted from field-level redaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SafeFieldReason {
    ChartOfAccounts,
    TaxAndVat,
    DocumentMetadata,
    BslCodeMetadata,
}

const SAFE_ACCOUNT_FIELDS: &[&str] = &[
    "счетучета",
    "счетдт",
    "счеткт",
    "счетзатрат",
    "счетрасчетов",
    "счетавансов",
    "кодсчета",
    "плансчетов",
    "субконтотип",
    "коррсчетучета",
    "accountcode",
    "glaccount",
];

const SAFE_TAX_FIELDS: &[&str] = &[
    "ставкандс",
    "ндс",
    "системаналгообложения",
    "системаналогообложения",
    "режимналогообложения",
    "vatrate",
    "taxregime",
];

const SAFE_DOC_FIELDS: &[&str] = &[
    "датадокумента",
    "датапроводки",
    "датаоперации",
    "период",
    "виддокумента",
    "видоперации",
    "проведен",
    "пометкаудаления",
    "валюта",
    "кодвалюты",
    "статьяддс",
    "статьязатрат",
    "номердокумента",
    "documentdate",
    "postingdate",
    "currencycode",
];

const SAFE_BSL_FIELDS: &[&str] = &[
    "метаданные",
    "имямодуля",
    "имяпроцедуры",
    "имяфункции",
    "объектметаданных",
    "modulename",
];

const FIELD_RULES: &[(&[&str], RuEntityKind)] = &[
    (
        &[
            "пациент",
            "больной",
            "фиопациента",
            "медкарта",
            "историяболезни",
            "patient",
            "patientname",
        ],
        RuEntityKind::PatientName,
    ),
    (
        &["полисомс", "омс", "енп", "номеромс", "omspolicy", "enp"],
        RuEntityKind::OmsPolicy,
    ),
    (
        &[
            "сотрудник",
            "работник",
            "фиосотрудника",
            "табельныйномер",
            "employee",
            "employeename",
            "sotrudnik",
        ],
        RuEntityKind::EmployeeName,
    ),
    (
        &[
            "фио",
            "физлицо",
            "физическоелицо",
            "фамилия",
            "имя",
            "отчество",
            "руководитель",
            "главныйбухгалтер",
            "контактноелицо",
            "заявитель",
            "представитель",
            "fio",
            "fizlitso",
            "fullname",
            "surname",
        ],
        RuEntityKind::PersonName,
    ),
    (
        &[
            "контрагент",
            "организация",
            "поставщик",
            "покупатель",
            "заказчик",
            "исполнитель",
            "юрлицо",
            "юридическоелицо",
            "наименованиеполное",
            "наименованиеорганизации",
            "грузоотправитель",
            "грузополучатель",
            "плательщик",
            "получательплатежа",
            "kontragent",
            "counterparty",
            "organization",
        ],
        RuEntityKind::OrgOther,
    ),
    (&["иннфл", "иннфизлица", "иннсотрудника"], RuEntityKind::InnPerson),
    (&["инн", "иннюл", "иннорганизации", "иннконтрагента", "inn"], RuEntityKind::InnOrg),
    (&["кпп", "кппорганизации", "кппконтрагента", "kpp"], RuEntityKind::Kpp),
    (&["огрнип", "ogrnip"], RuEntityKind::Ogrnip),
    (&["огрн", "ogrn"], RuEntityKind::Ogrn),
    (&["снилс", "snils"], RuEntityKind::Snils),
    (
        &[
            "паспорт",
            "паспортныеданные",
            "серияпаспорта",
            "номерпаспорта",
            "серияиномерпаспорта",
            "кемвыдан",
            "кемвыданпаспорт",
            "passport",
            "passportdata",
        ],
        RuEntityKind::PassportRf,
    ),
    (&["кодподразделения", "passportdept"], RuEntityKind::PassportDeptCode),
    (
        &[
            "расчетныйсчет",
            "номерсчета",
            "банковскийсчет",
            "лицевойсчет",
            "счетполучателя",
            "счетплательщика",
            "рс",
            "raschetnyschet",
            "settlementaccount",
        ],
        RuEntityKind::BankAccountSettlement,
    ),
    (
        &["коррсчет", "корреспондентскийсчет", "кс", "korrschet", "correspondentaccount"],
        RuEntityKind::BankAccountCorrespondent,
    ),
    (&["бик", "бикбанка", "bik"], RuEntityKind::Bik),
    (&["номеркарты", "банковскаякарта", "карта", "cardnumber"], RuEntityKind::BankCardMir),
    (
        &[
            "телефон",
            "мобильныйтелефон",
            "номертелефона",
            "контактныйтелефон",
            "тел",
            "phone",
            "mobilephone",
            "telefon",
        ],
        RuEntityKind::PhoneRf,
    ),
    (
        &[
            "адрес",
            "адресрегистрации",
            "адреспроживания",
            "домашнийадрес",
            "почтовыйадрес",
            "фактическийадрес",
            "юридическийадрес",
            "address",
            "adres",
        ],
        RuEntityKind::AddressRf,
    ),
    (
        &["датарождения", "местоРождения", "месторождения", "birthdate", "dob"],
        RuEntityKind::BirthDate,
    ),
    (
        &["кадастровыйномер", "кадастр", "cadastralnumber"],
        RuEntityKind::CadastralNumber,
    ),
];

/// Classifies a Cyrillic or Latin field name from 1C OData, SQL, HR, MIS, or accounting JSON.
#[must_use]
pub fn classify_field_name(raw_key: &str) -> FieldClassification {
    let norm = normalize_field_key(raw_key);
    if norm.is_empty() {
        return FieldClassification::Unknown;
    }
    if let Some(safe) = match_safe_field(&norm) {
        return FieldClassification::SafePreserved(safe);
    }
    for &(aliases, kind) in FIELD_RULES {
        if aliases.iter().any(|&alias| matches_normalized(&norm, alias)) {
            return FieldClassification::Pii(kind);
        }
    }
    // Check suffix matches for compound 1C attribute names like `Контрагент_ИНН` or `СотрудникСНИЛС`.
    if let Some(kind) = match_compound_suffix(&norm) {
        return FieldClassification::Pii(kind);
    }
    FieldClassification::Unknown
}

/// Normalizes a field key: Unicode lowercase, `ё -> е`, removes `_`, `-`, spaces, dots, `/`.
#[must_use]
pub fn normalize_field_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '_' | '-' | ' ' | '.' | '/' | '\\') {
            continue;
        }
        for lower in ch.to_lowercase() {
            out.push(if lower == 'ё' { 'е' } else { lower });
        }
    }
    out
}

fn match_safe_field(norm: &str) -> Option<SafeFieldReason> {
    if SAFE_ACCOUNT_FIELDS.contains(&norm) {
        return Some(SafeFieldReason::ChartOfAccounts);
    }
    if SAFE_TAX_FIELDS.contains(&norm) {
        return Some(SafeFieldReason::TaxAndVat);
    }
    if SAFE_DOC_FIELDS.contains(&norm) {
        return Some(SafeFieldReason::DocumentMetadata);
    }
    if SAFE_BSL_FIELDS.contains(&norm) {
        return Some(SafeFieldReason::BslCodeMetadata);
    }
    None
}

fn matches_normalized(norm: &str, alias: &str) -> bool {
    let alias_norm = normalize_field_key(alias);
    norm == alias_norm
}

fn match_compound_suffix(norm: &str) -> Option<RuEntityKind> {
    const SUFFIXES: &[(&str, RuEntityKind)] = &[
        ("расчетныйсчет", RuEntityKind::BankAccountSettlement),
        ("коррсчет", RuEntityKind::BankAccountCorrespondent),
        ("паспортныеданные", RuEntityKind::PassportRf),
        ("кодподразделения", RuEntityKind::PassportDeptCode),
        ("датарождения", RuEntityKind::BirthDate),
        ("кадастровыйномер", RuEntityKind::CadastralNumber),
        ("полисомс", RuEntityKind::OmsPolicy),
        ("огрнип", RuEntityKind::Ogrnip),
        ("снилс", RuEntityKind::Snils),
        ("паспорт", RuEntityKind::PassportRf),
        ("телефон", RuEntityKind::PhoneRf),
        ("адрес", RuEntityKind::AddressRf),
        ("контрагент", RuEntityKind::OrgOther),
        ("сотрудник", RuEntityKind::EmployeeName),
        ("пациент", RuEntityKind::PatientName),
        ("физлицо", RuEntityKind::PersonName),
        ("фио", RuEntityKind::PersonName),
        ("огрн", RuEntityKind::Ogrn),
        ("инн", RuEntityKind::InnOrg),
        ("кпп", RuEntityKind::Kpp),
        ("бик", RuEntityKind::Bik),
    ];
    for &(suffix, kind) in SUFFIXES {
        if norm.ends_with(suffix) && norm.len() > suffix.len() {
            return Some(kind);
        }
    }
    None
}
