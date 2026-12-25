//! Core Russian 152-FZ domain taxonomy, semantic roles, and detected span types.

use broxy_vault::RefKind;
use serde::{Deserialize, Serialize};

/// Legal PII category per Federal Law 152-FZ and related RF banking/tax secrecy statutes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PiiCategory152Fz {
    /// 152-FZ Art. 6 — general personal data (FIO, INN-12, SNILS, passport, phone, address, cadastral).
    General,
    /// 152-FZ Art. 10 — special-category clinical/medical data (patient identity, OMS policy).
    SpecialMedical,
    /// 395-1-FZ & 152-FZ — banking and payment instruments (r/s, k/s, BIK, MIR/Visa/Mastercard).
    FinancialBanking,
    /// Corporate & tax counterparty identifiers (INN-10, KPP, OGRN/OGRNIP, legal entity name).
    CorporateTax,
}

/// Fine-grained Russian regulated entity kind detected by deterministic rules or session dictionary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuEntityKind {
    InnPerson,
    InnOrg,
    Snils,
    Ogrn,
    Ogrnip,
    Kpp,
    Bik,
    BankAccountSettlement,
    BankAccountCorrespondent,
    BankCardMir,
    BankCardVisa,
    BankCardMastercard,
    PassportRf,
    PassportDeptCode,
    PhoneRf,
    OmsPolicy,
    CadastralNumber,
    PersonName,
    EmployeeName,
    PatientName,
    OrgOoo,
    OrgAo,
    OrgIp,
    OrgOther,
    AddressRf,
    BirthDate,
    IdentityDocument,
    NetworkAddress,
}

impl RuEntityKind {
    /// Maps each entity kind to its 152-FZ compliance category.
    #[must_use]
    pub const fn category_152fz(self) -> PiiCategory152Fz {
        match self {
            Self::InnPerson
            | Self::Snils
            | Self::PassportRf
            | Self::PassportDeptCode
            | Self::PhoneRf
            | Self::CadastralNumber
            | Self::PersonName
            | Self::EmployeeName
            | Self::AddressRf
            | Self::IdentityDocument
            | Self::NetworkAddress
            | Self::BirthDate => PiiCategory152Fz::General,
            Self::PatientName | Self::OmsPolicy => PiiCategory152Fz::SpecialMedical,
            Self::Bik
            | Self::BankAccountSettlement
            | Self::BankAccountCorrespondent
            | Self::BankCardMir
            | Self::BankCardVisa
            | Self::BankCardMastercard => PiiCategory152Fz::FinancialBanking,
            Self::InnOrg
            | Self::Ogrn
            | Self::Ogrnip
            | Self::Kpp
            | Self::OrgOoo
            | Self::OrgAo
            | Self::OrgIp
            | Self::OrgOther => PiiCategory152Fz::CorporateTax,
        }
    }

    /// Maps each entity kind to its `broxy-vault` [`RefKind`] (always `TaintLevel::ScopedPii`).
    #[must_use]
    pub const fn ref_kind(self) -> RefKind {
        match self {
            Self::InnPerson
            | Self::Snils
            | Self::PassportRf
            | Self::PassportDeptCode
            | Self::PhoneRf
            | Self::CadastralNumber
            | Self::PersonName
            | Self::EmployeeName
            | Self::AddressRf
            | Self::IdentityDocument
            | Self::NetworkAddress
            | Self::BirthDate => RefKind::Pii,
            Self::InnOrg
            | Self::Ogrn
            | Self::Ogrnip
            | Self::Kpp
            | Self::OrgOoo
            | Self::OrgAo
            | Self::OrgIp
            | Self::OrgOther => RefKind::Org,
            Self::PatientName | Self::OmsPolicy => RefKind::Patient,
            Self::Bik
            | Self::BankAccountSettlement
            | Self::BankAccountCorrespondent
            | Self::BankCardMir
            | Self::BankCardVisa
            | Self::BankCardMastercard => RefKind::Account,
        }
    }

    /// Semantic label preserved in wire tokens so LLMs retain legal/tax/domain structure.
    #[must_use]
    pub const fn semantic_tag(self) -> &'static str {
        match self {
            Self::InnPerson => "ИНН-ФЛ",
            Self::InnOrg => "ИНН-ЮЛ",
            Self::Snils => "СНИЛС",
            Self::Ogrn => "ОГРН",
            Self::Ogrnip => "ОГРНИП",
            Self::Kpp => "КПП",
            Self::Bik => "БИК",
            Self::BankAccountSettlement => "Р/С",
            Self::BankAccountCorrespondent => "К/С",
            Self::BankCardMir => "Карта-МИР",
            Self::BankCardVisa => "Карта-Visa",
            Self::BankCardMastercard => "Карта-MC",
            Self::PassportRf => "Паспорт-РФ",
            Self::PassportDeptCode => "КодПодр",
            Self::PhoneRf => "Телефон-РФ",
            Self::OmsPolicy => "ОМС",
            Self::CadastralNumber => "Кадастр",
            Self::PersonName => "ФизЛицо",
            Self::EmployeeName => "Сотрудник",
            Self::PatientName => "Пациент",
            Self::OrgOoo => "ООО",
            Self::OrgAo => "АО",
            Self::OrgIp => "ИП",
            Self::OrgOther => "Организация",
            Self::AddressRf => "Адрес",
            Self::BirthDate => "ДатаРожд",
            Self::IdentityDocument => "Документ",
            Self::NetworkAddress => "Сеть",
        }
    }

    /// Parses a semantic tag back into [`RuEntityKind`].
    #[must_use]
    pub fn from_semantic_tag(tag: &str) -> Option<Self> {
        match tag {
            "ИНН-ФЛ" => Some(Self::InnPerson),
            "ИНН-ЮЛ" => Some(Self::InnOrg),
            "СНИЛС" => Some(Self::Snils),
            "ОГРН" => Some(Self::Ogrn),
            "ОГРНИП" => Some(Self::Ogrnip),
            "КПП" => Some(Self::Kpp),
            "БИК" => Some(Self::Bik),
            "Р/С" => Some(Self::BankAccountSettlement),
            "К/С" => Some(Self::BankAccountCorrespondent),
            "Карта-МИР" => Some(Self::BankCardMir),
            "Карта-Visa" => Some(Self::BankCardVisa),
            "Карта-MC" => Some(Self::BankCardMastercard),
            "Паспорт-РФ" => Some(Self::PassportRf),
            "КодПодр" => Some(Self::PassportDeptCode),
            "Телефон-РФ" => Some(Self::PhoneRf),
            "ОМС" => Some(Self::OmsPolicy),
            "Кадастр" => Some(Self::CadastralNumber),
            "ФизЛицо" => Some(Self::PersonName),
            "Сотрудник" => Some(Self::EmployeeName),
            "Пациент" => Some(Self::PatientName),
            "ООО" => Some(Self::OrgOoo),
            "АО" => Some(Self::OrgAo),
            "ИП" => Some(Self::OrgIp),
            "Организация" => Some(Self::OrgOther),
            "Адрес" => Some(Self::AddressRf),
            "ДатаРожд" => Some(Self::BirthDate),
            "Документ" => Some(Self::IdentityDocument),
            "Сеть" => Some(Self::NetworkAddress),
            _ => None,
        }
    }

    /// Priority rank used to resolve overlapping detections deterministically.
    #[must_use]
    pub const fn priority(self) -> u8 {
        match self {
            Self::BankAccountSettlement | Self::BankAccountCorrespondent => 100,
            Self::BankCardMir | Self::BankCardVisa | Self::BankCardMastercard => 95,
            Self::OmsPolicy => 92,
            Self::Ogrnip => 90,
            Self::Ogrn => 88,
            Self::InnPerson => 86,
            Self::Snils => 84,
            Self::InnOrg => 82,
            Self::CadastralNumber => 80,
            Self::PassportRf => 78,
            Self::IdentityDocument | Self::NetworkAddress => 79,
            Self::PhoneRf => 76,
            Self::Bik => 74,
            Self::Kpp => 72,
            Self::PassportDeptCode => 70,
            Self::PatientName => 68,
            Self::EmployeeName => 66,
            Self::PersonName => 64,
            Self::OrgOoo | Self::OrgAo | Self::OrgIp | Self::OrgOther => 62,
            Self::AddressRf | Self::BirthDate => 60,
        }
    }
}

/// Confidence source of a deterministic RU PII detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DetectionBasis {
    /// Verified by official RF mathematical checksum (FNS / PFR / CBR / Luhn).
    ChecksumVerified,
    /// Verified by format + Russian domain context window.
    ContextVerified,
    /// Matched via RAM Aho-Corasick session entity dictionary (with canonical referential key).
    SessionDictionary,
    /// Classified via Cyrillic/1C field name schema.
    FieldSchema,
}

/// Byte span of a detected RU PII occurrence in UTF-8 text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedRuSpan {
    pub start: usize,
    pub end: usize,
    pub kind: RuEntityKind,
    pub basis: DetectionBasis,
    /// Optional canonical key for session-scoped referential integrity across inflected forms.
    pub canonical_key: Option<String>,
}
