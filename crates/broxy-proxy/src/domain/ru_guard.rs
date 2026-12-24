//! Pure Sans-I/O configuration and danger-key classification for the live RU-152FZ / 323-ФЗ guard.

use std::path::PathBuf;

use broxy_ru_pii::RuEntityKind;
use broxy_wire_opt::AliasKind;

/// Explicit binary switch (P3: enums over raw booleans).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ContourToggle {
    #[default]
    Off,
    On,
}

impl ContourToggle {
    #[must_use]
    pub const fn is_on(self) -> bool {
        matches!(self, Self::On)
    }
}

/// Free-text protection posture for unstructured Russian fields and cloud chat natural language.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum FreeTextGuardMode {
    /// Default (3A): drop unverified natural-language free text fail-closed without Gate 2.
    #[default]
    StrictDrop,
    /// Route untrusted free text to a local `0600` peer-authenticated Unix-socket Gate-2 sidecar.
    Gate2UnixSocket(PathBuf),
    /// Opt-in (3B, policy owner acknowledged liability): run deterministic Gate 1+ only.
    AllowAfterGate1Ack,
}

/// Configuration for the live RU-152FZ / 323-ФЗ guard actor attached to proxy or contour gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuGuardConfig {
    pub enabled: ContourToggle,
    pub free_text: FreeTextGuardMode,
    pub clinical_mode: ContourToggle,
    pub wire_micro_tokens: ContourToggle,
    pub gate2_timeout_ms: u64,
    pub visual_socket: Option<PathBuf>,
    pub visual_timeout_ms: u64,
    pub authorized_sinks: Vec<String>,
    pub dictionary_entities: Vec<(RuEntityKind, String)>,
    pub audit_log_path: Option<PathBuf>,
}

impl Default for RuGuardConfig {
    fn default() -> Self {
        Self {
            enabled: ContourToggle::Off,
            free_text: FreeTextGuardMode::StrictDrop,
            clinical_mode: ContourToggle::Off,
            wire_micro_tokens: ContourToggle::Off,
            gate2_timeout_ms: 1500,
            visual_socket: None,
            visual_timeout_ms: 15_000,
            authorized_sinks: Vec::new(),
            dictionary_entities: Vec::new(),
            audit_log_path: None,
        }
    }
}

/// Placeholder emitted when unstructured free text is dropped under 3A (`StrictDrop`).
pub const DROPPED_FREE_TEXT_MARKER: &str = "[DROPPED_FREE_TEXT_NO_GATE2]";
/// Placeholder emitted when Gate-2 verification fails closed (timeout, crash, or hallucination).
pub const BLOCKED_GATE2_MARKER: &str = "[BLOCKED_GATE2_FAIL_CLOSED]";

const FREE_TEXT_KEYS: &[&str] = &[
    "комментарий",
    "назначениеплатежа",
    "анамнез",
    "жалобы",
    "примечание",
    "описание",
    "допсвинф",
    "hrзаметки",
    "comment",
    "comments",
    "paymentpurpose",
    "anamnesis",
    "complaints",
    "clinicalnotes",
    "hrnotes",
];

/// Returns true when a JSON property name denotes an unstructured free-text danger zone.
#[must_use]
pub fn is_free_text_danger_key(key: &str) -> bool {
    let folded: String = key
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | ' '))
        .flat_map(char::to_lowercase)
        .collect();
    FREE_TEXT_KEYS.iter().any(|&k| folded == k)
}

/// Maps a [`RuEntityKind`] to its prompt-cache-stable [`AliasKind`] prefix (`@O/@I/@P/@M/@A`).
#[must_use]
pub const fn alias_kind_for_ru_entity(kind: RuEntityKind) -> AliasKind {
    match kind {
        RuEntityKind::OrgOoo
        | RuEntityKind::OrgAo
        | RuEntityKind::OrgOther
        | RuEntityKind::InnOrg
        | RuEntityKind::Kpp
        | RuEntityKind::Ogrn
        | RuEntityKind::CadastralNumber => AliasKind::Company,
        RuEntityKind::OrgIp | RuEntityKind::Ogrnip => AliasKind::Proprietor,
        RuEntityKind::PatientName | RuEntityKind::OmsPolicy => AliasKind::Patient,
        RuEntityKind::BankAccountSettlement
        | RuEntityKind::BankAccountCorrespondent
        | RuEntityKind::Bik
        | RuEntityKind::BankCardMir
        | RuEntityKind::BankCardVisa
        | RuEntityKind::BankCardMastercard => AliasKind::BankAccount,
        RuEntityKind::PersonName
        | RuEntityKind::EmployeeName
        | RuEntityKind::InnPerson
        | RuEntityKind::Snils
        | RuEntityKind::PassportRf
        | RuEntityKind::PassportDeptCode
        | RuEntityKind::PhoneRf
        | RuEntityKind::AddressRf
        | RuEntityKind::NetworkAddress
        | RuEntityKind::IdentityDocument
        | RuEntityKind::BirthDate => AliasKind::Person,
    }
}
