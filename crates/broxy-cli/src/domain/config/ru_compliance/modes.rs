//! RU-152FZ compliance enum modes and liability guidance.

use serde::{Deserialize, Serialize};

/// Outbound LLM egress posture under RU-152FZ compliance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuEgressMode {
    /// Default out of the box (1B): RF LLM providers and local/LAN models only.
    #[default]
    RuSovereign,
    /// Admin-unlocked 1-line switch: foreign frontier clouds strictly through Dual-Boundary.
    RuDeidentifiedCloud,
}

impl RuEgressMode {
    #[must_use]
    pub const fn tighten(self, other: Self) -> Self {
        match (self, other) {
            (Self::RuSovereign, _) | (_, Self::RuSovereign) => Self::RuSovereign,
            (Self::RuDeidentifiedCloud, Self::RuDeidentifiedCloud) => Self::RuDeidentifiedCloud,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RuSovereign => "ru_sovereign",
            Self::RuDeidentifiedCloud => "ru_deidentified_cloud",
        }
    }
}

/// Handling of unstructured free-text fields when a local Gate-2 verifier is not installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FreeTextPolicy {
    /// Default (3A): drop/fold unstructured free-text fields fail-closed (0% leaks without GPU).
    #[default]
    StrictDrop,
    /// Opt-in (3B): pass free-text after Gate 1+ with explicit legal liability acknowledgement.
    AllowAfterGate1,
}

impl FreeTextPolicy {
    #[must_use]
    pub const fn tighten(self, other: Self) -> Self {
        match (self, other) {
            (Self::StrictDrop, _) | (_, Self::StrictDrop) => Self::StrictDrop,
            (Self::AllowAfterGate1, Self::AllowAfterGate1) => Self::AllowAfterGate1,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictDrop => "strict_drop",
            Self::AllowAfterGate1 => "allow_after_gate1",
        }
    }
}

pub(super) fn free_text_liability_warning(gate2_socket: &str) -> String {
    let gate2_hint = if gate2_socket.is_empty() {
        "Установите локальный модуль Gate 2 (ONNX NER + Qwen3-1.7B/4B по Unix-сокету, см. docs/rfc/003-gate2-slm-second-opinion.md и стенд tools/gate2_eval/eval_gate2.py) и задайте `gate2_socket = \"/run/broxy/gate2.sock\"`"
    } else {
        "Проверьте готовность локального Gate 2 через `broxy doctor` и оставьте `free_text = \"strict_drop\"` до подтверждения готовности сокета"
    };
    format!(
        "compliance.ru_152fz.free_text = \"allow_after_gate1\" отклонено (fail-closed): \
         пропуск свободных текстовых полей (Комментарий, НазначениеПлатежа, Анамнез) без локального Gate 2 \
         несёт риск утечки неизвестных базе ФИО и косвенных квази-идентификаторов по 152-ФЗ / 323-ФЗ. \
         Рекомендуемый безопасный путь: {gate2_hint}. \
         Если администратор политики осознанно принимает юридическую ответственность за возможную утечку на себя, \
         явно добавьте в [compliance.ru_152fz]: acknowledge_free_text_leak_liability = true"
    )
}
