//! Deterministic Russian 152-FZ PII engine, Cyrillic 1C/HR/Accounting classifier,
//! RAM Aho-Corasick declension dictionary, semantic-preserving tokens, and sink-bound capabilities.

pub mod domain;
pub mod shell;

pub use domain::audit::{
    AUDIT_SCHEMA_VERSION, AuditAction, AuditDay, AuditLedger, AuditSinkId, ZeroTraceAuditEvent,
};
pub use domain::checksum::{
    CardNetwork, SnilsCheck, is_valid_bik, is_valid_cbr_account, is_valid_correspondent_account,
    is_valid_inn, is_valid_inn_10, is_valid_inn_12, is_valid_kpp, is_valid_ogrn, is_valid_ogrnip,
    is_valid_oms_enp, is_valid_settlement_account, is_valid_snils, validate_card_number,
    validate_snils,
};
pub use domain::detectors::{resolve_non_overlapping, scan_ru_pii};
pub use domain::dictionary::{DictionaryEntity, SessionDictionary, SessionDictionaryBuilder};
pub use domain::encoding::{
    BinaryKind, Date1cMapping, DecodedInput, DecodedText, SourceEncoding, decode_bytes,
    decode_cp1251, detect_binary, normalize_1c_dates,
};
pub use domain::error::RuPiiError;
pub use domain::fields::{
    FieldClassification, PreservedKind, SafeFieldReason, classify_field_name,
    classify_preserved_value, is_bsl_identifier, is_chart_of_accounts_code, is_document_date,
    is_valid_safe_field_value, is_vat_rate,
};
pub use domain::homoglyph::{
    CharSpan, NormalizedText, fold_confusable_to_cyrillic, is_cyrillic, is_invisible,
    normalize_for_match, normalize_space, span_has_obfuscation, strip_invisibles,
};
pub use domain::scoped_sink::{
    Local1cOData, LocalMisFhir, LocalSink, LocalSqlDwh, LocalUserUi, TypedScopedCap,
};
pub use domain::session_risk::{
    CATEGORY_COUNT as SESSION_RISK_CATEGORY_COUNT, ExtractedSignal,
    MAX_TOTAL_BITS as SESSION_RISK_MAX_TOTAL_BITS, QuasiCategory,
};
pub use domain::tokens::{
    MAX_SEMANTIC_TOKEN_BYTES, SemanticToken, SemanticTokenSpan, iter_semantic_tokens,
};
pub use domain::types::{DetectedRuSpan, DetectionBasis, PiiCategory152Fz, RuEntityKind};
pub use shell::{PseudonymizeOutput, RawBytesOutcome, RuPiiSession};
