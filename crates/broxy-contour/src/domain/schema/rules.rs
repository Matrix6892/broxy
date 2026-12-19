//! Deterministic token-matching rules implementing the 5-tier lattice precedence:
//! `DirectPii > FreeTextDanger > QuasiId > Commercial > StructuralSafe`.
use crate::domain::schema::lexicon::{
    COMMERCIAL_SUBSTR, DIRECT_PII_CONTACT_SUBSTR, DIRECT_PII_ID_EXACT, DIRECT_PII_ID_SUBSTR,
    FREE_TEXT_SUBSTR, QUASI_DEMOGRAPHIC_EXACT, QUASI_DEMOGRAPHIC_SUBSTR, QUASI_TEMPORAL_GEO_SUBSTR,
    STRUCTURAL_CODE_SUBSTR, STRUCTURAL_FLAG_EXACT,
};
use crate::domain::schema::{
    ClassificationPolicy, ClassificationRule, FieldDescriptor, FieldType, SecurityClass,
};

pub(super) fn evaluate(
    entity_name: &str,
    field: &FieldDescriptor,
    policy: ClassificationPolicy,
) -> (SecurityClass, ClassificationRule, Option<String>) {
    let raw_lower = field.name().to_lowercase();
    let compact = compact_alnum(&raw_lower);
    let tokens = split_tokens(field.name());

    if let Some(hit) = match_exact(&tokens, &compact, DIRECT_PII_ID_EXACT)
        .or_else(|| match_substr(&raw_lower, &compact, DIRECT_PII_ID_SUBSTR))
    {
        return (
            SecurityClass::DirectPii,
            ClassificationRule::DirectPiiIdentifier,
            Some(hit),
        );
    }
    if let Some(hit) = match_substr(&raw_lower, &compact, DIRECT_PII_CONTACT_SUBSTR) {
        return (
            SecurityClass::DirectPii,
            ClassificationRule::DirectPiiContactOrBank,
            Some(hit),
        );
    }
    if let Some(hit) = match_substr(&raw_lower, &compact, FREE_TEXT_SUBSTR) {
        return (
            SecurityClass::FreeTextDanger,
            ClassificationRule::FreeTextNarrative,
            Some(hit),
        );
    }
    if let Some(hit) = match_exact(&tokens, &compact, QUASI_DEMOGRAPHIC_EXACT)
        .or_else(|| match_substr(&raw_lower, &compact, QUASI_DEMOGRAPHIC_SUBSTR))
    {
        return (
            SecurityClass::QuasiId,
            ClassificationRule::QuasiIdentifierDemographic,
            Some(hit),
        );
    }
    if let Some(hit) = match_substr(&raw_lower, &compact, QUASI_TEMPORAL_GEO_SUBSTR) {
        return (
            SecurityClass::QuasiId,
            ClassificationRule::QuasiIdentifierTemporalOrGeo,
            Some(hit),
        );
    }
    if let Some(hit) = match_substr(&raw_lower, &compact, COMMERCIAL_SUBSTR) {
        return (
            SecurityClass::Commercial,
            ClassificationRule::CommercialPricingOrCounterparty,
            Some(hit),
        );
    }
    if let Some(hit) = match_substr(&raw_lower, &compact, STRUCTURAL_CODE_SUBSTR) {
        return (
            SecurityClass::StructuralSafe,
            ClassificationRule::StructuralCodeOrLedger,
            Some(hit),
        );
    }
    if let Some(hit) = match_exact(&tokens, &compact, STRUCTURAL_FLAG_EXACT) {
        return (
            SecurityClass::StructuralSafe,
            ClassificationRule::StructuralMetadataFlag,
            Some(hit),
        );
    }
    evaluate_fallback(entity_name, field.field_type(), policy)
}

fn evaluate_fallback(
    entity_name: &str,
    field_type: FieldType,
    policy: ClassificationPolicy,
) -> (SecurityClass, ClassificationRule, Option<String>) {
    match field_type {
        FieldType::Boolean | FieldType::Enum => (
            SecurityClass::StructuralSafe,
            ClassificationRule::StructuralMetadataFlag,
            None,
        ),
        FieldType::Date | FieldType::DateTime => (
            SecurityClass::QuasiId,
            ClassificationRule::QuasiIdentifierTemporalOrGeo,
            None,
        ),
        FieldType::Binary => (
            SecurityClass::DirectPii,
            ClassificationRule::UnknownBinaryRedacted,
            None,
        ),
        FieldType::Text | FieldType::String { .. } => {
            if policy.fail_closed_unknown_strings || is_patient_or_hr_entity(entity_name) {
                (
                    SecurityClass::FreeTextDanger,
                    ClassificationRule::UnknownTextFailClosed,
                    None,
                )
            } else {
                (
                    SecurityClass::QuasiId,
                    ClassificationRule::UnknownNonTextConservative,
                    None,
                )
            }
        }
        FieldType::Integer | FieldType::Decimal | FieldType::Guid | FieldType::Unknown => (
            SecurityClass::QuasiId,
            ClassificationRule::UnknownNonTextConservative,
            None,
        ),
    }
}

fn is_patient_or_hr_entity(entity_name: &str) -> bool {
    let lower = entity_name.to_lowercase();
    ["patient", "пациент", "employee", "сотрудник", "физлиц"]
        .iter()
        .any(|needle| lower.contains(needle))
}

fn compact_alnum(input: &str) -> String {
    input.chars().filter(|c| c.is_alphanumeric()).collect()
}

fn split_tokens(input: &str) -> Vec<String> {
    let chars: Vec<char> = input.chars().collect();
    let mut out = Vec::new();
    let mut current = String::new();
    for (idx, &ch) in chars.iter().enumerate() {
        if !ch.is_alphanumeric() {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            continue;
        }
        let prev = idx.checked_sub(1).and_then(|i| chars.get(i).copied());
        let next = chars.get(idx + 1).copied();
        let camel_break = prev.is_some_and(char::is_lowercase) && ch.is_uppercase();
        let acronym_break = prev.is_some_and(char::is_uppercase)
            && ch.is_uppercase()
            && next.is_some_and(char::is_lowercase);
        if (camel_break || acronym_break) && !current.is_empty() {
            out.push(std::mem::take(&mut current));
        }
        for lc in ch.to_lowercase() {
            current.push(lc);
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn match_exact(tokens: &[String], compact: &str, needles: &[&str]) -> Option<String> {
    for needle in needles {
        let needle_compact = compact_alnum(needle);
        if compact == needle_compact || tokens.iter().any(|t| t == needle) {
            return Some((*needle).to_owned());
        }
    }
    None
}

fn match_substr(raw_lower: &str, compact: &str, needles: &[&str]) -> Option<String> {
    for needle in needles {
        let needle_compact = compact_alnum(needle);
        if raw_lower.contains(needle) || compact.contains(&needle_compact) {
            return Some((*needle).to_owned());
        }
    }
    None
}
