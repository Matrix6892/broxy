//! Structural clinical scrubbing orchestration for SEMD (CDA R2) XML, Russian free text,
//! and typed JSON policy predicates (JSON wire parsing lives in `shell::json_codec`).

use super::clinical_text::{count_residual_direct_ids, scrub_free_text};
use super::error::MedicalError;
use super::risk::{QuasiIdInput, QuasiIdRiskReport, assess_quasi_id_risk};
use super::semd_xml::strip_semd_headers_and_times;
use super::signals::{SignalPreservationReport, extract_clinical_signals, verify_signal_preservation};
use super::timeline::{AgeBucket, TimelineAnchor};
use super::timeline_text::shift_text_dates;

/// Recognized clinical document format handled by the scrubber.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClinicalFormat {
    Json1cOrFhir,
    SemdCdaXml,
    RussianFreeText,
}

/// Complete output of a clinical Gate-1 scrubbing pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrubReport {
    pub format: ClinicalFormat,
    pub scrubbed: String,
    pub identifiers_removed: usize,
    pub dates_shifted: usize,
    pub age: Option<AgeBucket>,
    pub preservation: SignalPreservationReport,
    pub risk: QuasiIdRiskReport,
}

/// Accumulated scrubbing counters passed from boundary codecs into report finalization.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScrubStats {
    pub identifiers_removed: usize,
    pub dates_shifted: usize,
    pub age: Option<AgeBucket>,
    pub geo_leak: bool,
    pub occ_leak: bool,
}

const STRIP_JSON_KEYS: &[&str] = &[
    "фио", "пациент", "фамилия", "имя", "отчество", "родственник",
    "полисомс", "омс", "снилс", "паспорт", "адрес", "телефон", "email",
    "местоработы", "местоучебы", "должность", "профессия", "номеркарты",
    "номериб", "историяболезни", "врач", "лечащийврач", "исполнитель",
    "медсестра", "организация", "клиника", "отделение", "палата", "койка",
    "населенныйпункт", "район", "город",
    "name", "patientname", "identifier", "telecom", "address", "contact",
    "managingorganization", "generalpractitioner", "practitioner", "organization",
    "location", "snils", "oms", "passport", "workplace", "occupation", "ward", "bed",
    "medicalrecordnumber", "cardnumber", "clinic", "department",
    "fullurl", "patient", "performer", "author", "requester", "asserter",
    "recorder", "participant", "custodian", "attester", "beneficiary", "recipient",
    "encounter", "individual",
];

const DOB_JSON_KEYS: &[&str] = &["датарождения", "birthdate", "dob", "birth_date"];

const DATE_JSON_KEYS: &[&str] = &[
    "дата", "датаприема", "датапоступления", "датавыписки", "датаанализа",
    "датаисследования", "effectivedatetime", "onsetdatetime", "recordeddate",
    "authoredon", "issued", "date", "admissiondate", "dischargedate",
];

/// Normalizes a 1C or FHIR JSON key for case- and separator-insensitive policy matching.
#[must_use]
pub fn normalize_json_key(key: &str) -> String {
    key.chars()
        .filter(|c| *c != '_' && *c != '-' && *c != ' ')
        .flat_map(|c| match c {
            'ё' | 'Ё' => 'е',
            other => other,
        }.to_lowercase())
        .collect()
}

#[must_use]
pub fn is_strip_json_key(norm_key: &str) -> bool {
    STRIP_JSON_KEYS.contains(&norm_key)
}

#[must_use]
pub fn is_dob_json_key(norm_key: &str) -> bool {
    DOB_JSON_KEYS.contains(&norm_key)
}

#[must_use]
pub fn is_shift_date_json_key(norm_key: &str) -> bool {
    DATE_JSON_KEYS.contains(&norm_key)
}

#[must_use]
pub fn is_geo_json_key(norm_key: &str) -> bool {
    matches!(norm_key, "населенныйпункт" | "город" | "район" | "address")
}

#[must_use]
pub fn is_occ_json_key(norm_key: &str) -> bool {
    matches!(norm_key, "местоработы" | "должность" | "профессия" | "occupation" | "workplace")
}

/// Scrubs a SEMD (HL7 CDA R2) XML snippet by stripping personal/institutional header blocks,
/// shifting `effectiveTime` values, and running free-text scrubbing on the body.
pub fn scrub_semd_xml(raw_xml: &str, anchor: TimelineAnchor) -> Result<ScrubReport, MedicalError> {
    let (with_times, stripped_headers, shifted_times) =
        strip_semd_headers_and_times(raw_xml, anchor)?;
    let text_stats = scrub_free_text(&with_times, anchor);
    let stats = ScrubStats {
        identifiers_removed: stripped_headers + text_stats.identifiers_removed,
        dates_shifted: shifted_times + text_stats.dates_shifted,
        age: extract_age_from_text(&text_stats.text),
        geo_leak: text_stats.settlement_marker_seen,
        occ_leak: text_stats.occupation_marker_seen,
    };
    Ok(finalize_report(
        ClinicalFormat::SemdCdaXml,
        raw_xml,
        text_stats.text,
        &stats,
        anchor,
    ))
}

/// Scrubs unstructured Russian clinical anamnesis or discharge summary text.
#[must_use]
pub fn scrub_clinical_text(raw_text: &str, anchor: TimelineAnchor) -> ScrubReport {
    let text_stats = scrub_free_text(raw_text, anchor);
    let stats = ScrubStats {
        identifiers_removed: text_stats.identifiers_removed,
        dates_shifted: text_stats.dates_shifted,
        age: extract_age_from_text(&text_stats.text),
        geo_leak: text_stats.settlement_marker_seen,
        occ_leak: text_stats.occupation_marker_seen,
    };
    finalize_report(
        ClinicalFormat::RussianFreeText,
        raw_text,
        text_stats.text,
        &stats,
        anchor,
    )
}

/// Builds a complete [`ScrubReport`] with clinical signal preservation proof and quasi-ID risk score.
#[must_use]
pub fn finalize_report(
    format: ClinicalFormat,
    original: &str,
    scrubbed: String,
    stats: &ScrubStats,
    anchor: TimelineAnchor,
) -> ScrubReport {
    let signals = extract_clinical_signals(&scrubbed);
    let preservation = verify_signal_preservation(original, &scrubbed);
    let (_, residual_dates) = shift_text_dates(&scrubbed, anchor);
    let residual_ids = count_residual_direct_ids(&scrubbed);

    let risk = assess_quasi_id_risk(&QuasiIdInput {
        age: stats.age,
        icd10_codes: signals.icd10_codes.into_iter().collect(),
        has_small_settlement_leak: stats.geo_leak,
        has_rare_occupation_leak: stats.occ_leak,
        residual_absolute_dates: residual_dates,
        residual_direct_identifiers: residual_ids,
    });

    ScrubReport {
        format,
        scrubbed,
        identifiers_removed: stats.identifiers_removed,
        dates_shifted: stats.dates_shifted,
        age: stats.age,
        preservation,
        risk,
    }
}

fn extract_age_from_text(text: &str) -> Option<AgeBucket> {
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("Age:") {
            let tok = rest.trim();
            if tok == ">=90y" {
                return Some(AgeBucket::NinetyPlus);
            }
            if let Some(num) = tok.strip_suffix('y')
                && let Ok(years) = num.parse::<u8>()
            {
                return Some(AgeBucket::Years(years));
            }
        }
    }
    None
}
