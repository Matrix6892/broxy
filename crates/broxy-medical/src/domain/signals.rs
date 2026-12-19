//! Extraction and preservation verification for clinical signal tokens
//! (ICD-10 codes, vitals, dosages, and numeric laboratory observations).

use std::collections::BTreeSet;

/// Structured inventory of high-value clinical signals extracted from a document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClinicalSignals {
    /// ICD-10 / МКБ-10 codes (e.g. `J18.9`, `I10`, `E11.9`).
    pub icd10_codes: BTreeSet<String>,
    /// Medication dosage expressions (e.g. `500 мг`, `1000 МЕ`, `5 мл`).
    pub dosages: BTreeSet<String>,
    /// Vital sign expressions (e.g. `АД 150/95`, `SpO2 94%`, `t 38.4`).
    pub vitals: BTreeSet<String>,
    /// Lab markers paired with their numeric values (e.g. `CRP 84`, `Hb 98`, `WBC 16.4`).
    pub lab_tokens: BTreeSet<String>,
}

/// Proof report comparing clinical signals before and after scrubbing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalPreservationReport {
    pub missing_icd10: Vec<String>,
    pub missing_dosages: Vec<String>,
    pub missing_vitals: Vec<String>,
    pub missing_labs: Vec<String>,
}

impl SignalPreservationReport {
    /// Returns true if 100% of extracted clinical signals survived scrubbing.
    #[must_use]
    pub fn is_fully_preserved(&self) -> bool {
        self.missing_icd10.is_empty()
            && self.missing_dosages.is_empty()
            && self.missing_vitals.is_empty()
            && self.missing_labs.is_empty()
    }
}

/// Extracts ICD-10 codes, dosages, vitals, and lab tokens from clinical text.
#[must_use]
pub fn extract_clinical_signals(text: &str) -> ClinicalSignals {
    let mut signals = ClinicalSignals::default();
    extract_icd10(text, &mut signals.icd10_codes);
    extract_dosages(text, &mut signals.dosages);
    extract_vitals(text, &mut signals.vitals);
    extract_labs(text, &mut signals.lab_tokens);
    signals
}

/// Verifies that all signals present in `original` remain present in `scrubbed`.
#[must_use]
pub fn verify_signal_preservation(original: &str, scrubbed: &str) -> SignalPreservationReport {
    let before = extract_clinical_signals(original);
    let after = extract_clinical_signals(scrubbed);
    SignalPreservationReport {
        missing_icd10: diff_sorted(&before.icd10_codes, &after.icd10_codes),
        missing_dosages: diff_sorted(&before.dosages, &after.dosages),
        missing_vitals: diff_sorted(&before.vitals, &after.vitals),
        missing_labs: diff_sorted(&before.lab_tokens, &after.lab_tokens),
    }
}

fn diff_sorted(before: &BTreeSet<String>, after: &BTreeSet<String>) -> Vec<String> {
    before.difference(after).cloned().collect()
}

fn extract_icd10(text: &str, out: &mut BTreeSet<String>) {
    for raw in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.')) {
        let token = raw.trim_matches('.');
        if is_valid_icd10(token) {
            out.insert(token.to_string());
        }
    }
}

/// Checks strict ICD-10 syntax: `[A-Z][0-9]{2}(?:\.[0-9A-Z]{1,2})?`.
#[must_use]
pub fn is_valid_icd10(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() < 3 || bytes.len() > 6 {
        return false;
    }
    let Some(&lead) = bytes.first() else {
        return false;
    };
    if !lead.is_ascii_uppercase() {
        return false;
    }
    let Some(&d1) = bytes.get(1) else {
        return false;
    };
    let Some(&d2) = bytes.get(2) else {
        return false;
    };
    if !d1.is_ascii_digit() || !d2.is_ascii_digit() {
        return false;
    }
    if bytes.len() == 3 {
        return true;
    }
    if bytes.get(3) != Some(&b'.') {
        return false;
    }
    let suffix = bytes.get(4..).unwrap_or(&[]);
    (1..=2).contains(&suffix.len()) && suffix.iter().all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
}

const DOSAGE_UNITS: &[&str] = &[
    "мкг", "мг", "мл", "ме", "ед", "г", "mcg", "mg", "ml", "iu",
];

fn extract_dosages(text: &str, out: &mut BTreeSet<String>) {
    let tokens: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | ':' | '"'))
        .filter(|s| !s.is_empty())
        .collect();
    for (idx, &tok) in tokens.iter().enumerate() {
        if let Some((num, unit)) = split_num_unit(tok)
            && is_dosage_unit(unit)
        {
            out.insert(format!("{num} {}", normalize_unit(unit)));
            continue;
        }
        if is_plain_number(tok)
            && let Some(&next) = tokens.get(idx + 1)
            && is_dosage_unit(next)
        {
            out.insert(format!("{tok} {}", normalize_unit(next)));
        }
    }
}

fn is_dosage_unit(unit: &str) -> bool {
    let clean = unit.trim_matches('.').to_lowercase();
    DOSAGE_UNITS.contains(&clean.as_str())
}

fn normalize_unit(unit: &str) -> String {
    unit.trim_matches('.').to_lowercase()
}

fn extract_vitals(text: &str, out: &mut BTreeSet<String>) {
    let tokens: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | ':' | '"'))
        .filter(|s| !s.is_empty())
        .collect();
    for (idx, &tok) in tokens.iter().enumerate() {
        let lower = tok.to_lowercase();
        let Some(&next) = tokens.get(idx + 1) else {
            continue;
        };
        if matches!(lower.as_str(), "ад" | "bp") && is_bp_pair(next) {
            out.insert(format!("BP {next}"));
        } else if lower == "spo2" && next.trim_end_matches('%').chars().all(|c| c.is_ascii_digit()) && !next.is_empty() {
            out.insert(format!("SpO2 {}%", next.trim_end_matches('%')));
        } else if matches!(lower.as_str(), "чсс" | "hr") && is_plain_number(next) {
            out.insert(format!("HR {next}"));
        } else if matches!(lower.as_str(), "t" | "т" | "temp") {
            let trimmed = next.trim_end_matches("°C").trim_end_matches("°С").trim_end_matches('C');
            if is_plain_number(trimmed) {
                out.insert(format!("t {trimmed}"));
            }
        }
    }
}

const LAB_NAMES: &[(&str, &str)] = &[
    ("crp", "CRP"),
    ("срб", "CRP"),
    ("hb", "Hb"),
    ("гемоглобин", "Hb"),
    ("wbc", "WBC"),
    ("лейкоциты", "WBC"),
    ("plt", "PLT"),
    ("тромбоциты", "PLT"),
    ("cr", "Cr"),
    ("креатинин", "Cr"),
    ("alt", "ALT"),
    ("алт", "ALT"),
    ("ast", "AST"),
    ("аст", "AST"),
    ("соэ", "ESR"),
    ("esr", "ESR"),
    ("глюкоза", "Glu"),
    ("glu", "Glu"),
];

fn extract_labs(text: &str, out: &mut BTreeSet<String>) {
    let tokens: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | ':' | '=' | '"'))
        .filter(|s| !s.is_empty())
        .collect();
    for (idx, &tok) in tokens.iter().enumerate() {
        let lower = tok.to_lowercase();
        let Some((_, canonical)) = LAB_NAMES.iter().find(|(k, _)| *k == lower) else {
            continue;
        };
        if let Some(&next) = tokens.get(idx + 1) {
            let stripped = next.trim_end_matches(['↑', '↓', 'N']);
            if is_plain_number(stripped) {
                out.insert(format!("{canonical} {stripped}"));
            }
        }
    }
}

fn split_num_unit(token: &str) -> Option<(&str, &str)> {
    let split = token
        .char_indices()
        .find(|(_, c)| !(c.is_ascii_digit() || *c == '.' || *c == ','))?
        .0;
    if split == 0 {
        return None;
    }
    let num = token.get(..split)?;
    let unit = token.get(split..)?;
    if is_plain_number(num) && !unit.is_empty() {
        Some((num, unit))
    } else {
        None
    }
}

fn is_plain_number(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let mut seen_sep = false;
    let mut digits = 0usize;
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            digits += 1;
        } else if (ch == '.' || ch == ',') && !seen_sep {
            seen_sep = true;
        } else {
            return false;
        }
    }
    digits > 0
}

fn is_bp_pair(s: &str) -> bool {
    let Some((sys, dia)) = s.split_once('/') else {
        return false;
    };
    !sys.is_empty()
        && !dia.is_empty()
        && sys.bytes().all(|b| b.is_ascii_digit())
        && dia.bytes().all(|b| b.is_ascii_digit())
}
