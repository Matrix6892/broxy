//! JSON boundary adapter for 1C:Medicine and HL7 FHIR R4 payloads.
//!
//! Keeps untyped `serde_json::Value` strictly outside `domain/`, translating external JSON
//! into typed domain scrubbing stats and [`LabObservation`] values.

use serde_json::{Map, Value};

use crate::domain::clinical_scrub::{
    ClinicalFormat, ScrubReport, ScrubStats, finalize_report, is_dob_json_key,
    is_geo_json_key, is_occ_json_key, is_shift_date_json_key, is_strip_json_key,
    normalize_json_key,
};
use crate::domain::clinical_text::scrub_free_text;
use crate::domain::error::MedicalError;
use crate::domain::lab_digest::{LabDigest, LabObservation, ReferenceRange, format_lab_digest};
use crate::domain::timeline::{TimelineAnchor, parse_any_date};

/// Scrubs a 1C:Medicine or HL7 FHIR R4 JSON payload structurally, isolating each patient
/// entry in FHIR `Bundle.entry[]` arrays so multi-patient risk never overwrites or leaks.
pub fn scrub_clinical_json(
    raw_json: &str,
    anchor: TimelineAnchor,
) -> Result<ScrubReport, MedicalError> {
    let mut value: Value =
        serde_json::from_str(raw_json).map_err(|e| MedicalError::InvalidJson(e.to_string()))?;
    let mut ctx = JsonScrubCtx::new(anchor);
    scrub_json_value(&mut value, &mut ctx)?;
    let scrubbed = serde_json::to_string_pretty(&value)
        .map_err(|e| MedicalError::InvalidJson(e.to_string()))?;
    let mut report = finalize_report(
        ClinicalFormat::Json1cOrFhir,
        raw_json,
        scrubbed,
        &ctx.stats,
        anchor,
    );
    if let Some(worst) = ctx.worst_entry_risk
        && risk_rank(worst.decision) > risk_rank(report.risk.decision)
    {
        report.risk = worst;
    }
    Ok(report)
}

fn risk_rank(d: crate::domain::risk::QuasiIdDecision) -> u8 {
    match d {
        crate::domain::risk::QuasiIdDecision::Low => 0,
        crate::domain::risk::QuasiIdDecision::Coarsened => 1,
        crate::domain::risk::QuasiIdDecision::Blocked => 2,
    }
}

/// Parses 1C:Medicine JSON arrays or HL7 FHIR R4 `Observation` / `Bundle` payloads into a [`LabDigest`].
pub fn digest_from_json(raw_json: &str, anchor: TimelineAnchor) -> Result<LabDigest, MedicalError> {
    let value: Value =
        serde_json::from_str(raw_json).map_err(|e| MedicalError::InvalidJson(e.to_string()))?;
    let items = locate_observation_array(&value).ok_or(MedicalError::MissingObservations)?;
    let mut observations = Vec::with_capacity(items.len());
    for item in items {
        observations.push(parse_single_observation(item)?);
    }
    format_lab_digest(&observations, anchor, raw_json.len())
}

struct JsonScrubCtx {
    anchor: TimelineAnchor,
    stats: ScrubStats,
    worst_entry_risk: Option<crate::domain::risk::QuasiIdRiskReport>,
}

impl JsonScrubCtx {
    fn new(anchor: TimelineAnchor) -> Self {
        Self {
            anchor,
            stats: ScrubStats::default(),
            worst_entry_risk: None,
        }
    }

    fn merge_child(&mut self, child: Self, child_raw: &str, child_scrubbed: String) {
        self.stats.identifiers_removed += child.stats.identifiers_removed;
        self.stats.dates_shifted += child.stats.dates_shifted;
        self.stats.geo_leak |= child.stats.geo_leak;
        self.stats.occ_leak |= child.stats.occ_leak;
        self.stats.age = merge_age_risk(self.stats.age, child.stats.age);
        let entry_report = finalize_report(
            ClinicalFormat::Json1cOrFhir,
            child_raw,
            child_scrubbed,
            &child.stats,
            child.anchor,
        );
        let candidate = match child.worst_entry_risk {
            Some(w) if risk_rank(w.decision) > risk_rank(entry_report.risk.decision) => w,
            _ => entry_report.risk,
        };
        let replace = self
            .worst_entry_risk
            .as_ref()
            .is_none_or(|cur| risk_rank(candidate.decision) > risk_rank(cur.decision));
        if replace {
            self.worst_entry_risk = Some(candidate);
        }
    }
}

fn merge_age_risk(
    current: Option<crate::domain::timeline::AgeBucket>,
    incoming: Option<crate::domain::timeline::AgeBucket>,
) -> Option<crate::domain::timeline::AgeBucket> {
    match (current, incoming) {
        (Some(crate::domain::timeline::AgeBucket::NinetyPlus), _)
        | (_, Some(crate::domain::timeline::AgeBucket::NinetyPlus)) => {
            Some(crate::domain::timeline::AgeBucket::NinetyPlus)
        }
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, b) => b,
    }
}

fn scrub_json_value(value: &mut Value, ctx: &mut JsonScrubCtx) -> Result<(), MedicalError> {
    match value {
        Value::Object(map) => scrub_json_object(map, ctx)?,
        Value::Array(items) => {
            for item in items {
                scrub_json_value(item, ctx)?;
            }
        }
        Value::String(s) => {
            let text_stats = scrub_free_text(s, ctx.anchor);
            ctx.stats.identifiers_removed += text_stats.identifiers_removed;
            ctx.stats.dates_shifted += text_stats.dates_shifted;
            ctx.stats.geo_leak |= text_stats.settlement_marker_seen;
            ctx.stats.occ_leak |= text_stats.occupation_marker_seen;
            *s = text_stats.text;
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}

fn scrub_json_object(map: &mut Map<String, Value>, ctx: &mut JsonScrubCtx) -> Result<(), MedicalError> {
    let is_identifying_resource = map
        .get("resourceType")
        .and_then(Value::as_str)
        .is_some_and(is_identifying_fhir_resource);
    let is_ref_obj = map.contains_key("reference");
    if is_identifying_resource && map.remove("id").is_some() {
        ctx.stats.identifiers_removed += 1;
    }
    if is_ref_obj {
        if map.remove("reference").is_some() {
            ctx.stats.identifiers_removed += 1;
        }
        if map.remove("display").is_some() {
            ctx.stats.identifiers_removed += 1;
        }
    }
    let is_bundle = map.get("resourceType").and_then(Value::as_str) == Some("Bundle");
    let keys: Vec<String> = map.keys().cloned().collect();
    for key in keys {
        let norm = normalize_json_key(&key);
        ctx.stats.geo_leak |= is_geo_json_key(&norm);
        ctx.stats.occ_leak |= is_occ_json_key(&norm);
        if is_fhir_clinical_name_context(map, &norm) {
            continue;
        }
        if is_bundle && norm == "entry"
            && let Some(Value::Array(entries)) = map.get_mut(&key)
        {
            let patient_count = entries
                .iter()
                .filter(|e| entry_resource_type(e) == Some("Patient"))
                .count();
            let multi_patient = patient_count > 1;
            let mut cohort_idx: u64 = 0;
            for entry in entries.iter_mut() {
                if multi_patient && entry_resource_type(entry) == Some("Patient") {
                    cohort_idx += 1;
                }
                let raw_entry = serde_json::to_string(entry)
                    .map_err(|e| MedicalError::InvalidJson(e.to_string()))?;
                let entry_anchor = if multi_patient {
                    ctx.anchor.derive_sub_episode(cohort_idx.max(1))
                } else {
                    ctx.anchor
                };
                let mut child_ctx = JsonScrubCtx::new(entry_anchor);
                scrub_json_value(entry, &mut child_ctx)?;
                let scrubbed_entry = serde_json::to_string(entry)
                    .map_err(|e| MedicalError::InvalidJson(e.to_string()))?;
                ctx.merge_child(child_ctx, &raw_entry, scrubbed_entry);
            }
            continue;
        }
        if norm == "subject" {
            if map.remove(&key).is_some() {
                ctx.stats.identifiers_removed += 1;
            }
            continue;
        }
        if is_strip_json_key(&norm) {
            map.remove(&key);
            ctx.stats.identifiers_removed += 1;
            continue;
        }
        if is_dob_json_key(&norm) {
            if let Some(Value::String(raw_dob)) = map.remove(&key)
                && let Ok(dob) = parse_any_date(&raw_dob)
            {
                let bucket = ctx.anchor.age_bucket(dob);
                ctx.stats.age = merge_age_risk(ctx.stats.age, Some(bucket));
                map.insert("age".to_string(), Value::String(bucket.format_token()));
            }
            ctx.stats.identifiers_removed += 1;
            continue;
        }
        if is_shift_date_json_key(&norm)
            && let Some(Value::String(raw_date)) = map.get_mut(&key)
            && let Ok(parsed) = parse_any_date(raw_date)
            && let Ok(rel) = ctx.anchor.shift(parsed)
        {
            *raw_date = rel.format_marker();
            ctx.stats.dates_shifted += 1;
            continue;
        }
        if let Some(child) = map.get_mut(&key) {
            scrub_json_value(child, ctx)?;
        }
    }
    Ok(())
}

fn entry_resource_type(entry: &Value) -> Option<&str> {
    entry.get("resource").unwrap_or(entry).get("resourceType").and_then(Value::as_str)
}

fn is_identifying_fhir_resource(rt: &str) -> bool {
    matches!(
        rt,
        "Patient" | "Practitioner" | "PractitionerRole" | "RelatedPerson" | "Person"
            | "Organization" | "Encounter" | "Location" | "Account" | "Coverage"
    )
}

fn is_fhir_clinical_name_context(map: &Map<String, Value>, norm_key: &str) -> bool {
    if norm_key != "name" {
        return false;
    }
    let res = map.get("resourceType").and_then(Value::as_str);
    matches!(res, Some("Observation" | "Condition" | "Medication"))
}

fn locate_observation_array(root: &Value) -> Option<&[Value]> {
    if let Some(arr) = root.as_array() {
        return Some(arr.as_slice());
    }
    let obj = root.as_object()?;
    for key in ["observations", "анализы", "РезультатыАнализов", "entry"] {
        if let Some(arr) = obj.get(key).and_then(Value::as_array) {
            return Some(arr.as_slice());
        }
    }
    None
}

fn parse_single_observation(raw: &Value) -> Result<LabObservation, MedicalError> {
    let item = raw.get("resource").unwrap_or(raw);
    let obj = item.as_object().ok_or_else(|| {
        MedicalError::InvalidLabValue("observation must be JSON object".to_string())
    })?;
    let code = extract_code(obj)
        .ok_or_else(|| MedicalError::InvalidLabValue("missing analyte code/name".to_string()))?;
    let (value, fhir_unit) = extract_value_and_unit(obj)
        .ok_or_else(|| MedicalError::InvalidLabValue(format!("missing numeric value for {code}")))?;
    let unit = extract_first_str(obj, &["unit", "единица", "ЕдиницаИзмерения"])
        .map(str::to_string)
        .or(fhir_unit)
        .unwrap_or_default();
    let raw_date =
        extract_first_str(obj, &["date", "дата", "ДатаАнализа", "effectiveDateTime", "issued"])
            .ok_or_else(|| MedicalError::InvalidLabValue(format!("missing date for {code}")))?;
    let date = parse_any_date(raw_date)?;
    let reference = extract_reference(obj);

    Ok(LabObservation {
        code,
        unit,
        date,
        value,
        reference,
    })
}

fn extract_code(obj: &Map<String, Value>) -> Option<String> {
    if let Some(s) =
        extract_first_str(obj, &["code", "analyte", "показатель", "Наименование", "name"])
    {
        return Some(s.to_string());
    }
    let coding = obj.get("code")?.get("coding")?.as_array()?.first()?;
    coding
        .get("display")
        .or_else(|| coding.get("code"))
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn extract_value_and_unit(obj: &Map<String, Value>) -> Option<(f64, Option<String>)> {
    if let Some(vq) = obj.get("valueQuantity").and_then(Value::as_object) {
        let num = vq.get("value").and_then(Value::as_f64)?;
        let unit = vq.get("unit").and_then(Value::as_str).map(str::to_string);
        return Some((num, unit));
    }
    for key in ["value", "значение", "Значение", "result"] {
        if let Some(num) = obj.get(key).and_then(Value::as_f64) {
            return Some((num, None));
        }
    }
    None
}

fn extract_reference(obj: &Map<String, Value>) -> ReferenceRange {
    if let Some(arr) = obj.get("referenceRange").and_then(Value::as_array)
        && let Some(first) = arr.first().and_then(Value::as_object)
    {
        return ReferenceRange {
            low: first.get("low").and_then(|v| v.get("value")).and_then(Value::as_f64),
            high: first.get("high").and_then(|v| v.get("value")).and_then(Value::as_f64),
            critical_low: None,
            critical_high: None,
        };
    }
    ReferenceRange {
        low: obj.get("ref_low").or_else(|| obj.get("норма_мин")).and_then(Value::as_f64),
        high: obj.get("ref_high").or_else(|| obj.get("норма_макс")).and_then(Value::as_f64),
        critical_low: obj.get("crit_low").and_then(Value::as_f64),
        critical_high: obj.get("crit_high").and_then(Value::as_f64),
    }
}

fn extract_first_str<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for &key in keys {
        if let Some(s) = obj.get(key).and_then(Value::as_str) {
            return Some(s);
        }
    }
    None
}
