//! Specialized medical and clinical de-identification contour for Broxy.
//!
//! Pure Sans-I/O domain logic plus a thin JSON boundary adapter supporting:
//! - Reversible relative clinical timeline shifting (`T+0d`, `T+2d`, `T-14d`) and DOB age bucketing;
//! - Structural scrubbing for 1C:Medicine JSON, HL7 FHIR R4 JSON, SEMD (CDA R2) XML, and Russian free text;
//! - Clinical signal preservation checks (ICD-10, labs, vitals, dosages);
//! - Quasi-identifier uniqueness risk gating (fail-closed before external cloud egress);
//! - Compact laboratory trajectory digests.

pub mod domain;
pub mod shell;

pub use domain::clinical_scrub::{
    ClinicalFormat, ScrubReport, scrub_clinical_text, scrub_semd_xml,
};
pub use domain::semd_xml::looks_like_semd_xml;
pub use domain::error::MedicalError;
pub use domain::lab_digest::{
    LabDigest, LabObservation, LabSeries, ReferenceRange, TrendFlag, format_lab_digest,
};
pub use domain::risk::{
    QuasiIdDecision, QuasiIdFactor, QuasiIdInput, QuasiIdRiskReport, assess_quasi_id_risk,
    is_rare_icd10,
};
pub use domain::signals::{
    ClinicalSignals, SignalPreservationReport, extract_clinical_signals,
    verify_signal_preservation,
};
pub use domain::timeline::{
    AgeBucket, ClinicalDate, RelativeDay, TimelineAnchor, parse_any_date, parse_iso_date,
    parse_ru_date,
};
pub use domain::timeline_text::{relink_markers, shift_text_dates};
pub use shell::json_codec::{digest_from_json, scrub_clinical_json};
