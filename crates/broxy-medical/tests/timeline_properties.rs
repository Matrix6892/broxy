//! Property-based tests for reversible clinical timeline math, age bucketing,
//! and redaction of anchor metadata in Debug output.

use broxy_medical::{
    AgeBucket, ClinicalDate, MedicalError, RelativeDay, TimelineAnchor, relink_markers,
    shift_text_dates,
};
use proptest::prelude::*;

fn valid_date_strategy() -> impl Strategy<Value = ClinicalDate> {
    (1900i32..=2199, 1u8..=12, 1u8..=28)
        .prop_filter_map("valid calendar date", |(y, m, d)| ClinicalDate::new(y, m, d).ok())
}

proptest! {
    #[test]
    fn shift_unshift_is_exact_involution(anchor_date in valid_date_strategy(), target in valid_date_strategy()) {
        let anchor = TimelineAnchor::new(anchor_date);
        let rel = anchor.shift(target).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let restored = anchor.unshift(rel).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(restored, target);
    }

    #[test]
    fn relative_day_marker_roundtrips(days in -20_000i32..=20_000) {
        let rel = RelativeDay::new(days);
        let marker = rel.format_marker();
        let parsed = RelativeDay::parse_marker(&marker)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(parsed, rel);
    }

    #[test]
    fn age_bucket_coarsens_ninety_plus_and_bounds_younger(
        birth_year in 1905i32..=2020,
        ref_year in 2000i32..=2095,
        month in 1u8..=12,
        day in 1u8..=28,
    ) {
        let Ok(dob) = ClinicalDate::new(birth_year, month, day) else {
            return Ok(());
        };
        let Ok(reference) = ClinicalDate::new(ref_year, month, day) else {
            return Ok(());
        };
        let bucket = AgeBucket::from_birth_date(dob, reference);
        let expected_years = ref_year.saturating_sub(birth_year);
        if expected_years >= 90 {
            prop_assert_eq!(bucket, AgeBucket::NinetyPlus);
        } else if expected_years >= 0 {
            prop_assert_eq!(bucket.is_elderly_coarsened(), false);
            prop_assert_eq!(bucket, AgeBucket::Years(u8::try_from(expected_years).unwrap_or(0)));
        } else {
            prop_assert_eq!(bucket, AgeBucket::Years(0));
        }
    }

    #[test]
    fn russian_text_date_shift_and_relink_roundtrip(
        anchor_date in valid_date_strategy(),
        d1 in valid_date_strategy(),
        d2 in valid_date_strategy(),
    ) {
        let anchor = TimelineAnchor::new(anchor_date);
        let raw = format!("Старт {} контроль {} финал.", d1.to_ru(), d2.to_ru());
        let (shifted, count) = shift_text_dates(&raw, anchor);
        prop_assert_eq!(count, 2);
        prop_assert!(!shifted.contains(&d1.to_ru()));
        prop_assert!(!shifted.contains(&d2.to_ru()));
        let restored = relink_markers(&shifted, anchor, true);
        prop_assert_eq!(restored, raw);
    }
}

#[test]
fn timeline_anchor_debug_is_redacted() -> Result<(), MedicalError> {
    let secret_anchor = ClinicalDate::new(2026, 2, 3)?;
    let anchor = TimelineAnchor::new(secret_anchor);
    let debug = format!("{anchor:?}");
    assert_eq!(debug, "TimelineAnchor([REDACTED])");
    assert!(!debug.contains("2026"));
    Ok(())
}

#[test]
fn leap_year_validation_enforced() {
    assert!(ClinicalDate::new(2024, 2, 29).is_ok());
    assert!(ClinicalDate::new(2026, 2, 29).is_err());
    assert!(ClinicalDate::new(1900, 2, 29).is_err());
    assert!(ClinicalDate::new(2000, 2, 29).is_ok());
}
