//! Property-based tests (`Layer B`) for UTF-8 safety, non-overlapping spans, Russian declension
//! referential integrity, and Zero-Trace 152-FZ audit invariants.

use broxy_ru_pii::{
    AuditDay, RuEntityKind, RuPiiSession, SessionDictionaryBuilder, iter_semantic_tokens,
    scan_ru_pii,
};
use broxy_vault::{SessionSalt, Vault, VaultConfig};
use proptest::prelude::*;

proptest! {
    #[test]
    fn prop_scan_ru_pii_never_panics_and_emits_sorted_non_overlapping_utf8_spans(
        text in ".*"
    ) {
        let spans = scan_ru_pii(&text);
        let mut prev_end = 0usize;
        for span in spans {
            prop_assert!(span.start < span.end);
            prop_assert!(span.start >= prev_end);
            prop_assert!(span.end <= text.len());
            prop_assert!(text.is_char_boundary(span.start));
            prop_assert!(text.is_char_boundary(span.end));
            prev_end = span.end;
        }
    }

    #[test]
    fn prop_russian_ov_ev_surnames_keep_referential_integrity_and_zero_trace_audit(
        stem in prop_oneof![
            Just("Кузнец"),
            Just("Мороз"),
            Just("Волк"),
            Just("Сокол"),
            Just("Орл"),
            Just("Новик"),
            Just("Федор"),
            Just("Алексе"),
        ],
        suffix in prop_oneof![Just("ов"), Just("ев")],
        salt_byte in 1u8..=250,
    ) {
        let surname = format!("{stem}{suffix}");
        let full_name = format!("{surname} Иван Иванович");
        let mut builder = SessionDictionaryBuilder::new();
        builder
            .add_person(RuEntityKind::EmployeeName, &full_name)
            ?;
        let dict = builder.build()?;

        let vault = Vault::with_salt(
            VaultConfig::default(),
            SessionSalt::from_bytes([salt_byte; 32]),
        );
        let mut session = RuPiiSession::new(vault, dict);
        let day = AuditDay::from_ymd(2026, 12, 19)?;

        let input = format!(
            "Отчёт: {surname} И.И., передано {surname}у, согласовано с {surname}ым и И. И. {surname}."
        );
        let out = session
            .pseudonymize_for_cloud(&input, 500, day)
            ?;

        // Zero raw surname stem leakage into cloud output.
        prop_assert!(!out.text.contains(&surname));
        // All 4 inflected/initial mentions collapse to the exact same semantic token.
        let tokens: Vec<String> = iter_semantic_tokens(&out.text)
            .map(|s| s.token.as_str().to_owned())
            .collect();
        prop_assert_eq!(tokens.len(), 4);
        let first = tokens.first().ok_or_else(|| TestCaseError::fail("missing name token"))?;
        for tok in &tokens {
            prop_assert_eq!(tok, first);
        }
        // Zero-Trace audit report contains 0 bytes of surname or handle id.
        let audit_json = serde_json::to_string(&session.audit_report())?;
        prop_assert!(!audit_json.contains(&surname));
        prop_assert!(!audit_json.contains(stem));
        prop_assert!(!audit_json.contains("{{ref:"));
    }
}
