//! The last pass is an inspection. It must never mask its own finding.
use broxy_ru_pii::{
    AuditDay, RuEntityKind, RuPiiError, RuPiiSession, SessionDictionary, SessionDictionaryBuilder,
};
use broxy_vault::{Vault, VaultConfig, VaultError};
use serde_json::json;

#[test]
fn residual_uses_the_same_detectors_and_does_not_issue_handles() -> Result<(), RuPiiError> {
    let mut builder = SessionDictionaryBuilder::new();
    builder.add_person(RuEntityKind::EmployeeName, "Иванов Иван Иванович")?;
    let mut session = RuPiiSession::new(Vault::new(VaultConfig::default())?, builder.build()?);
    for text in ["ИНН 7707083893", "ИНН 7707\u{200b}083893", "Иванову И.И."] {
        assert!(session.has_residual_pii(text, 1)?);
    }
    assert_eq!(session.vault().stats().live_entries, 0);
    assert!(session.audit_report().is_empty());

    let day = AuditDay::from_ymd(2026, 12, 22)?;
    let masked = session.pseudonymize_for_cloud("Иванову И.И. ИНН 7707083893", 2, day)?;
    assert_eq!(masked.replacements, 2);
    let stats = session.vault().stats();
    let audit = session.audit_report();
    for now in [3, 4] {
        assert!(!session.has_residual_pii(&masked.text, now)?);
        assert!(!session.has_residual_pii("СчетДт 60.01, НДС 20%, @P1", now)?);
    }
    assert_eq!(session.vault().stats(), stats);
    assert_eq!(session.audit_report(), audit);
    Ok(())
}

#[test]
fn residual_detects_live_repeats_and_refuses_a_sealed_vault() -> Result<(), RuPiiError> {
    let cfg = VaultConfig {
        ttl_ms: 10,
        ..VaultConfig::default()
    };
    let mut session = RuPiiSession::new(Vault::new(cfg)?, SessionDictionary::empty());
    let day = AuditDay::from_ymd(2026, 12, 22)?;
    let record = json!({"Пациент": "sample alpha", "СчетДт": "60.01"});
    assert!(!session.has_residual_pii("sample alpha", 1)?);
    let masked = session.pseudonymize_json(&record, 2, day)?;
    let audit = session.audit_report();
    let output = masked.to_string();
    assert!(!session.has_residual_pii(&output, 3)?);
    assert!(!session.has_residual_pii(&output, 4)?);
    assert!(session.has_residual_pii("ref: sample alpha\n(sample alpha)", 11)?);
    assert!(!session.has_residual_pii("sample alpha", 12)?);
    assert_eq!(session.audit_report(), audit);
    session.burn();
    assert_eq!(
        session.has_residual_pii("ok", 13),
        Err(RuPiiError::Vault(VaultError::Sealed))
    );
    Ok(())
}
