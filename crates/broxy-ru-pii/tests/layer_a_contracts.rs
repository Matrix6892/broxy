//! Layer A contract tests for `broxy-ru-pii`:
//! - `TypedScopedCap<S>` sink isolation & single-use behavior
//! - `SemanticToken` kind/handle alignment and Zero-Trace Debug
//! - `Проверяемый Deserialize` for `AuditDay`, `AuditSinkId`, and `ZeroTraceAuditEvent`

use broxy_ru_pii::{
    AuditAction, AuditDay, AuditSinkId, Local1cOData, LocalMisFhir, LocalUserUi, PiiCategory152Fz,
    RuEntityKind, RuPiiError, SemanticToken, TypedScopedCap, ZeroTraceAuditEvent,
};
use broxy_vault::{
    CleanResolveCap, HANDLE_PREFIX, HANDLE_SUFFIX, RefHandle, RefKind, SessionSalt, SinkId,
    SinkPolicy, Vault, VaultConfig, VaultError,
};

#[test]
fn typed_scoped_cap_enforces_authorized_sink_and_blocks_unauthorized_sink() -> Result<(), RuPiiError>
{
    let sink_1c = SinkId::parse("1c-odata-local")?;
    let policy = SinkPolicy::from_allowed([sink_1c]);
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([0x5a; 32]))
        .with_sink_policy(policy);

    let pii_handle = vault.put(RefKind::Pii, b"synthetic-person-data", 100)?;
    let sec_handle = vault.put(RefKind::Secret, b"secret-fixture-value", 100)?;
    let env_handle = vault.put(RefKind::Env, b"/home/synthetic", 100)?;

    // CleanResolveCap MUST reject ScopedPii handle.
    assert!(matches!(
        CleanResolveCap::try_new(pii_handle.clone()),
        Err(VaultError::TaintedHandle)
    ));

    // TypedScopedCap MUST reject Tainted secrets and Clean handles.
    assert!(matches!(
        TypedScopedCap::<Local1cOData>::mint(&vault, sec_handle),
        Err(RuPiiError::Vault(VaultError::TaintedHandle))
    ));
    assert!(matches!(
        TypedScopedCap::<Local1cOData>::mint(&vault, env_handle),
        Err(RuPiiError::Vault(VaultError::NotScopedPii))
    ));

    // Unauthorized sink (LocalUserUi / LocalMisFhir not in policy) MUST fail closed.
    assert!(matches!(
        TypedScopedCap::<LocalUserUi>::mint(&vault, pii_handle.clone()),
        Err(RuPiiError::Vault(VaultError::SinkNotAuthorized))
    ));
    assert!(matches!(
        TypedScopedCap::<LocalMisFhir>::mint(&vault, pii_handle.clone()),
        Err(RuPiiError::Vault(VaultError::SinkNotAuthorized))
    ));

    // Authorized Local1cOData succeeds once and returns exact bytes.
    let cap = TypedScopedCap::<Local1cOData>::mint(&vault, pii_handle)?;
    assert_eq!(cap.sink().as_str(), "1c-odata-local");
    let resolved = cap.resolve(&mut vault, 101)?;
    assert_eq!(resolved, b"synthetic-person-data");
    Ok(())
}

#[test]
fn semantic_token_rejects_mismatched_ref_kind_and_clean_handles() -> Result<(), RuPiiError> {
    let org_handle = RefHandle::build(RefKind::Org, "a1b2c3d4", b"synthetic")?;
    let pii_handle = RefHandle::build(RefKind::Pii, "b2c3d4e5", b"synthetic")?;
    let clean_handle = RefHandle::build(RefKind::Env, "c3d4", b"synthetic")?;
    let secret_handle = RefHandle::build(RefKind::Secret, "d4e5f607", b"synthetic")?;

    // Valid matching pairs round-trip cleanly.
    let tok = SemanticToken::new(RuEntityKind::OrgOoo, org_handle.clone())?;
    assert_eq!(tok.as_str(), format!("[ООО:{}]", org_handle.as_str()));
    assert_eq!(SemanticToken::parse(tok.as_str())?, tok);

    // Mismatched kinds must fail both at construction and parsing.
    assert!(matches!(
        SemanticToken::new(RuEntityKind::PatientName, org_handle),
        Err(RuPiiError::InvalidSemanticToken)
    ));
    assert!(matches!(
        SemanticToken::new(RuEntityKind::OrgIp, pii_handle),
        Err(RuPiiError::InvalidSemanticToken)
    ));
    assert!(matches!(
        SemanticToken::new(RuEntityKind::PersonName, clean_handle),
        Err(RuPiiError::InvalidSemanticToken)
    ));
    assert!(matches!(
        SemanticToken::new(RuEntityKind::PersonName, secret_handle),
        Err(RuPiiError::InvalidSemanticToken)
    ));

    // Wire-level spoofing attempts must fail parsing (assembled via HANDLE_PREFIX/SUFFIX).
    let spoofed = [
        format!("[Пациент:{HANDLE_PREFIX}env_1234{HANDLE_SUFFIX}]"),
        format!("[ООО:{HANDLE_PREFIX}sec_a1b2c3d4{HANDLE_SUFFIX}]"),
        format!("[UnknownTag:{HANDLE_PREFIX}pii_a1b2c3d4{HANDLE_SUFFIX}]"),
        format!("[Сотрудник:{HANDLE_PREFIX}org_a1b2c3d4{HANDLE_SUFFIX}]"),
        "not-a-token".to_owned(),
    ];
    for bad in &spoofed {
        assert!(
            matches!(
                SemanticToken::parse(bad),
                Err(RuPiiError::InvalidSemanticToken)
            ),
            "expected rejection for {bad}"
        );
    }

    // Debug output never includes raw handle id.
    let dbg = format!("{tok:?}");
    assert!(!dbg.contains("a1b2c3d4"));
    Ok(())
}

#[test]
fn checked_deserialize_rejects_malformed_audit_day_sink_and_unknown_fields()
-> Result<(), Box<dyn std::error::Error>> {
    // Valid AuditDay + AuditSinkId round-trip.
    let valid_json = r#"{
        "schema_version": 1,
        "day_utc": 20261219,
        "action": "resolved_for_local_sink",
        "category_152fz": "general",
        "entity_kind": "snils",
        "sink": "1c-odata-local",
        "count": 3
    }"#;
    let parsed: ZeroTraceAuditEvent = serde_json::from_str(valid_json)?;
    assert_eq!(parsed.day_utc, AuditDay::from_ymd(2026, 12, 19)?);
    assert_eq!(parsed.action, AuditAction::ResolvedForLocalSink);
    assert_eq!(parsed.category_152fz, PiiCategory152Fz::General);
    assert_eq!(
        parsed.sink.as_ref().map(|s| s.as_sink_id().as_str()),
        Some("1c-odata-local")
    );

    // Malformed AuditDay rejected on deserialize.
    for bad_day in ["0", "20261301", "20260010", "19991231", "20260200"] {
        assert!(
            serde_json::from_str::<AuditDay>(bad_day).is_err(),
            "bad day {bad_day} must fail deserialize"
        );
    }

    // Malformed AuditSinkId (path traversal, uppercase, spaces) rejected on deserialize.
    for bad_sink in [
        r#""""#,
        r#""../etc/passwd""#,
        r#""LOCAL_UI""#,
        r#""has space""#,
    ] {
        assert!(
            serde_json::from_str::<AuditSinkId>(bad_sink).is_err(),
            "bad sink {bad_sink} must fail deserialize"
        );
    }

    // Unknown fields (e.g. accidental raw PII field injection) rejected via deny_unknown_fields.
    let with_extra = r#"{
        "schema_version": 1,
        "day_utc": 20261219,
        "action": "pseudonymized_for_cloud",
        "category_152fz": "general",
        "entity_kind": "person_name",
        "sink": null,
        "count": 1,
        "raw_pii": "should-never-be-accepted"
    }"#;
    assert!(serde_json::from_str::<ZeroTraceAuditEvent>(with_extra).is_err());
    Ok(())
}
