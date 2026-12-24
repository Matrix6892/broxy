use broxy_gate2d::domain::vault::{LocalBrowserAutofill, Pending};
use broxy_ru_pii::{LocalSink, TypedScopedCap};
use broxy_vault::{RefKind, SinkPolicy, Vault, VaultConfig};

#[test]
fn no_password_access_and_origin_is_exact() -> Result<(), Box<dyn std::error::Error>> {
    let policy = SinkPolicy::from_allowed([LocalBrowserAutofill::sink_id()?]);
    let mut vault = Vault::new(VaultConfig::default())?.with_sink_policy(policy);
    let handle = vault.put(RefKind::Secret, b"fixture", 0)?;
    assert!(TypedScopedCap::<LocalBrowserAutofill>::mint(&vault, handle).is_err());
    let metadata = vault.put(RefKind::Pii, b"https://example.test", 0)?;
    for (expected, observed, accept) in [
        ("https://example.test", "https://example.test", true),
        (
            "https://example.test",
            "https://example.test.evil.test",
            false,
        ),
        ("https://example.test", "https://example.test:1234", false),
        (
            "https://bad.test@example.test",
            "https://bad.test@example.test",
            false,
        ),
        ("https://other.test", "https://other.test", false),
        ("http://example.test", "http://example.test", false),
    ] {
        let cap = TypedScopedCap::<LocalBrowserAutofill>::mint(&vault, metadata.to_owned())?;
        let auth =
            Pending::bind(cap, expected.into()).and_then(|p| p.authorize(observed, &mut vault, 1));
        assert_eq!(auth.is_ok(), accept);
    }
    Ok(())
}

#[test]
fn metadata_only_rejects_password_fields() -> Result<(), &'static str> {
    use broxy_gate2d::domain::vault::plan;
    let handle = ["{{", "ref:sec_1234abcd", "}}"].concat();
    let item =
        serde_json::json!({"account":"standard","site":"live","priority":"old","handle":handle});
    let repeated = serde_json::json!([item, item]).to_string();
    let advice = plan(repeated.as_bytes())?;
    assert_eq!(advice.first().ok_or("first result")?.duplicates, 1);
    let mut extra = item;
    extra
        .as_object_mut()
        .ok_or("expected record")?
        .insert("password".into(), serde_json::Value::Null);
    assert!(plan(serde_json::json!([extra]).to_string().as_bytes()).is_err());
    Ok(())
}
