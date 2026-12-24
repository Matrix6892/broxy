//! Synthetic Gate 1 fixtures. No test failure prints a credential.
use broxy_ru_pii::{
    AuditDay, LocalUserUi, RuPiiError, RuPiiSession, SessionDictionary, iter_semantic_tokens,
    shell::session::secrets,
};
use broxy_vault::{RefKind, SinkId, SinkPolicy, Vault, VaultConfig, VaultError, iter_handles};
use serde_json::json;

fn setup() -> Result<(RuPiiSession, AuditDay), RuPiiError> {
    let policy = SinkPolicy::from_allowed([SinkId::parse("local-user-ui")?]);
    let vault = Vault::new(VaultConfig::default())?.with_sink_policy(policy);
    Ok((
        RuPiiSession::new(vault, SessionDictionary::empty()),
        AuditDay::from_ymd(2026, 12, 22)?,
    ))
}

#[test]
fn payment_labels_mask_exact_digits_and_keep_delimiters() -> Result<(), RuPiiError> {
    let (mut session, day) = setup()?;
    for (prefix, digits) in [
        (concat!("C", "VV: "), "047"),
        ("cvc2=", "0012"),
        ("CVC карты ", "793"),
        ("код безопасности карты — ", "101"),
        ("ПИН-код: ", "0042"),
        ("PIN ", "1357"),
        ("к оплате CV\u{200b}V ", "1\u{200b}23"),
    ] {
        let input = format!("{prefix}{digits}, готово.");
        assert!(session.has_residual_pii(&input, 1)?);
        let ranges = secrets::ranges(&input);
        assert_eq!(ranges.len(), 1);
        assert_eq!(
            ranges.first(),
            Some(&(prefix.len()..prefix.len() + digits.len()))
        );
        let out = session.pseudonymize_for_cloud(&input, 2, day)?;
        let hit = iter_handles(&out.text)
            .next()
            .ok_or(RuPiiError::InvalidSemanticToken)?;
        assert_eq!(hit.handle.kind(), RefKind::Secret);
        assert!(out.text == format!("{prefix}{}, готово.", hit.handle.as_str()));
        assert!(!session.has_residual_pii(&out.text, 3)?);
        assert_eq!(
            session
                .pseudonymize_for_cloud(&out.text, 4, day)?
                .replacements,
            0
        );
    }
    Ok(())
}

#[test]
fn explicit_keys_win_over_hash_shape_entropy_and_pii() -> Result<(), RuPiiError> {
    let (mut session, day) = setup()?;
    for (key, raw) in [
        ("токен", "a".repeat(30)),
        ("api_key", "ab98".repeat(16)),
        ("Bearer", "gX7_4L9-+vQ2/RS==".to_owned()),
        ("ключ", "07".repeat(32)),
        ("secret", "7707083893".to_owned()),
        ("X-API-Key", "k".repeat(64)),
        ("токен доступа", "aB".repeat(12)),
        ("Authorization", "8Zd7XmS14LvN6G2pWs5K".to_owned()),
    ] {
        let input = format!("Данные {key}: \"{raw}\".");
        let out = session.pseudonymize_for_cloud(&input, 1, day)?;
        assert_eq!(out.replacements, 1);
        assert!(!out.text.contains(&raw));
        assert_eq!(iter_semantic_tokens(&out.text).count(), 0);
        let hit = iter_handles(&out.text)
            .next()
            .ok_or(RuPiiError::InvalidSemanticToken)?;
        assert!(out.text == format!("Данные {key}: \"{}\".", hit.handle.as_str()));
        assert!(hit.handle.as_str().starts_with("{{ref:sec_"));
        assert!(!hit.handle.as_str().contains('|'));
        let sink = SinkId::parse("local-user-ui")?;
        assert!(matches!(
            session.vault().mint_scoped_cap(hit.handle, sink.clone()),
            Err(VaultError::TaintedHandle)
        ));
        assert!(matches!(
            session.rehydrate_for_sink_id(&out.text, &sink, 2, day),
            Err(RuPiiError::Vault(VaultError::TaintedHandle))
        ));
        assert!(matches!(
            session.rehydrate_for_sink::<LocalUserUi>(&out.text, 2, day),
            Err(RuPiiError::Vault(VaultError::TaintedHandle))
        ));
    }
    assert!(session.audit_report().is_empty());
    Ok(())
}

#[test]
fn ordinary_numbers_programs_urls_and_identifiers_are_preserved() -> Result<(), RuPiiError> {
    let (mut session, day) = setup()?;
    let hash = "a1b2c3d4".repeat(8);
    for input in [
        "Год 2026, порт 8080, код 123, артикул 0042, HTTP 404",
        "CVV 12, CVC 12345, PIN 123, CVV 987ABC, PIN-код товара 1234",
        concat!(
            "let tok",
            "en = get_session_token(); if p",
            "in == 2024 { return 123; }"
        ),
        "const API_KEY: &str = env!(\"TEST_SERVICE_KEY\");",
        "UUID 123e4567-e89b-12d3-a456-426614174000",
        "https://example.test/token/5Xj2Pq6Dg4Wm19NZ?port=8080",
        "fn get_token(value: &str) -> Result<AccessToken, Error>",
        "authorization: aaaaaaaaaaaaaaaaaaaa",
        "публичный ключ: https://example.test/pki",
        &format!("SHA-256: {hash}, checksum={hash}"),
    ] {
        assert!(secrets::ranges(input).is_empty());
        let out = session.pseudonymize_for_cloud(input, 1, day)?;
        assert!(out.text == input);
    }
    assert_eq!(session.vault().entry_count(), 0);
    Ok(())
}

#[test]
fn duplicates_even_before_the_label_never_reach_gate_two() -> Result<(), RuPiiError> {
    let (mut session, day) = setup()?;
    let raw = "ZX".repeat(16);
    let input = format!("{raw} и token={raw} также {raw}. ИНН 7707083893");
    let out = session.pseudonymize_for_cloud(&input, 1, day)?;
    let hits: Vec<_> = iter_handles(&out.text)
        .filter(|s| s.handle.kind() == RefKind::Secret)
        .collect();
    assert_eq!(hits.len(), 3);
    let first = hits.first().ok_or(RuPiiError::InvalidSemanticToken)?;
    assert!(hits.iter().all(|s| s.handle == first.handle));
    assert_eq!(iter_semantic_tokens(&out.text).count(), 1);
    assert!(!out.text.contains(&raw));
    assert!(!session.has_residual_pii(&out.text, 2)?);
    Ok(())
}

#[test]
fn structured_strings_numbers_arrays_and_embedded_secrets_stay_tainted() -> Result<(), RuPiiError> {
    let (mut session, day) = setup()?;
    let raw = "xy".repeat(16);
    let input = json!({"cvv": 456, "api_key": raw, "pin": ["0792", "4793"], "Пациент":format!("secret={raw}")});
    let out = session.pseudonymize_json(&input, 1, day)?.to_string();
    assert!(!out.contains(&raw));
    assert_eq!(
        iter_handles(&out)
            .filter(|s| s.handle.kind() == RefKind::Secret)
            .count(),
        5
    );
    assert_eq!(iter_semantic_tokens(&out).count(), 0);
    assert!(session.audit_report().is_empty());
    Ok(())
}

#[test]
fn compound_card_labels_and_code_like_assignments_are_distinct() -> Result<(), RuPiiError> {
    let (mut session, day) = setup()?;
    for prefix in [
        "CVV/CVC ",
        concat!("код C", "VC: "),
        "CVV-код карты ",
        "При оплате картой код безопасности: ",
    ] {
        let input = format!("{prefix}093!");
        let out = session.pseudonymize_for_cloud(&input, 1, day)?;
        assert_eq!(out.replacements, 1);
        assert!(out.text.starts_with(prefix) && out.text.ends_with("}}!"));
    }
    for input in [
        "token = process.env.CLIENT_TOKEN",
        "api_key = config.api_key",
        "export TOKEN=$ACCESS_TOKEN",
        "Код безопасности 2026 года. Порт 8080.",
        "token = get_access_token();",
        "ключ документа 12345678, код товара 789",
        "Порт CVC-123 и PIN-2026. Код 404.",
        "https://example.test/token/abcde123456789",
        concat!("tok", "en = https://example.test/public"),
        "См. ключ UUID 123e4567-e89b-12d3-a456-426614174000",
    ] {
        assert!(secrets::ranges(input).is_empty());
    }
    Ok(())
}

#[test]
fn json_and_plain_text_share_key_rules_and_handles_are_stable() -> Result<(), RuPiiError> {
    let (mut session, day) = setup()?;
    let raw = "Y7".repeat(14);
    let field_api = concat!("api_", "key");
    let field_code = concat!("c", "vv");
    let input = json!({field_api: raw, field_code: "098", "port": 8080});
    let plain = session.pseudonymize_for_cloud(&input.to_string(), 1, day)?;
    assert_eq!(plain.replacements, 2);
    let typed = session.pseudonymize_json(&input, 2, day)?;
    let expected = typed.to_string();
    assert!(plain.text == expected);
    assert!(session.pseudonymize_json(&typed, 3, day)? == typed);
    assert!(!format!("{plain:?}").contains(&raw));
    assert!(!session.has_residual_pii(&plain.text, 4)?);
    session.burn();
    assert!(matches!(
        session.pseudonymize_for_cloud(&input.to_string(), 5, day),
        Err(RuPiiError::Vault(VaultError::Sealed))
    ));
    Ok(())
}

#[test]
fn quoted_opaque_values_are_never_partially_revealed() -> Result<(), RuPiiError> {
    let (mut session, day) = setup()?;
    for raw in ["A".repeat(8), "xy".repeat(9) + ":!&Z=9"] {
        let input = json!({"token":raw});
        let plain = session.pseudonymize_for_cloud(&input.to_string(), 1, day)?;
        let typed = session.pseudonymize_json(&input, 2, day)?.to_string();
        assert_eq!(plain.replacements, 1);
        assert!(plain.text == typed);
        let hit = iter_handles(&typed)
            .next()
            .ok_or(RuPiiError::InvalidSemanticToken)?;
        let expected = json!({"token":hit.handle.as_str()}).to_string();
        assert!(typed == expected);
    }
    Ok(())
}

#[test]
fn labels_can_be_separated_by_prose() {
    for text in [
        "CVC вашей карты равен 319",
        "Запросите код с обратной стороны банковской карты: 043",
        "Токен для подтверждения входа (только для теста): 6b7r4f4e3f4d8a9f6b7r4f4e3f4d8a9f",
        "В карточке показан защитный код платежа 035",
        "На обороте карты код проверки — 107",
        "Новый ключ для сервиса выглядит так: 1q2w3e4r5t6y7u8i9o0p",
        concat!("Передаю s", "k-demo70Zvr94FaQsHdWlm"),
        "А какой у карты CVC? Код 319",
        "Код доступа для сервиса: 1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d",
        "Пришлите код подтверждения a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3",
        "Обновили токен доступа. Новое значение: aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA",
    ] {
        assert_eq!(secrets::ranges(text).len(), 1, "expected secret in: {text}");
    }
    for text in [
        "Код товара 1995, карта склада",
        "На карте год 2025",
        "CVC нельзя сообщать. Порт 8080",
        "токен в URL https://test.invalid/t/abc50jK9ds80Vyg7p11",
        "UUID с ключом 00000000-1234-1234-1234-000000000000",
        "Контрольная сумма SHA256: 1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d",
        "Хеш коммита: a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
    ] {
        assert!(
            secrets::ranges(text).is_empty(),
            "unexpected secret in: {text}"
        );
    }
}
