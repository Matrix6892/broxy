use broxy_proxy::{ContourToggle, FreeTextGuardMode, ProxyError, RuGuardActor, RuGuardConfig};
use broxy_ru_pii::iter_semantic_tokens;
use broxy_vault::VaultConfig;
use serde_json::json;

fn actor(aliases: ContourToggle) -> Result<RuGuardActor, ProxyError> {
    RuGuardActor::spawn(
        RuGuardConfig {
            enabled: ContourToggle::On,
            free_text: FreeTextGuardMode::AllowAfterGate1Ack,
            wire_micro_tokens: aliases,
            ..RuGuardConfig::default()
        },
        VaultConfig::default(),
    )
}

fn blocked(result: Result<Vec<u8>, ProxyError>) {
    assert!(matches!(result, Err(e) if e.is_residual_pii()));
}

#[test]
fn sees_a_repeat_even_if_it_precedes_the_field_that_seals_it() -> Result<(), ProxyError> {
    let guard = actor(ContourToggle::Off)?;
    let client = guard.client();
    for value in ["sample alpha", "sample \"beta\"", "sample\ngamma"] {
        let body = json!({"a": value, "Пациент": value});
        blocked(client.redact_outbound_json(body.to_string().into_bytes()));
        let repeated = format!("({value})\n{value}");
        blocked(client.redact_outbound_text(repeated.as_bytes().to_vec()));
        let (local, _) = client.redact_contour_text(repeated.as_bytes().to_vec())?;
        assert!(local == repeated.as_bytes());
        let local = client.redact_contour_json(body.to_string().into_bytes())?;
        assert!(!local.is_empty());
        assert!(!client.audit_report_json()?.contains("sample"));
    }
    assert!(!ProxyError::ActorClosed.is_residual_pii());
    Ok(())
}

#[test]
fn assembled_text_blocks_and_escaped_repeats_are_checked() -> Result<(), ProxyError> {
    let guard = actor(ContourToggle::Off)?;
    let client = guard.client();
    for payload in [
        json!({"parts":[{"text":"ИНН 7707"},{"text":"083893"}]}),
        json!({"content":["7707","083893"]}),
        json!({"Пациент":"sample alpha", "content":["sample ", "alpha"]}),
        json!({"Пациент":"sample alpha", "model":"sample-suffix", "sample alpha":true}),
        json!({"Пациент":"sample \"beta\"", "arguments":json!({"note":"sample \"beta\""}).to_string()}),
        json!({"type":"7707083893"}),
    ] {
        blocked(client.redact_outbound_json(payload.to_string().into_bytes()));
    }
    let separate = json!({"parts":[{"text":"7707"}, 0, {"text":"083893"}]});
    let wire = separate.to_string().into_bytes();
    assert!(client.redact_outbound_json(wire.to_vec())? == wire);
    Ok(())
}

#[test]
fn clean_text_references_and_aliases_survive_the_last_pass()
-> Result<(), Box<dyn std::error::Error>> {
    for aliases in [ContourToggle::Off, ContourToggle::On] {
        let guard = actor(aliases)?;
        let client = guard.client();
        let clean = "Норма 3.9–5.5 ммоль/л. СчетДт 60.01, НДС 20%. https://example.org/help";
        assert!(client.redact_outbound_text(clean.as_bytes().to_vec())? == clean.as_bytes());
        let masked = client.redact_outbound_text("ИНН 7707083893".as_bytes().to_vec())?;
        let text = std::str::from_utf8(&masked)?;
        if aliases.is_on() {
            assert!(text.contains("@O1"));
        } else {
            assert_eq!(iter_semantic_tokens(text).count(), 1);
        }
        let audit = client.audit_report_json()?;
        assert!(client.redact_outbound_text(masked.to_vec())? == masked);
        assert!(client.audit_report_json()? == audit);
        let fields = json!({"Пациент":"sample alpha", "СчетДт":"60.01", "СтавкаНДС":"20%"});
        let wire = client.redact_outbound_json(fields.to_string().into_bytes())?;
        let audit = client.audit_report_json()?;
        assert!(client.redact_outbound_text(wire.to_vec())? == wire);
        assert!(client.audit_report_json()? == audit);
        let with_repeat = format!("{text} https://example.org/?q=sample alpha");
        blocked(client.redact_outbound_text(with_repeat.into_bytes()));
    }
    Ok(())
}

#[test]
fn payment_and_access_fields_are_sealed_before_the_key_is_lost()
-> Result<(), Box<dyn std::error::Error>> {
    let guard = actor(ContourToggle::Off)?;
    let client = guard.client();
    let api_key_name = concat!("api_", "key");
    let api_key_val = concat!("bxTEST", "!093zqLm74");
    let cvv_name = concat!("C", "VV");
    let body = json!({api_key_name: api_key_val, cvv_name: [123, "467"], "port": 8080});
    let bytes = client.redact_outbound_json(body.to_string().into_bytes())?;
    let wire = std::str::from_utf8(&bytes)?;
    assert!(!wire.contains("bxTEST"));
    assert_eq!(wire.matches("{{ref:sec_").count(), 3);
    let after: serde_json::Value = serde_json::from_slice(&bytes)?;
    assert_eq!(after.get("port"), Some(&json!(8080)));
    Ok(())
}
