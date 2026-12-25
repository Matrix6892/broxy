//! HTTP cases for equivalent representations of risk-bearing text.
use super::{Harness, Result, http::Scope, message};
use broxy_proxy::{
    ContourToggle, FreeTextGuardMode, IpcRequest, IpcResponse, RuEgressPolicy, RuGuardConfig,
    encode_base64,
};
use serde_json::{Value, json};
use std::os::unix::{fs::PermissionsExt, net::UnixListener};

const PROSE: &str = "село фельдшер миастения";

fn assert_blocked(scope: &Scope, harness: &Harness, value: Value) -> Result {
    scope.burn()?;
    let before = harness.count();
    assert!(scope.post("application/json", &value.to_string())?);
    assert_eq!(harness.count(), before);
    Ok(())
}

#[test]
fn inspect_unverified_metadata_and_binary_lookalikes() -> Result {
    let harness = Harness::new(Default::default())?;
    let scope = harness.bind("fields")?;
    for key in [
        "model",
        "type",
        "role",
        "mimeType",
        "mime_type",
        "media_type",
    ] {
        assert_blocked(&scope, &harness, json!({(key): PROSE}))?;
        assert_blocked(&scope, &harness, json!({"messages":[{(key):PROSE}]}))?;
    }
    for key in ["mimeType", "mime_type", "media_type"] {
        for mime in ["x", "image/png"] {
            assert_blocked(&scope, &harness, json!({"item":{(key):mime,"data":PROSE}}))?;
        }
    }
    scope.burn()?;
    let protocol = json!({"model":"example-v1","messages":[{"role":"user","content":[{"type":"text","text":"село"}]}]});
    assert!(!scope.post("application/json", &protocol.to_string())?);
    assert!(!scope.chat(&[message("село")])?);
    assert_eq!(
        scope
            .session
            .session_risk_summary()?
            .ok_or("no state")?
            .unique_turns,
        1
    );
    Ok(())
}

#[test]
fn inspect_dynamic_keys_in_envelope_and_messages() -> Result {
    let harness = Harness::new(Default::default())?;
    let scope = harness.bind("keys")?;
    assert_blocked(&scope, &harness, json!({(PROSE):false}))?;
    assert_blocked(
        &scope,
        &harness,
        json!({"messages":[{"content":{"село":{"фельдшер":"миастения"}}}]}),
    )?;
    Ok(())
}

#[test]
fn inspect_escaped_keys_and_values_in_stringified_arguments() -> Result {
    let harness = Harness::new(Default::default())?;
    let scope = harness.bind("arguments")?;
    let arguments =
        r#"{"\u0441\u0435\u043b\u043e":"\u043c\u0438\u0430\u0441\u0442\u0435\u043d\u0438\u044f"}"#;
    assert_blocked(&scope, &harness, json!({"arguments":arguments}))?;
    let nested = json!([{"args":arguments}]).to_string();
    assert_blocked(&scope, &harness, json!({"messages":[{"content":nested}]}))?;
    Ok(())
}

#[test]
fn default_blocks_at_eighteen_and_twenty_bits() -> Result {
    let harness = Harness::new(Default::default())?;
    let scope = harness.bind("threshold")?;
    for (second, bits) in [("38 лет", 17), ("оклад", 18), ("миастения", 20)] {
        scope.burn()?;
        assert!(!scope.chat(&[message("село")])?);
        let before = harness.count();
        assert_eq!(scope.chat(&[message(second)])?, bits >= 18);
        assert_eq!(harness.count(), before + usize::from(bits < 18));
        let summary = scope.session.session_risk_summary()?.ok_or("no state")?;
        assert_eq!(
            (summary.cumulative_bits, summary.distinct_categories),
            (bits, 2)
        );
    }
    Ok(())
}

#[test]
fn cp1251_is_decoded_for_both_risk_and_forwarding() -> Result {
    let harness = Harness::observed(Default::default(), |media, body| {
        assert!(matches!(std::str::from_utf8(body), Ok("привет" | "село")));
        assert!(matches!(media, "text/plain; charset=utf-8" | "text/plain"));
    })?;
    for (id, egress) in [
        ("guarded", RuEgressPolicy::Standard),
        ("cloud", RuEgressPolicy::RuDeidentifiedCloud),
    ] {
        let scope = harness.with_egress(
            id,
            RuGuardConfig {
                enabled: ContourToggle::On,
                free_text: FreeTextGuardMode::AllowAfterGate1Ack,
                ..Default::default()
            },
            egress,
        )?;
        let media = "text/plain; charset=windows-1251";
        // привет, село
        assert!(!scope.post_bytes(media, b"\xef\xf0\xe8\xe2\xe5\xf2")?);
        assert!(!scope.post_bytes(media, b"\xf1\xe5\xeb\xee")?);
        assert!(!scope.post("text/plain", "село")?);
        let summary = scope.session.session_risk_summary()?.ok_or("no state")?;
        assert_eq!((summary.unique_turns, summary.cumulative_bits), (2, 10));
        assert!(scope.post("text/plain", "миастения")?);
    }
    assert_eq!(harness.count(), 6);
    Ok(())
}

fn vault_entries(scope: &Scope) -> Result<usize> {
    match scope.session.handle_ipc(IpcRequest::Stats)? {
        IpcResponse::Stats { live_entries, .. } => Ok(live_entries),
        _ => Err("stats unavailable".into()),
    }
}

#[test]
fn latched_scope_skips_visual_sidecar_and_vault_writes() -> Result {
    let path = std::env::temp_dir().join(format!("latched-{}.sock", std::process::id()));
    let socket = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    socket.set_nonblocking(true)?;
    let harness = Harness::new(Default::default())?;
    let scope = harness.guarded(
        "latched",
        RuGuardConfig {
            enabled: ContourToggle::On,
            visual_socket: Some(path.clone()),
            visual_timeout_ms: 150,
            ..Default::default()
        },
    )?;
    let credential = ["pass", "word"].concat();
    let plain = json!({(credential.clone()):"test marker"}).to_string();
    assert!(!scope.post("application/json", &plain)?);
    assert!(vault_entries(&scope)? > 0);
    let image = encode_base64(b"\x89PNG\r\n\x1a\nsynthetic");
    let payload =
        json!({(credential):"test marker", "image_url":format!("data:image/png;base64,{image}")});
    for saturate in [false, true] {
        scope.burn()?;
        if saturate {
            let history = (1..=65)
                .map(|age| message(&format!("{age} лет")))
                .collect::<Vec<_>>();
            assert!(scope.chat(&history)?);
        } else {
            assert!(scope.post("text/plain", PROSE)?);
        }
        let before = scope.session.session_risk_summary()?;
        assert_eq!(vault_entries(&scope)?, 0);
        assert!(scope.post("application/json", &plain)?);
        assert_eq!(vault_entries(&scope)?, 0);
        assert!(scope.post("application/json", &payload.to_string())?);
        assert!(matches!(socket.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
        assert_eq!(vault_entries(&scope)?, 0);
        assert_eq!(scope.session.session_risk_summary()?, before);
    }
    assert_eq!(harness.count(), 1);
    std::fs::remove_file(path)?;
    Ok(())
}

#[test]
fn adjacent_parts_join_without_crossing_non_text_boundaries() -> Result {
    let harness = Harness::new(Default::default())?;
    let scope = harness.bind("parts")?;
    for content in [
        json!(["се", "ло фельд", "шер миасте", "ния"]),
        json!([{"type":"text","text":"се"},{"type":"text","text":"ло миастения"}]),
    ] {
        assert_blocked(
            &scope,
            &harness,
            json!({"messages":[{"role":"user","content":content}]}),
        )?;
        assert_eq!(
            scope
                .session
                .session_risk_summary()?
                .ok_or("no state")?
                .unique_turns,
            1
        );
    }
    scope.burn()?;
    assert!(!scope.chat(&[json!({"role":"user","content":["се",{"count":1},"ло миастения"]})])?);
    assert_eq!(
        scope
            .session
            .session_risk_summary()?
            .ok_or("no state")?
            .cumulative_bits,
        10
    );
    Ok(())
}
