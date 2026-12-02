use broxy_proxy::{IpcEnvelope, IpcRequest};
use serde_json::{Value, json};

#[test]
fn envelope_checks_bearers_and_preserves_legacy_scope() {
    let request = json!({"op":"stats"});
    let legacy: IpcEnvelope = serde_json::from_value(json!({"request":request})).expect("legacy");
    assert!(legacy.session_id.is_none());
    for id in [
        Value::Null,
        json!("a"),
        json!("A_-0"),
        json!("z".repeat(128)),
    ] {
        let wire = json!({"session_id":id, "request":request});
        let parsed: IpcEnvelope = serde_json::from_value(wire.clone()).expect("accepted");
        assert_eq!(serde_json::to_value(parsed).expect("serialize"), wire);
    }
    for bad in [
        json!(""),
        json!("z".repeat(129)),
        json!("hello world"),
        json!("é"),
        json!("a/b"),
        json!(42),
    ] {
        assert!(
            serde_json::from_value::<IpcEnvelope>(json!({"session_id":bad, "request":request}))
                .is_err()
        );
    }
}

#[test]
fn resolve_request_checks_the_handle_grammar_at_decode() {
    for good in [
        "{{ref:env_abcd}}",
        "{{ref:sha_1234|len=4}}",
        "{{ref:sec_abcd}}",
    ] {
        let wire = json!({"op":"resolve_clean_handle","handle":good});
        let parsed: IpcRequest = serde_json::from_value(wire.clone()).expect("valid handle");
        assert_eq!(serde_json::to_value(parsed).expect("serialize"), wire);
    }
    for bad in [
        "",
        "env_abcd",
        "{{ref:bad_abcd}}",
        "{{ref:env_ABCD}}",
        "{{ref:env_ab}}",
        "{{ref:jwt_abcd|len=1}}",
        "{{ref:env_abcd}",
    ] {
        let wire = json!({"op":"resolve_clean_handle","handle":bad});
        assert!(serde_json::from_value::<IpcRequest>(wire).is_err());
    }
}

#[test]
fn validates_log_queries_and_upstream_hosts() {
    for handle in [
        "log_abcd",
        "{{ref:log_abcd}}",
        "",
        "log_bad!",
        "{{ref:env_abcd}}",
    ] {
        let valid = matches!(handle, "log_abcd" | "{{ref:log_abcd}}");
        for (start, end) in [(0, 1), (2, 1), (1, 1), (1, 2)] {
            let wire = json!({"op":"log_slice", "handle":handle, "start":start, "end":end});
            assert_eq!(
                serde_json::from_value::<IpcRequest>(wire).is_ok(),
                valid && start >= 1 && end >= start
            );
        }
        let grep = json!({"op":"log_grep","handle":handle,"pattern":"x","max_matches":1});
        assert_eq!(serde_json::from_value::<IpcRequest>(grep).is_ok(), valid);
    }
    assert!(broxy_proxy::ParsedUpstream::parse("http://[]").is_err());
    assert!(broxy_proxy::ParsedUpstream::parse("http://[::1]:80").is_ok());
}
