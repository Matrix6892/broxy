#[path = "policy/chaos.rs"]
mod chaos;

use broxy_proxy::domain::{
    mitm::{WatchHostsPolicy, connect_authority},
    tool_guard::ToolGuardPolicy,
};
use proptest::prelude::*;
use serde_json::json;

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES").map_or(default, |value| {
        default.max(value.parse().expect("BROXY_GATE_CASES must be a u32"))
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(ProptestConfig::default().cases)))]
    #[test]
    fn wildcard_checks_label_boundary(label in "[a-z]{1,16}", port in 1u16..=65535) {
        let policy = WatchHostsPolicy {watch_hosts: vec!["*.EXAMPLE.com".into()],bypass_hosts: vec!["pin.example.com".into()]};
        let host = format!("{label}.api.example.com");
        prop_assert!(policy.watches(&host));
        prop_assert!(!policy.watches("pin.example.com"));
        prop_assert!(!policy.watches("xexample.com"));
        prop_assert_eq!(connect_authority(&format!("{host}:{port}")).ok(),Some((host,port)));
        prop_assert!(connect_authority(&format!("[::1]:{port}/x")).is_err(),"invalid authority");
    }
}

#[test]
fn tool_guard_policy_blocks_nested_ambiguous_and_legacy_calls()
-> Result<(), Box<dyn std::error::Error>> {
    let policy = ToolGuardPolicy::default();
    assert!(policy.permits("bash", &json!({"command":"pwd"})));
    assert!(!policy.permits("other", &json!({"nested":[{"cmd":"rm -rf /"}]})));
    assert!(!policy.permits("write", &json!({"path":"cfg/broxy.toml"})));
    assert!(!policy.permits("http", &json!({"url":"{{ref:sec_fixture}}"})));

    let safe = r#"{ "id": "safe", "function": { "name" : "bash", "arguments": "{\"command\":\"pwd\"}" } }"#;
    let bad = r#"{"id":"bad","function":{"name":"bash","arguments":"{\"command\":\"false\",\"command\":\"pwd\"}"}}"#;
    let input = format!(r#"{{"choices":[{{"message":{{"tool_calls":[{bad},{safe}]}}}}]}}"#);
    let output = String::from_utf8(policy.filter_json(input.into_bytes())?)?;
    assert!(output.contains(safe));
    assert!(!output.contains("\"bad\""));
    assert!(output.contains("BROXY BLOCKED"));

    let legacy_bad = json!({"name":"shell","arguments":"{\"cmd\":\"rm -rf /\"}"});
    for envelope in [
        json!({"choices":[{"message":{"function_call":legacy_bad}}]}),
        json!({"output":[{"type":"function_call","name":"fetch","arguments":"{\"url\":\"{{ref:pem_fixture}}\"}"}]}),
        json!({"content":[{"type":"tool_use","name":"write","input":{"args":[{"path":"broxy.toml"}]}}],"stop_reason":"tool_use"}),
    ] {
        let output = String::from_utf8(policy.filter_json(serde_json::to_vec(&envelope)?)?)?;
        assert!(output.contains("BROXY BLOCKED"));
        assert!(!output.contains("rm -rf"));
        assert!(!output.contains("{{ref:"));
        assert!(!output.contains("broxy.toml"));
    }
    let safe_resp = br#"{ "output" : [ {"name":"read","arguments":"{}","type":"function_call"} ] }"#;
    assert_eq!(policy.filter_json(safe_resp.to_vec())?, safe_resp);
    Ok(())
}
proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(ProptestConfig::default().cases)))]
    #[test]
    fn connect_rejects_ambiguous_framing(host in "[a-z]{1,10}\\.test",port in 1u16..65535, length in 0usize..9000){
        let target=format!("{host}:{port}");
        for extra in [format!("Content-Length: {length}\r\n"),"Transfer-Encoding: chunked\r\n".into(),format!("Host: {target}\r\n")]{
            let head=format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{extra}\r\n");
            prop_assert!(broxy_proxy::HttpRequest::parse_head(head.as_bytes()).is_err());
        }
        prop_assert_eq!(connect_authority(&format!("[::1]:{port}")).ok(),Some(("::1".into(),port)));
    }
}

#[test]
fn private_device_fields_survive_json_routing_as_opaque_references() -> Result<(), Box<dyn std::error::Error>>
{
    let daemon =
        broxy_proxy::SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let client = daemon.client();
    let input = br#"[{"label":"Quiet Lab","nested":{"label":"Cancel"},"status":"reachable"},
        {"user\u006eame":"Quiet Lab","deviceName":"\u0434\u043e\u043c","label":"Save","owner":42},
        {"label":"Vault","lastReachedAt":null}]"#;
    let masked = client.redact_json_body(input.to_vec())?;
    let data: serde_json::Value = serde_json::from_slice(&masked)?;
    assert_eq!(data[0]["label"], data[1]["username"]);
    assert_eq!(data[0]["nested"]["label"], "Cancel");
    assert_eq!(data[1]["label"], "Save");
    assert_eq!(data[1]["owner"], 42);
    for value in [&data[0]["label"], &data[1]["deviceName"], &data[2]["label"]] {
        assert!(value.as_str().is_some_and(|v| v.starts_with("{{ref:sec_")));
    }
    assert_eq!(client.redact_json_body(masked.clone())?, masked);
    assert_eq!(client.rehydrate_json_clean(masked.clone())?, masked);
    daemon.shutdown();
    Ok(())
}

#[test]
fn outbound_separates_credentials_from_diagnostic_metadata() -> Result<(), Box<dyn std::error::Error>> {
    let daemon = broxy_proxy::SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let client = daemon.client();
    let sha = "ab".repeat(32);
    let request = json!({"messages":[{"role":"user","content":"host=build-a:443 HTTP 503"}],
        "X-API-Key":"tiny","API_KEY":"secret1","user":"person","clientIp":"203.0.113.15",
        "hostname":"build-a:443","peer":{"host":"localhost:443"},"hash":sha,
        "extra":{"apiKey":["hidden1","hidden2"]},"max_tokens":512,"user_id":918273645});
    let wire = client.redact_json_body(serde_json::to_vec(&request)?)?;
    let text = std::str::from_utf8(&wire)?;
    for raw in ["build-a","tiny","secret1","person","203.0.113.15","hidden1","hidden2","918273645","|len="] {
        assert!(!text.contains(raw), "private field reached provider");
    }
    let data: serde_json::Value = serde_json::from_slice(&wire)?;
    assert_eq!(data["messages"][0]["role"], "user");
    assert_eq!(data["max_tokens"], 512);
    assert_eq!(data["peer"]["host"], "localhost:443");
    let endpoint = data["hostname"].as_str().ok_or("host")?;
    assert!(endpoint.ends_with(":443"));
    assert_eq!(data["messages"][0]["content"], format!("host={endpoint} HTTP 503"));
    assert_eq!(client.redact_json_body(wire.clone())?, wire);
    let digest = client.redact_text_body(sha.clone().into_bytes())?;
    assert_eq!(data["hash"], std::str::from_utf8(&digest)?);
    assert_eq!(client.rehydrate_text_clean(digest)?, sha.as_bytes());
    daemon.shutdown();
    Ok(())
}

#[test]
fn outbound_envelopes_preserve_safe_syntax_and_stop_ambiguous_documents() -> Result<(), Box<dyn std::error::Error>> {
    let daemon = broxy_proxy::SessionDaemon::spawn(Default::default(),Default::default(),Default::default())?;
    let client = daemon.client();
    let send = |doc: serde_json::Value| client.redact_json_body(doc.to_string().into_bytes());
    let untouched = "{ \"version\" : 1.2300, \"port\": 8080 }";
    let doc = json!({"model":"gpt-test","text":untouched,"messages":[{"role":"user","content":"[not JSON]"}]});
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&send(doc.clone())?)?,doc);
    let related = json!({"user-id":187654,"user":"PrivateFixture","token":"tiny",
        "status":"online","label":"PrivateFixture","ui":{"label":"Retry"},"service":"ok",
        "diagnostic":{"owner":42,"port":443},"safe_model":"vendor/model-v3"});
    let mixed=send(related)?;
    let obj:serde_json::Value=serde_json::from_slice(&mixed)?;
    assert_eq!(obj["user"],obj["label"]);
    for field in ["user","user-id","token"] {
        assert!(obj[field].as_str().is_some_and(|s|s.starts_with("{{ref:sec_")));
    }
    assert_eq!(obj["ui"]["label"],"Retry");
    assert_eq!(obj["diagnostic"],json!({"owner":42,"port":443}));
    assert_eq!(obj["safe_model"],"vendor/model-v3");
    assert_eq!(client.redact_json_body(mixed.clone())?,mixed);
    let secret = "sk-abcdefghijklmnopqrstuvwxyz";
    let wire = send(json!({"model":secret,"messages":[{"role":secret}]}))?;
    assert!(!String::from_utf8(wire)?.contains(secret));
    assert!(send(json!({secret:"key"})).is_err());
    assert!(send(json!({"text":r#"{"user":"a","us\u0065r":"b"}"#})).is_err());
    let mut deep = json!({"token":"k"});
    for _ in 0..5 {deep=json!({"content":deep.to_string()});}
    assert!(send(deep).is_err());
    daemon.shutdown();
    Ok(())
}
