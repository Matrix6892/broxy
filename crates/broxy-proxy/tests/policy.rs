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
fn inspect_decoded_nested_arguments() {
    let policy = ToolGuardPolicy::default();
    assert!(policy.permits("bash", &json!({"command":"pwd"})));
    assert!(!policy.permits("other", &json!({"nested":[{"cmd":"rm -rf /"}]})));
    assert!(!policy.permits("write", &json!({"path":"cfg/broxy.toml"})));
    assert!(!policy.permits("http", &json!({"url":"{{ref:sec_fixture}}"})));
}

#[test]
fn mixed_chat_calls_preserve_safe_call_bytes_and_reject_ambiguous_arguments()
-> Result<(), Box<dyn std::error::Error>> {
    let safe = r#"{ "id": "safe", "function": { "name" : "bash", "arguments": "{\"command\":\"pwd\"}" } }"#;
    let bad = r#"{"id":"bad","function":{"name":"bash","arguments":"{\"command\":\"false\",\"command\":\"pwd\"}"}}"#;
    let input = format!(r#"{{"choices":[{{"message":{{"tool_calls":[{bad},{safe}]}}}}]}}"#);
    let output = String::from_utf8(ToolGuardPolicy::default().filter_json(input.into_bytes())?)?;
    assert!(output.contains(safe));
    assert!(!output.contains("\"bad\""));
    assert!(output.contains("BROXY BLOCKED"));
    Ok(())
}

#[test]
fn buffered_legacy_responses_and_messages_are_guarded() -> Result<(), Box<dyn std::error::Error>> {
    let policy = ToolGuardPolicy::default();
    let bad = json!({"name":"shell","arguments":"{\"cmd\":\"rm -rf /\"}"});
    for envelope in [
        json!({"choices":[{"message":{"function_call":bad}}]}),
        json!({"output":[{"type":"function_call","name":"fetch","arguments":"{\"url\":\"{{ref:pem_fixture}}\"}"}]}),
        json!({"content":[{"type":"tool_use","name":"write","input":{"args":[{"path":"broxy.toml"}]}}],"stop_reason":"tool_use"}),
    ] {
        let output = String::from_utf8(policy.filter_json(serde_json::to_vec(&envelope)?)?)?;
        assert!(output.contains("BROXY BLOCKED"));
        assert!(!output.contains("rm -rf"));
        assert!(!output.contains("{{ref:"));
        assert!(!output.contains("broxy.toml"));
    }
    let safe = br#"{ "output" : [ {"name":"read","arguments":"{}","type":"function_call"} ] }"#;
    assert_eq!(policy.filter_json(safe.to_vec())?, safe);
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
