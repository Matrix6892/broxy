//! Exercise the same checked types used by the CLI binary.
#[path = "../src/domain"]
pub mod cli {
    pub mod config;
}
use cli::config;
use config::{BroxyConfig, MitmSettings, RouteConfig};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

fn round_trip<T>(wire: Value) -> T
where
    T: DeserializeOwned + Serialize + Eq + std::fmt::Debug,
{
    let value: T = serde_json::from_value(wire).expect("valid input");
    let json: T = serde_json::from_value(serde_json::to_value(&value).expect("serialize"))
        .expect("JSON round trip");
    let toml: T =
        toml::from_str(&toml::to_string(&value).expect("serialize")).expect("TOML round trip");
    assert_eq!(value, json);
    assert_eq!(value, toml);
    value
}

#[test]
fn mitm_applies_defaults_and_checks_limits_even_in_isolation() {
    assert_eq!(
        round_trip::<MitmSettings>(json!({})),
        MitmSettings::default()
    );
    assert_eq!(
        round_trip::<MitmSettings>(json!({"max_tool_call_bytes":1})).max_tool_call_bytes,
        1
    );
    for invalid in [
        json!({"max_tool_call_bytes":0}),
        json!({"max_tool_call_bytes":-1}),
        json!({"max_tool_call_bytes":null}),
        json!({"extra":1}),
    ] {
        assert!(serde_json::from_value::<MitmSettings>(invalid.clone()).is_err());
        assert!(serde_json::from_value::<BroxyConfig>(json!({"proxy":{"mitm":invalid}})).is_err());
    }
}

#[test]
fn route_validation_applies_at_both_boundaries() {
    for good in [
        json!({"prefix":"/", "upstream":"https://one.test/path"}),
        json!({"host":"two.test", "upstream":"http://two.test:80"}),
    ] {
        let route = round_trip::<RouteConfig>(good.clone());
        assert_eq!(serde_json::to_value(route).expect("serialize"), good);
    }
    for invalid in [
        json!({"prefix":"relative","upstream":"http://ok"}),
        json!({"host":"","upstream":"http://ok"}),
        json!({"prefix":"/","upstream":"ftp://bad"}),
        json!({"host":"ok","upstream":"https://"}),
        json!({"prefix":"/","host":"ambiguous","upstream":"https://ok"}),
        json!({"prefix":"/"}),
    ] {
        assert!(serde_json::from_value::<RouteConfig>(invalid.clone()).is_err());
        assert!(
            serde_json::from_value::<BroxyConfig>(json!({"proxy":{"routes":[invalid]}})).is_err()
        );
    }
}

#[test]
fn whole_config_retains_profile_defaults_and_owner_settings() {
    let cfg = round_trip::<BroxyConfig>(json!({"profile":"minimal", "modules":{"ast_guard":false},
        "experimental":{"persona":{"enabled":true}}, "proxy":{"mitm":{"ca_dir":"certs","watch_hosts":["a"],"bypass_hosts":["b"]},
        "routes":[{"prefix":"/a","upstream":"http://localhost"}]}}));
    assert!(!cfg.modules.ast_guard.is_on());
    assert!(cfg.experimental.persona.is_on());
    assert_eq!(round_trip::<BroxyConfig>(json!({})), BroxyConfig::default());
    for invalid in [
        "[vault]\nttl_seconds=0",
        "[vault]\nmax_entries=0",
        "[proxy]\nmax_body_bytes=0",
        "[anti_spin]\ntrip_threshold=1",
        "[proxy]\nlisten=''",
        "[proxy]\nlisten='127.0.0.1:65536'",
        "[proxy]\nupstream='invalid'",
        "[proxy.mitm]\nmax_tool_call_bytes=0",
        "[[proxy.routes]]\nhost=''\nupstream='http://ok'",
    ] {
        assert!(BroxyConfig::parse_toml(invalid).is_err());
        assert!(toml::from_str::<BroxyConfig>(invalid).is_err());
    }
}
