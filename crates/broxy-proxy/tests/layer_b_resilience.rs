use broxy_proxy::{
    SessionDaemon,
    shell::redaction::{Surface, json_frame},
};
use broxy_scanner::{ScanPolicy, ScannerEngine};
use broxy_vault::{SessionSalt, Vault, VaultConfig};
use std::error::Error;

#[test]
fn wrapper_parity_ansi_osc_broken_json_and_jsonl() -> Result<(), Box<dyn Error>> {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([29; 32]));
    let daemon = SessionDaemon::spawn(VaultConfig::default(), policy, Default::default())?;
    let client = daemon.client();

    // ANSI OSC and 2-byte ESC without '[' or '{'.
    let osc = Surface::Provider.content(&engine, &policy, &mut vault, "sk-\x1b]8;;https://e\x07proj-AbCdEfGhIjKlMnOpQrStUvWx\x1b]8;;\x07", 1)?;
    assert!(!osc.contains("AbCdEfGhIjKlMnOpQrStUvWx") && osc.contains("{{ref:sec_"));
    let esc = Surface::Local.content(&engine, &policy, &mut vault, "X-API-\x1b]0;t\x07Key: tiny", 1)?;
    assert!(!esc.contains("tiny") && esc.contains("X-API-Key: {{ref:sec_"));

    // Pure JSONL preserves structural literals and mixed logs keep valid JSON.
    let jsonl = "{\"api_key\": null}\n{\"api_key\": true}\n{\"status\": 503}\n";
    let out = Surface::Local.content(&engine, &policy, &mut vault, jsonl, 1)?;
    for line in out.lines() {
        let _: serde_json::Value = serde_json::from_str(line)?;
    }
    let mixed = Surface::Local.content(&engine, &policy, &mut vault, r#"INFO {"api_key": null, "items": []}"#, 1)?;
    assert_eq!(mixed, r#"INFO {"api_key": null, "items": []}"#);

    for key in ["paſſword", "httpApiKey", r"pa\u017f\u017fword"] {
        let line = format!(r#"{{"{key}":{{"v":"q7"}},"status":429}}"#);
        let out = Surface::Local.content(&engine, &policy, &mut vault, &line, 1)?;
        assert!(!out.contains("q7"));
        assert_eq!(serde_json::from_str::<serde_json::Value>(&out)?["status"], 429);
    }

    // Broken JSON with private field after early syntax error rejects fail-closed; non-JSON braces pass.
    assert!(json_frame(r#"{"ok": true, "bad": NaN, "clientSecret": "xJ8"}"#, true).is_err());
    assert!(json_frame(r#"{"ok": "привет", "bad": NaN, "token": "k9"}"#, true).is_err());
    let ok = Surface::Local.content(&engine, &policy, &mut vault, "INFO {not json}\n{\"token\": \"mX7\", \"status\": 200}\n", 1)?;
    assert!(!ok.contains("mX7") && ok.contains("\"status\": 200"));

    // Short private/device JSON property names reject fail-closed; safe kebab keys pass.
    for bad in [r#"{"DESKTOP-X7W2FG9":1}"#, r#"{"Bob-MacBook-Pro":1}"#, r#"{"user=alice":1}"#, r#"{"api_key=1":1}"#, r#"{"Bob's iMac":1}"#] {
        assert!(client.redact_json_body(bad.as_bytes().to_vec()).is_err(), "expected reject for {bad}");
    }
    assert!(client.redact_json_body(br#"{"content-type":"json","max-retries":3}"#.to_vec()).is_ok());

    // Compound JSON keys share scanner parity while preserving loopback and diagnostics.
    let wire = String::from_utf8(client.redact_json_body(
        br#"{"db_password":"s3","user_email":"a@b.test","db_host":"db-9:5432","local_host":"localhost:5432","max_tokens":512}"#.to_vec(),
    )?)?;
    for f in ["s3", "a@b.test", "db-9"] { assert!(!wire.contains(f)); }
    for r in [":5432", "localhost:5432", "512"] { assert!(wire.contains(r)); }
    daemon.shutdown();
    Ok(())
}

#[test]
fn descendants_inherit_credentials_but_siblings_keep_their_meaning() -> Result<(), Box<dyn Error>> {
    let engine = ScannerEngine::new()?;
    let policy = ScanPolicy::default();
    let mut vault = Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([43; 32]));
    for input in [
        r#"INFO {"api_key":{"v":"Cobalt","deep":[{"host":"localhost","id":74019}]},"status":"ok"}"#,
        r#"{"dbPassword":[{"v":"Cobalt","deep":{"id":74019,"host":"localhost"}}],"status":"ok"}"#,
    ] {
        for surface in [Surface::Provider, Surface::Local] {
            let out = surface.content(&engine, &policy, &mut vault, input, 1)?;
            assert!(out.contains("{{ref:sec_") && out.contains("ok"));
            for secret in ["Cobalt", "74019", "localhost"] { assert!(!out.contains(secret)); }
        }
    }
    Ok(())
}
