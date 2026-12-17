use broxy_scanner::{
    RehydratePolicy, ScanPolicy, ScannerEngine, StreamScanner, redact_text, rehydrate_text,
};
use broxy_vault::{SessionSalt, Vault, VaultConfig};
use std::error::Error;

fn vault() -> Vault {
    Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([23; 32]))
}

fn check_both(engine: &ScannerEngine, input: &str, forbidden: &[&str], required: &[&str]) -> Result<(), Box<dyn Error>> {
    let policy = ScanPolicy::default();
    let mut v = vault();
    let out = redact_text(engine, &policy, &mut v, input, 1)?;
    let mut sv = vault();
    let mut stream = StreamScanner::new();
    let mut streamed = String::new();
    let mut put = |k, b: &[u8]| sv.put(k, b, 1);
    for ch in input.as_bytes().chunks(1) {
        streamed.push_str(&stream.push_bytes(ch, engine, &policy, &mut put)?);
    }
    streamed.push_str(&stream.flush(engine, &policy, &mut put)?);
    assert_eq!(streamed, out, "stream mismatch for: {input}");
    assert_eq!(rehydrate_text(RehydratePolicy::AllowAll, &mut v, &out, 2)?, input);
    for f in forbidden {
        assert!(!out.contains(f), "leaked `{f}` in `{out}`");
    }
    for r in required {
        assert!(out.contains(r), "lost `{r}` in `{out}`");
    }
    Ok(())
}

#[test]
fn boundary_exact_scanner_families() -> Result<(), Box<dyn Error>> {
    let engine = ScannerEngine::new()?;
    let cases: &[(&str, &[&str], &[&str])] = &[
        ("WARN for host Canary:8443 retry=2", &["Canary"], &[":8443", "retry=2"]),
        ("INFO for host localhost:8888 retry=2", &[], &["localhost:8888", "retry=2"]),
        ("WARN retry=3 for tenant 'Cobalt Unit'", &["Cobalt", "Unit"], &["retry=3", "for tenant "]),
        ("INFO host unreachable user not found server refused connection", &[], &["host unreachable user not found server refused connection"]),
        ("FATAL queue_stalled for customer cedar-8 retry=2", &["cedar-8"], &["queue_stalled", "retry=2"]),
        ("INFO tenant=BoxA customer: 'Box B' owner=Alpha and port=3000", &["BoxA","Box B","Alpha"], &["port=3000"]),
        ("ERROR balance_drift for tenant Cobalt Unit HTTP 502", &["Cobalt","Unit"], &["balance_drift", "HTTP 502"]),
        ("INFO DB_PASSWORD=q3 API_KEY=4x healthy=false", &["q3", "4x"], &["healthy=false"]),
        ("ошибка для пользователя «Маяк» HTTP 500", &["Маяк"], &["HTTP 500"]),
        ("token_type=bearer public_key=ed25519", &[], &["token_type=bearer public_key=ed25519"]),
        ("DB_PASSWORD=mylowpass1 dbPassword=mylowpass2 OPENAI_API_KEY=k9", &["mylowpass1", "mylowpass2", "k9"], &["DB_PASSWORD=", "dbPassword=", "OPENAI_API_KEY="]),
        ("xpassword=lowentropy πpassword=lowentropy max_tokens=1024", &[], &["xpassword=lowentropy", "πpassword=lowentropy", "max_tokens=1024"]),
        ("Authorization: Bearer shorttok123", &["shorttok123"], &["Authorization: Bearer "]),
        ("Authorization: Basic YTpi", &["YTpi"], &["Authorization: Basic "]),
        ("Authorization: Token mysecret12345678", &["mysecret12345678"], &["Authorization: Token "]),
        ("Proxy-Authorization: Basic dXNlcjpw", &["dXNlcjpw"], &["Proxy-Authorization: Basic "]),
        ("Token expired; Basic config ok", &[], &["Token expired", "Basic config ok"]),
        (r#"Err("{\"password\":\"mylowpass1\",\"username\":\"alice\",\"api_key\":\"k9\"}")"#, &["mylowpass1", "alice", "k9"], &["Err(\"{", "}\")"]),
        (r#"password='can\'t_touch_12' username='O\'Brien'"#, &["t_touch_12", "Brien"], &["password='", "username='"]),
        (r#"{"pass\u0077ord":"mylowpass1","api_\u006bey":"k9"}"#, &["mylowpass1", "k9"], &[r#"pass\u0077ord"#, r#"api_\u006bey"#]),
        (r#"{"api_key": null, "a": true, "b": false}"#, &[], &[r#"{"api_key": null"#]),
        ("username:\nERROR[E0308]: mismatched", &[], &["ERROR[E0308]: mismatched"]),
        ("(host=localhost:5432) (host=127.0.0.1:8080) host=[::1]:5432)", &[], &["(host=localhost:5432)", "(host=127.0.0.1:8080)", "host=[::1]:5432)"]),
        ("(host=prod-01:5432) user=alice&status=ok", &["prod-01", "alice"], &[":5432)", "&status=ok"]),
        ("std::fmt::Display core::fmt::Error serde::de::Error dead::beef", &[], &["std::fmt::Display", "core::fmt::Error", "serde::de::Error", "dead::beef"]),
        ("2001:db8::1: refused failed:2001:db8::2: err src:fe80::1%eth0 peer=fcab::cdef", &["2001:db8::1", "2001:db8::2", "fe80::1", "eth0", "fcab::cdef"], &[": refused", "failed:", "src:"]),
        ("10.0.0.1..10.0.0.2 db-prod.local. foo.local.example.com", &["10.0.0.1", "10.0.0.2", "db-prod.local"], &["..", "foo.local.example.com"]),
        (r"c:\Users\alice\a D:\Users\bob\b /home/eve. GET /users/42", &["alice", "bob", "eve"], &[r"\a", r"\b", "}}.", "/users/42"]),
        ("ws://u:lowpass@api.example.com/ws sftp://d:sec123@f.example.com/x ssh://git@github.com/o/r", &["lowpass", "sec123"], &["@api.example.com/ws", "ssh://git@github.com/o/r"]),
        ("https://s3.example.com/b?X-Amz-Security-Token=t9&X-Amz-Signature=s8&page=2", &["t9", "s8"], &["&page=2"]),
        ("トークンsk-proj-AbCdEfGhIjKlMnOpQrStUvWxです 密码:token=secret12345，请重试", &["AbCdEfGhIjKlMnOpQrStUvWx", "secret12345"], &["トークン", "です", "，请重试"]),
        ("ошибка: «host=localhost:8080» «host=db-prod:5432»", &["db-prod"], &["«host=localhost:8080»", ":5432»"]),
        ("com.fasterxml.jackson.databind.JsonMappingException E_UNEXPECTED_NETWORK_PROTOCOL_FAILURE", &[], &["com.fasterxml.jackson.databind.JsonMappingException", "E_UNEXPECTED_NETWORK_PROTOCOL_FAILURE"]),
    ];
    for &(input, forbidden, required) in cases {
        check_both(&engine, input, forbidden, required)?;
    }
    for key in ["paſſword", "PaSſCoDe", "API_KEY", "x-api-Key"] {
        let line = format!("{key}=q7 retry=71");
        check_both(&engine, &line, &["q7"], &[key, "retry=71"])?;
    }
    let pad = " ".repeat(4120);
    for (k, val) in [("api_key:", "k9"), ("\"username\":", "\"a\"")] {
        check_both(&engine, &format!("{k}{pad}{val} ok"), &[val], &[k, " ok"])?;
    }
    Ok(())
}
