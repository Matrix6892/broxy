use broxy_scanner::{
    RehydratePolicy, ScanPolicy, ScannerEngine, StreamScanner, redact_text, rehydrate_with_resolver,
};
use broxy_vault::{SessionSalt, Vault, VaultConfig};
use std::collections::HashMap;
use std::error::Error;

fn vault() -> Vault {
    Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([23; 32]))
}

fn check_both(engine: &ScannerEngine, input: &str, forbidden: &[&str], required: &[&str]) -> Result<(), Box<dyn Error>> {
    let policy = ScanPolicy::default();
    let mut v = vault();
    let out = redact_text(engine, &policy, &mut v, input, 1)?;
    let mut sv = vault();
    let mut recorded = HashMap::new();
    let mut stream = StreamScanner::new();
    let mut streamed = String::new();
    let mut put = |k, b: &[u8]| {
        let h = sv.put(k, b, 1)?;
        recorded.insert(h.lookup_key(), b.to_vec());
        Ok(h)
    };
    for ch in input.as_bytes().chunks(1) {
        streamed.push_str(&stream.push_bytes(ch, engine, &policy, &mut put)?);
    }
    streamed.push_str(&stream.flush(engine, &policy, &mut put)?);
    assert_eq!(streamed, out, "stream mismatch for: {input}");
    let restored = rehydrate_with_resolver(RehydratePolicy::AllowAll, &out, &mut |h| {
        recorded
            .get(&h.lookup_key())
            .cloned()
            .ok_or_else(|| broxy_vault::VaultError::NotFound(h.lookup_key()))
    })?;
    assert_eq!(restored, input);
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

#[test]
fn database_rows_are_private_even_without_a_named_secret() -> Result<(), Box<dyn Error>> {
    let engine = ScannerEngine::new()?;
    for (head, tail) in [
        ("DETAIL:  Key (tenant_id, code)=(", ") already exists."),
        ("DETAIL: Failing row contains (", ")."),
        ("DETAIL:  Key (value)=(", ") is not present in table \"items\"."),
    ] {
        for offset in [0, 241, 255, 256, 4093] {
            let raw = format!("{}\n{head}CanaryPeony, 值' ) , BobCanary{tail}\r\nHINT: retry=71", ".".repeat(offset));
            check_both(&engine, &raw, &["CanaryPeony", "BobCanary"], &[head, "HINT: retry=71"])?;
        }
    }
    for cause in ["conflicts with key", "conflicts with existing key"] {
        let item = format!("DETAIL:  Key (k)=(CanaryOne) {cause} (k)=(CanaryTwo).");
        check_both(&engine, &item, &["CanaryOne", "CanaryTwo"], &[cause])?;
    }
    for field in ["relation", "type", "table", "database"] {
        let hint = format!("ERROR:  must be owner of {field}");
        check_both(&engine, &hint, &[], &[&hint])?;
    }
    check_both(&engine, "DETAIL:  Key is missing\nERROR: no column", &[], &["Key is missing", "no column"])
}

proptest::proptest! {
    #[test]
    fn mailbox_and_package_name_are_not_interchangeable(
        pad in 0usize..550, quoted in proptest::bool::ANY,
        local in "[a-z]{1,18}[.][A-Z]{1,7}", suffix in "[a-z]{2,8}"
    ) {
        static ENGINE: std::sync::LazyLock<ScannerEngine> =
            std::sync::LazyLock::new(|| ScannerEngine::new().expect("scanner"));
        let address = format!("Canary{local}+stage@sub.sample.{suffix}");
        let token = if quoted { format!("<{address}>") } else { address };
        let facts = "npm @scope/pkg@2.4.1 HTTP 409 src/lib.rs:7";
        let raw = format!("{} {token}, {facts}\n", " ".repeat(pad));
        let result = check_both(&ENGINE, &raw, &["Canary", "+stage", "sub.sample"], &[facts, ", "]);
        proptest::prop_assert!(result.is_ok());
    }
}

#[test]
fn contextual_paths_and_configuration_keep_operational_neighbors() -> Result<(), Box<dyn Error>> {
    let engine = ScannerEngine::new()?;
    for start in [r"C:/uSeRs/", r#"D:\users\"#, r"\/Users\/", r"\/home\/", r#"C:\\users\\"#] {
        let input = format!("{} {start}CanaryPath/src/main.rs:42 GET /users/42", ".".repeat(247));
        check_both(&engine, &input, &["CanaryPath"], &["src/main.rs:42 GET /users/42"])?;
    }
    for field in ["db_user", "billingTenant", "LOGNAME", "pin", "dsn", "connectionString", "REDIS_URL", "DATABASE_URL"] {
        let input = format!("{field}=Q7 status=503 retry=2");
        check_both(&engine, &input, &["Q7"], &[field, " status=503 retry=2"])?;
    }
    for suffix in ["ts.net", "localdomain", "intranet"] {
        let input = format!("CanaryBox.{suffix}:5432 retry=3 config.local v1.2.3");
        check_both(&engine, &input, &["CanaryBox"], &[":5432 retry=3 config.local v1.2.3"])?;
    }
    for fact in ["version=2.0.1.4", "oid:2.0.1.4", "for user in users:", "client TLS", "owner policy"] {
        let line = format!("{fact} peer=2.0.1.4 CanaryName@example.org: retry=7");
        check_both(&engine, &line, &["CanaryName", "peer=2.0.1.4"], &[fact, ": retry=7"])?;
    }
    Ok(())
}

#[test]
fn adjacent_diagnostics_only_allow_whole_unquoted_network_statuses() -> Result<(), Box<dyn Error>> {
    let engine = ScannerEngine::new()?;
    let role = "server";
    for code in ["ECONNREFUSED", "ECONNRESET", "ETIMEDOUT"] {
        let line = format!("{role}: {code}\n");
        check_both(&engine, &line, &[], &[code])?;
        for private in [format!("\"{code}\""), format!("{code}CanaryName"), String::from("CanaryName")] {
            let hidden = format!("{role}: {private}\n");
            check_both(&engine, &hidden, &[private.trim_matches('"')], &[])?;
        }
    }
    for field in ["tenant", "peer", "host"] {
        check_both(&engine, &format!("{field}: ECONNREFUSED\n"), &["ECONNREFUSED"], &[])?;
    }
    Ok(())
}
