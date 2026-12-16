//! Semantic product, not a count of random strings. Each variant declares its own oracle.
#[path = "logs.rs"]
mod logs;
use broxy_proxy::{SessionClient, SessionDaemon};
use broxy_vault::RefKind::{Env, Secret, Sha256};
use serde_json::{Value, json};
use std::collections::BTreeMap;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
type Pair = (Value, Value);
const ROUTES: [&str; 6] = ["json", "batch", "tool", "arguments", "text", "nested"];
const AXES: [&str; 5] = ["person", "credential", "endpoint", "label", "path"];

fn catalogue(client: &SessionClient, seed: usize) -> Result<[Vec<Pair>; 5]> {
    let name = format!("Zoë-{seed}");
    let key = format!("k{seed:x}");
    let hash = format!("{seed:064x}");
    let mask = |kind, raw: &str| -> Result<String> {
        let handle = client.vault_put(kind, raw.as_bytes())?;
        Ok(format!("{{{{ref:{}}}}}", handle.lookup_key()))
    };
    let person = mask(Secret, &name)?;
    let token = mask(Secret, &key)?;
    let digest = mask(Sha256, &hash)?;
    let clean = broxy_vault::RefHandle::parse(&digest)?;
    assert_eq!(client.vault_resolve_clean(&clean)?, hash.as_bytes());
    assert!(
        client
            .vault_resolve_clean(&broxy_vault::RefHandle::parse(&token)?)
            .is_err()
    );
    assert_ne!(person, token);
    let hidden = mask(Secret, &hash)?;
    let user = mask(Env, &name)?;
    let same = |v: Value| (v.clone(), v);
    let mut people = Vec::new();
    for field in [
        "user",
        "login",
        "owner",
        "full_name",
        "userName",
        "deviceName",
        "account-id",
        "eMail",
        "session_id",
        "machine-name",
        "displayName",
        "phone",
    ] {
        people.push((json!({field:&name}), json!({field:&person})));
    }
    people.extend([
        (
            json!({"user_id":912345}),
            json!({"user_id":mask(Secret,"912345")?}),
        ),
        (
            json!({"username":[[&name]]}),
            json!({"username":[[&person]]}),
        ),
        same(json!({"owner":42})),
        same(json!({"usernameHint":"required"})),
    ]);
    let mut secrets = Vec::new();
    for field in [
        "X-API-Key",
        "api_key",
        "password",
        "pin",
        "authorization",
        "cookie",
        "clientSecret",
        "access_token",
        "refreshToken",
        "webhook-secret",
        "signingKey",
        "private_key",
    ] {
        secrets.push((json!({field:&key}), json!({field:&token})));
    }
    secrets.extend([
        (json!({"token":[&key]}), json!({"token":[&token]})),
        (json!({"hmac_key":&hash}), json!({"hmac_key":hidden})),
        (json!({"sha256":&hash}), json!({"sha256":digest})),
        same(json!({"max_tokens":512,"token_count":8})),
    ]);
    let mut endpoints = Vec::new();
    for (field, host, port) in [
        ("host", "node-a", ":443"),
        ("hostname", "node.local", ""),
        ("clientIp", "203.0.113.9", ":80"),
        ("ip", "10.1.2.3", ""),
        ("host", "[2001:db8::1]", ":443"),
        ("ip", "fe80::1%en0", ""),
        ("remote_addr", "proxy-a", ":9000"),
        ("serverName", "build-a", ""),
        ("client_ip", "::ffff:192.0.2.10", ""),
    ] {
        let id = mask(Secret, host.trim_matches(['[', ']']))?;
        let safe = if host.starts_with('[') {
            format!("[{id}]")
        } else {
            id
        };
        endpoints.push((
            json!({field:format!("{host}{port}")}),
            json!({field:format!("{safe}{port}")}),
        ));
    }
    for v in [
        "localhost:443",
        "127.0.0.1:80",
        "0.0.0.0",
        "[::1]:80",
        "[::]:8080",
    ] {
        endpoints.push(same(json!({"host":v})));
    }
    endpoints.extend([
        same(json!({"version":"v2.0.1.4"})),
        same(json!({"statusCode":503})),
    ]);
    let mut labels = Vec::new();
    for status in [
        "reachable",
        "offline",
        "disconnected",
        "unreachable",
        "online",
    ] {
        labels.push((
            json!({"status":status,"label":&name}),
            json!({"status":status,"label":&person}),
        ));
    }
    for field in ["deviceId", "environmentId", "lastReachedAt"] {
        labels.push((
            json!({field:null,"label":&name}),
            json!({field:null,"label":&person}),
        ));
    }
    labels.extend([
        same(json!({"label":"Cancel"})),
        same(json!({"label":"Save","status":"ready"})),
        same(json!({"label":"Docs","child":{"status":"online"}})),
        same(json!([{"status":"online"},{"label":"Next"}])),
    ]);
    let mut paths = Vec::new();
    for (left, right) in [
        ("/home/", "/src:7"),
        ("/Users/", "/lib.rs"),
        ("C:\\Users\\", "\\app"),
        ("file:///home/", "/tmp"),
        ("/var/home/", "/.config"),
        ("C:/Users/", "/log"),
    ] {
        paths.push((
            json!(format!("{left}{name}{right}")),
            json!(format!("{left}{user}{right}")),
        ));
    }
    paths.extend([
        same(json!("src/lib.rs:9")),
        same(json!("/etc/ssl/certs/ca.pem")),
    ]);
    Ok([people, secrets, endpoints, labels, paths])
}

fn check(client: &SessionClient, route: &str, body: Value) -> Result<Value> {
    let call = |v: Value| -> Result<Value> {
        Ok(serde_json::from_slice(
            &client.redact_json_body(serde_json::to_vec(&v)?)?,
        )?)
    };
    let decode = |v: &Value| -> Result<Value> {
        Ok(serde_json::from_str(v.as_str().ok_or("expected string")?)?)
    };
    match route {
        "json" => call(body),
        "batch" => Ok(call(json!([{"data":body}]))?[0]["data"].take()),
        "tool" => decode(
            &call(json!({"messages":[{"role":"tool","content":body.to_string()}]}))?["messages"][0]
                ["content"],
        ),
        "arguments" => decode(
            &call(json!({"function":{"arguments":body.to_string()}}))?["function"]["arguments"],
        ),
        "text" => Ok(serde_json::from_slice(
            &client.redact_text_body(serde_json::to_vec(&body)?)?,
        )?),
        "nested" => decode(
            &decode(
                &call(json!({"content":json!({"result":body.to_string()}).to_string()}))?["content"],
            )?["result"],
        ),
        _ => Err("invalid carrier".into()),
    }
}

fn issue(observed: &Value, (raw, expected): &Pair) -> Option<&'static str> {
    if observed == expected {
        None
    } else if raw == expected {
        Some("utility")
    } else if observed == raw {
        Some("exposed")
    } else {
        Some("partial_or_wrong_kind")
    }
}

// Each pair of columns is an invertible linear map modulo a prime.
// Projecting to smaller dimensions preserves pair coverage. Verify it independently.
fn schedule(
    dims: [usize; 6],
    seed: usize,
) -> Result<(usize, Box<dyn ExactSizeIterator<Item = usize>>)> {
    let size = dims.iter().product();
    match std::env::var("BROXY_CHAOS").as_deref() {
        Ok("full") => return Ok((size, Box::new(0..size))),
        Ok(id) => {
            let ordinal = id.parse::<usize>()?;
            if ordinal >= size {
                return Err("class id outside matrix".into());
            }
            return Ok((size, Box::new(std::iter::once(ordinal))));
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(_) => return Err("invalid matrix selection".into()),
    }
    let p = if dims.iter().all(|&d| d <= 13) {
        13
    } else {
        17
    };
    assert!(dims.iter().all(|&d| (1..=p).contains(&d)));
    let mut pairs = std::collections::BTreeSet::new();
    let mut ids = Vec::new();
    for row in 0..p * p {
        let (x, y) = (row / p, row % p);
        let mut index = [0; 6];
        let mut id = 0;
        for i in (0..6).rev() {
            let v = if i == 0 { y } else { x + (i - 1) * y };
            index[i] = (v + (seed % p) * i * i) % p % dims[i];
            id = id * dims[i] + index[i];
            for j in i + 1..6 {
                pairs.insert((i, j, index[i], index[j]));
            }
        }
        ids.push(id);
    }
    let needed: usize = (0..6)
        .map(|i| dims[i] * dims[i + 1..].iter().sum::<usize>())
        .sum();
    assert_eq!(pairs.len(), needed);
    ids.sort_unstable();
    ids.dedup();
    Ok((size, Box::new(ids.into_iter())))
}

fn seed() -> Result<usize> {
    Ok(std::env::var("BROXY_CHAOS_SEED").map_or(Ok(42), |v| v.parse())?)
}

#[test]
fn privacy_matrix() -> Result<()> {
    let daemon = SessionDaemon::spawn(Default::default(), Default::default(), Default::default())?;
    let client = daemon.client();
    let seed = seed()?;
    let axes = catalogue(&client, seed)?;
    let [a, b, c, d, e] = axes.each_ref().map(Vec::len);
    let (size, ids) = schedule([ROUTES.len(), a, b, c, d, e], seed)?;
    let count = ids.len();
    // Negative controls for both directions. Never treat total erasure as privacy success.
    let private = &axes[0][0];
    let public = &axes[0][15];
    assert_eq!(issue(&private.0, private), Some("exposed"));
    assert_eq!(issue(&Value::Null, public), Some("utility"));
    assert_eq!(issue(&Value::Null, private), Some("partial_or_wrong_kind"));
    let mut failures = BTreeMap::new();
    let mut bad = 0;
    for id in ids {
        let route = ROUTES[id % ROUTES.len()];
        let mut q = id / ROUTES.len();
        let indices = axes.each_ref().map(|axis| {
            let k = q % axis.len();
            q /= axis.len();
            k
        });
        let rows: Vec<_> = axes.iter().zip(indices).map(|(a, k)| &a[k]).collect();
        let input = Value::Array(rows.iter().map(|x| x.0.clone()).collect());
        let mut record = |key: String| {
            let entry = failures.entry(key).or_insert((0usize, id));
            entry.0 += 1;
        };
        let mut failed = false;
        match check(&client, route, input) {
            Ok(Value::Array(values)) if values.len() == rows.len() => {
                if count < size || id % 997 == 0 {
                    let masked = Value::Array(values.clone());
                    if check(&client, route, masked.clone())? != masked {
                        failed = true;
                        record(format!("{route}/second_pass"));
                    }
                }
                for (i, (v, row)) in values.iter().zip(rows).enumerate() {
                    if let Some(why) = issue(v, row) {
                        failed = true;
                        record(format!("{route}/{}/{}/{why}", AXES[i], indices[i]));
                    }
                }
            }
            _ => {
                failed = true;
                record(format!("{route}/invalid_or_rejected"));
            }
        }
        bad += usize::from(failed);
    }
    daemon.shutdown();
    println!(
        "{}",
        json!({"seed":seed,"tested":count,"space":size,"failed":bad,"groups":failures})
    );
    assert_eq!(bad, 0, "replay with BROXY_CHAOS=<first failing id>");
    Ok(())
}
