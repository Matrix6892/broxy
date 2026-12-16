//! Local tool diagnostics from disposable files. No production logs or network traffic.
use super::Result;
use broxy_logzoom::{DigestConfig, LogStore, domain::ansi::Ansi};
use broxy_ops::{compare_bytes, domain::compare::sha256_hex, verify_sha256_bytes};
use broxy_scanner::{ScanPolicy, ScannerEngine, StreamScanner};
use broxy_vault::{
    RefKind::{self, Env, Hash, Secret, Sha256, Uuid},
    Vault,
};

const LINES: [&str; 12] = [
    "grep: FILE: No such file or directory",
    "sed: can't read FILE: No such file or directory",
    "diff: FILE: No such file or directory",
    "sha256sum: FILE: No such file or directory",
    "tar: FILE: Cannot open: No such file or directory",
    "error: Could not access 'FILE'",
    "bash: FILE: No such file or directory",
    "rg: FILE: IO error for operation on FILE: No such file or directory (os error 2)",
    "FILE:1:26: error[E0308]: mismatched types: expected `u32`, found `&str`",
    "error: manifest path `FILE` does not exist",
    "FILE: jq: parse error: Invalid numeric literal at line 1, column 5",
    "192.0.2.9 - - [10/Oct/2000:13:55:36 -0700] \"GET /FILE HTTP/1.1\" 503 42",
];

type Row = (String, String);
fn rows(vault: &mut Vault, seed: usize) -> Result<[Vec<Row>; 4]> {
    let mut mask = |kind, s: &str| -> Result<String> {
        Ok(vault.put(kind, s.as_bytes(), 1)?.as_str().to_owned())
    };
    let mut paths = Vec::new();
    for (prefix, name, tail) in [
        ("/home/", "Léa", "/lib.rs"),
        ("/Users/", "x", "/src"),
        ("C:\\Users\\", "demo", "\\src"),
        ("C:/Users/", "op", "/src"),
        ("file:///home/", "test", "/a"),
        ("/var/home/", "й", "/mod.rs"),
    ] {
        paths.push((
            format!("{prefix}{name}{tail}"),
            format!("{prefix}{}{tail}", mask(Env, name)?),
        ));
    }
    let safe = |s: &str| (s.to_owned(), s.to_owned());
    paths.extend([safe("src/lib.rs"), safe("/etc/ssl/certs/ca.pem")]);
    let mut ids = Vec::new();
    for (field, len, kind) in [
        ("sha256", 64, Sha256),
        ("commit", 40, Hash),
        ("sha512", 128, Hash),
        ("api_key", 64, Secret),
        ("hmac_key", 64, Secret),
    ] {
        let raw = format!("{seed:0len$x}");
        ids.push((
            format!("{field}={raw}"),
            format!("{field}={}", mask(kind, &raw)?),
        ));
    }
    let uuid = "deadbeef-0000-4000-8000-0123456789ab";
    ids.push((uuid.into(), mask(Uuid, uuid)?));
    ids.extend([safe("version=v2.0.1.4"), safe("HTTP 503")]);
    let mut peers = Vec::new();
    for (head, host, tail, kind) in [
        ("host=", "db-7", ":443", Secret),
        ("peer=", "10.8.0.3", ":80", Env),
        ("[", "2001:db8::7", "]:80", Secret),
        ("src=", "198.51.100.4", ":22", Secret),
        ("username: ", "haiku", "", Secret),
    ] {
        peers.push((
            format!("{head}{host}{tail}"),
            format!("{head}{}{tail}", mask(kind, host)?),
        ));
    }
    peers.extend([
        safe("127.0.0.1:80"),
        safe("[::1]:90"),
        safe("host=localhost:443"),
    ]);
    let mut keys = Vec::new();
    for (field, raw) in [
        ("X-API-Key: ", "a2"),
        ("api_key=", "xy"),
        ("token=", "abc012345678"),
        ("password=", "abC123456"),
        ("Bearer ", "abcdefghij0123456789"),
        ("email: ", "ops@example.test"),
    ] {
        keys.push((
            format!("{field}{raw}"),
            format!("{field}{}", mask(Secret, raw)?),
        ));
    }
    keys.extend([safe("max_tokens=1024"), safe("/docs/secret/token")]);
    Ok([paths, ids, peers, keys])
}

#[test]
fn log_matrix() -> Result<()> {
    let engine = ScannerEngine::new()?;
    let mut vault = Vault::new(Default::default())?;
    let seed = super::seed()?;
    let axes = rows(&mut vault, seed)?;
    let access = vault.put(Secret, b"192.0.2.9", 1)?;
    let handles = (0..LINES.len())
        .map(|i| vault.put(RefKind::Log, &i.to_le_bytes(), 1))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    // SHA-256("abc"), independent of the local hash implementation.
    assert!(
        verify_sha256_bytes(
            b"abc",
            concat!(
                "ba7816bf8f01cfea414140de5dae2223",
                "b00361a396177a9cb410ff61f20015ad"
            )
        )?
        .is_match()
    );
    let mut store = LogStore::default();
    let policy = ScanPolicy::default();
    let [a, b, c, d] = axes.each_ref().map(Vec::len);
    let (size, ids) = super::schedule([LINES.len(), a, b, c, d, 6], seed)?;
    let count = ids.len();
    let mut failed = 0usize;
    let mut first = None;
    for id in ids {
        let handle = &handles[id % LINES.len()];
        let line = LINES[id % LINES.len()];
        let mut q = id / LINES.len();
        let [path, hash, host, key] = axes.each_ref().map(|a| {
            let i = q % a.len();
            q /= a.len();
            &a[i]
        });
        let (pad, chunk, color) = [
            (0, 1, false),
            (238, 7, false),
            (251, 64, true),
            (255, 256, false),
            (510, 1024, true),
            (0, 4096, true),
        ][q];
        let prefix = ".".repeat(pad);
        let msg = |f: &str, h: &str, p: &str, k: &str| {
            format!(
                "{prefix} ERROR {}\ntrace {h} {p} {k}\n",
                line.replace("FILE", f)
            )
        };
        let mut raw = msg(&path.0, &hash.0, &host.0, &key.0);
        if color {
            raw = raw.replace("=", "\x1b[31m=\x1b[0m");
        }
        let mut ansi = Ansi::default();
        let mut clean = String::new();
        for piece in raw.split_inclusive(['\x1b', '[', ';']) {
            clean.push_str(&ansi.push(piece));
        }
        let expected = msg(&path.1, &hash.1, &host.1, &key.1).replace("192.0.2.9", access.as_str());
        let mut stream = StreamScanner::new();
        let mut output = String::new();
        let mut put = |k, b: &[u8]| vault.put(k, b, 1);
        for part in clean.as_bytes().chunks(chunk) {
            output.push_str(&stream.push_bytes(part, &engine, &policy, &mut put)?);
        }
        output.push_str(&stream.flush(&engine, &policy, &mut put)?);
        let digest = store.ingest(handle.clone(), &output, &DigestConfig::default());
        let slice = store.slice_raw(handle.as_str(), 1, 2)?;
        let mut ok = output == expected && slice.text == expected && digest.total_lines == 2;
        for (plain, safe) in [path, hash, host, key] {
            if plain != safe && digest.digest.contains(plain) {
                ok = false;
            }
        }
        ok &= digest.digest.contains("ERROR") && slice.truncation_notice.is_none();
        {
            let hits = store.grep(handle.as_str(), "trace ", 2)?;
            ok &= hits.len() == 1
                && hits[0].line_number == 2
                && Some(hits[0].text.as_str()) == expected.lines().nth(1);
            let bytes = expected.as_bytes();
            let sha = sha256_hex(bytes);
            let mut changed = bytes.to_vec();
            changed[id % bytes.len()] ^= 1 << (id % 8);
            ok &= !compare_bytes(bytes, &changed).is_equal()
                && verify_sha256_bytes(bytes, &sha)?.is_match()
                && !verify_sha256_bytes(&changed, &sha)?.is_match();
        }
        if !ok {
            failed += 1;
            first.get_or_insert(id);
        }
    }
    println!(
        "{}",
        serde_json::json!({"logs":count,"space":size,"seed":seed,"failed":failed,"first":first})
    );
    assert_eq!(failed, 0);
    Ok(())
}
