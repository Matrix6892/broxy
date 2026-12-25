use std::sync::OnceLock;

use broxy_scanner::{
    RehydratePolicy, ScanPolicy, ScannerEngine, StreamRehydrator, StreamScanner, redact_text,
    rehydrate_text, scrub_http_headers,
};
use broxy_vault::{SessionSalt, Vault, VaultConfig};
use proptest::prelude::*;

fn shared_engine() -> &'static ScannerEngine {
    static ENGINE: OnceLock<ScannerEngine> = OnceLock::new();
    ENGINE.get_or_init(|| ScannerEngine::new().expect("engine"))
}

fn test_vault() -> Vault {
    Vault::with_salt(VaultConfig::default(), SessionSalt::from_bytes([42u8; 32]))
}

#[test]
fn redacts_all_secret_classes_and_preserves_diagnostics() {
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let mut vault = test_vault();

    let pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----";
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
    let sha = "d7b90123456789abcdef0123456789abcdef0123456789abcdef01234567e22b";
    let uuid = "550e8400-e29b-41d4-a716-446655440000";
    let openai = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456";
    let github = "ghp_1234567890abcdefABCDEF1234567890abcd";
    let aws = "AKIAIOSFODNN7EXAMPLE";
    let pg = "postgres://admin:S3cr3tP4ssword!@db.example.com:5432/prod";
    let high_ent = "Xz9kQ4mW7pL2nR8vT5yB1cF6hJ3dG0sA";

    let input = format!(
        "rustc 1.100.1 PostgreSQL 16.4 HTTP 502 on 127.0.0.1:8080\n\
         file: /Users/ivan/src/main.rs host=macbook.internal ip=192.168.1.42 tailnet=100.64.5.9\n\
         openai={openai}\n\
         github={github}\n\
         aws={aws}\n\
         db={pg}\n\
         jwt={jwt}\n\
         token={high_ent}\n\
         {pem}\n\
         sha={sha} uuid={uuid}\n\
         my_very_long_descriptive_snake_case_identifier = 42"
    );

    let redacted = redact_text(engine, &policy, &mut vault, &input, 100).expect("redact");

    // 0 bytes of any secret or fingerprint leak
    for forbidden in [
        openai,
        github,
        aws,
        "S3cr3tP4ssword!",
        jwt,
        high_ent,
        "MIIEvQIBADANBgkqhkiG9w0",
        "ivan",
        "192.168.1.42",
        "100.64.5.9",
        "macbook.internal",
        sha,
        uuid,
    ] {
        assert!(
            !redacted.contains(forbidden),
            "LEAKED `{forbidden}` in:\n{redacted}"
        );
    }

    // Public versions, loopback, error codes, and benign identifiers 100% preserved
    for preserved in [
        "rustc 1.100.1",
        "PostgreSQL 16.4",
        "HTTP 502",
        "127.0.0.1:8080",
        "/Users/{{ref:env_",
        "/src/main.rs",
        "|len=64|d7b9..e22b}}",
        "my_very_long_descriptive_snake_case_identifier = 42",
    ] {
        assert!(
            redacted.contains(preserved),
            "DESTROYED `{preserved}` in:\n{redacted}"
        );
    }

    // Rehydrate CleanOnly expands SHA/UUID/env and NEVER expands tainted secrets
    let clean_rehydrated =
        rehydrate_text(RehydratePolicy::CleanOnly, &mut vault, &redacted, 200).expect("clean");
    assert!(clean_rehydrated.contains(sha));
    assert!(clean_rehydrated.contains(uuid));
    assert!(!clean_rehydrated.contains(openai));
    assert!(!clean_rehydrated.contains(github));
    assert!(!clean_rehydrated.contains("MIIEvQIBADANBgkqhkiG9w0"));

    // Even AllowAll on a sealed Vault refuses tainted resolution fail-closed (structural impossibility)
    let sealed_all = rehydrate_text(RehydratePolicy::AllowAll, &mut vault, &redacted, 200);
    assert!(matches!(
        sealed_all,
        Err(broxy_scanner::ScannerError::Vault(
            broxy_vault::VaultError::TaintedHandle
        ))
    ));

    // Full bijection verified via explicit test recorder map
    let mut ledger = std::collections::HashMap::new();
    let mut v_rec = test_vault();
    let mut sc = StreamScanner::new();
    let mut rec_out = sc
        .push_bytes(input.as_bytes(), engine, &policy, &mut |k, b| {
            let h = v_rec.put(k, b, 100)?;
            ledger.insert(h.lookup_key(), b.to_vec());
            Ok(h)
        })
        .expect("push");
    rec_out.push_str(
        &sc.flush(engine, &policy, &mut |k, b| {
            let h = v_rec.put(k, b, 100)?;
            ledger.insert(h.lookup_key(), b.to_vec());
            Ok(h)
        })
        .expect("flush"),
    );
    let full_rehydrated = broxy_scanner::rehydrate_with_resolver(
        RehydratePolicy::AllowAll,
        &rec_out,
        &mut |h| {
            ledger
                .get(&h.lookup_key())
                .cloned()
                .ok_or_else(|| broxy_vault::VaultError::NotFound(h.lookup_key()))
        },
    )
    .expect("full");
    assert_eq!(full_rehydrated, input);
}

#[test]
fn scrubs_privacy_headers_and_preserves_protocol_headers() {
    let headers = vec![
        ("Content-Type".to_string(), "application/json".to_string()),
        ("Accept-Language".to_string(), "ru-RU,ru;q=0.9".to_string()),
        ("X-Forwarded-For".to_string(), "192.168.1.10".to_string()),
        ("X-Timezone".to_string(), "Europe/Moscow".to_string()),
        (
            "User-Agent".to_string(),
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5)".to_string(),
        ),
    ];
    let scrubbed = scrub_http_headers(&headers);
    assert_eq!(
        scrubbed,
        vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("User-Agent".to_string(), "broxy/0.1".to_string()),
        ]
    );
}

#[test]
fn streaming_one_byte_splits_match_whole_scan_and_zero_leak() {
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let payload = "Привет мир! Ключ sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz9999 и хэш \
        d7b90123456789abcdef0123456789abcdef0123456789abcdef01234567e22b \n\
        -----BEGIN RSA PRIVATE KEY-----\n\
        MIIEowIBAAKCAQEAv1234567890abcdef\n\
        -----END RSA PRIVATE KEY-----\n\
        Пользователь /home/aleksey/work на 10.20.30.40 и 127.0.0.1 OK!";

    let mut v_whole = test_vault();
    let expected = redact_text(engine, &policy, &mut v_whole, payload, 100).expect("whole");

    let mut v_stream = test_vault();
    let mut recorded = std::collections::HashMap::new();
    let mut scanner = StreamScanner::new();
    let mut streamed = String::new();
    for byte in payload.as_bytes() {
        let out = scanner
            .push_bytes(&[*byte], engine, &policy, &mut |k, b| {
                let h = v_stream.put(k, b, 100)?;
                recorded.insert(h.lookup_key(), b.to_vec());
                Ok(h)
            })
            .expect("push 1 byte");
        assert!(!out.contains("sk-proj-"));
        assert!(!out.contains("MIIEowIBAAKCAQEAv"));
        assert!(!out.contains("aleksey"));
        streamed.push_str(&out);
    }
    let tail = scanner
        .flush(engine, &policy, &mut |k, b| {
            let h = v_stream.put(k, b, 100)?;
            recorded.insert(h.lookup_key(), b.to_vec());
            Ok(h)
        })
        .expect("flush");
    streamed.push_str(&tail);

    assert_eq!(streamed, expected);

    // Also test 1-byte streaming rehydration!
    let mut rehydrator = StreamRehydrator::new(RehydratePolicy::AllowAll);
    let mut restored = String::new();
    let mut resolve_rec = |h: &broxy_vault::RefHandle| {
        recorded
            .get(&h.lookup_key())
            .cloned()
            .ok_or_else(|| broxy_vault::VaultError::NotFound(h.lookup_key()))
    };
    for byte in streamed.as_bytes() {
        let out = rehydrator
            .push_bytes(&[*byte], &mut resolve_rec)
            .expect("rehydrate 1 byte");
        restored.push_str(&out);
    }
    restored.push_str(
        &rehydrator
            .flush(&mut resolve_rec)
            .expect("flush rehydrate"),
    );
    assert_eq!(restored, payload);
}

#[test]
fn exhaustive_two_way_splits_never_leak_secret() {
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let secret = "sk-ant-api03-SecretTokenValue1234567890ABCDEF";
    let payload = format!("header Authorization: Bearer {secret} end");

    let mut v_oracle = test_vault();
    let oracle = redact_text(engine, &policy, &mut v_oracle, &payload, 1).expect("oracle");
    assert!(!oracle.contains(secret));

    for split in 0..=payload.len() {
        let mut vault = test_vault();
        let mut stream = StreamScanner::new();
        let (a, b) = payload.as_bytes().split_at(split);
        let mut out = stream
            .push_bytes(a, engine, &policy, &mut |k, bytes| vault.put(k, bytes, 1))
            .expect("part a");
        out.push_str(
            &stream
                .push_bytes(b, engine, &policy, &mut |k, bytes| vault.put(k, bytes, 1))
                .expect("part b"),
        );
        out.push_str(
            &stream
                .flush(engine, &policy, &mut |k, bytes| vault.put(k, bytes, 1))
                .expect("flush"),
        );
        assert_eq!(out, oracle, "mismatch at split={split}");
    }
}

#[test]
fn stream_scanner_debug_redacts_pending_and_unclosed_pem_is_fail_closed() {
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let mut vault = test_vault();
    let mut scanner = StreamScanner::new();

    let partial = "-----BEGIN PRIVATE KEY-----\nMIIE_SENSITIVE_TRUNCATED_KEY_BODY";
    let emitted = scanner
        .push_bytes(partial.as_bytes(), engine, &policy, &mut |k, b| vault.put(k, b, 1))
        .expect("push partial pem");
    assert!(emitted.is_empty(), "unclosed PEM must be held back");

    let dbg = format!("{scanner:?}");
    assert!(
        !dbg.contains("MIIE_SENSITIVE"),
        "StreamScanner Debug leaked pending secret: {dbg}"
    );

    let flushed = scanner
        .flush(engine, &policy, &mut |k, b| vault.put(k, b, 1))
        .expect("flush unclosed pem");
    assert!(
        !flushed.contains("MIIE_SENSITIVE"),
        "Unclosed PEM leaked on EOF flush: {flushed}"
    );
    assert!(flushed.contains("{{ref:pem_"));

    // Whole scan matches streaming fail-closed behavior identically
    let mut v2 = test_vault();
    let whole = redact_text(engine, &policy, &mut v2, partial, 1).expect("whole unclosed pem");
    assert_eq!(flushed, whole);
}

#[test]
fn streaming_oversized_pem_past_16kib_never_discloses_body_and_resumes_after_footer() {
    let engine = shared_engine();
    let policy = ScanPolicy::default();

    // Build a 24 KiB PEM key (> 16 KiB MAX_PEM_CARRY) with a unique sentinel well past 16 KiB!
    let mut pem = String::from("prefix_before ");
    pem.push_str("-----BEGIN RSA PRIVATE KEY-----\n");
    for i in 0..380usize {
        pem.push_str(&format!("MIIEBASE64LINE{i:04}ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/==\n"));
    }
    pem.push_str("SENTINEL_PAST_16KIB_SECRET_BODY_CHUNK\n");
    pem.push_str("-----END RSA PRIVATE KEY-----");
    pem.push_str(" trailing_after_pem key=sk-proj-TrailingSecretKey1234567890ABCD");

    // 1. Stream in 512-byte chunks (crossing 16 KiB and splitting footer)
    let mut vault = test_vault();
    let mut scanner = StreamScanner::new();
    let mut out = String::new();
    for chunk in pem.as_bytes().chunks(512) {
        let emitted = scanner
            .push_bytes(chunk, engine, &policy, &mut |k, b| vault.put(k, b, 1))
            .expect("push chunk");
        assert!(
            !emitted.contains("MIIEBASE64LINE") && !emitted.contains("SENTINEL_PAST_16KIB"),
            "PEM BODY DISCLOSED MID-STREAM!"
        );
        out.push_str(&emitted);
    }
    out.push_str(
        &scanner
            .flush(engine, &policy, &mut |k, b| vault.put(k, b, 1))
            .expect("flush"),
    );

    assert!(out.contains("prefix_before "));
    assert!(out.contains("{{ref:pem_"));
    assert!(out.contains("trailing_after_pem"));
    assert!(out.contains("{{ref:sec_"));
    assert!(!out.contains("MIIEBASE64LINE"), "PEM leaked in output");
    assert!(!out.contains("SENTINEL_PAST_16KIB"), "PEM past 16 KiB leaked!");
    assert!(!out.contains("TrailingSecretKey"), "trailing secret leaked!");

    // 2. Whole scan also redacts the full 24 KiB PEM with zero leakage
    let mut v_whole = test_vault();
    let whole = redact_text(engine, &policy, &mut v_whole, &pem, 1).expect("whole 24k pem");
    assert!(!whole.contains("SENTINEL_PAST_16KIB"));
    assert!(whole.contains("trailing_after_pem"));
    assert!(!whole.contains("TrailingSecretKey"));

    // 3. Unclosed oversized PEM (> 20 KiB, no footer) leaks 0 bytes on EOF flush
    let mut unclosed = String::from("-----BEGIN PRIVATE KEY-----\n");
    for i in 0..360usize {
        unclosed.push_str(&format!("UNCLOSEDKEYDATA{i:04}0123456789abcdef0123456789abcdef0123456\n"));
    }
    unclosed.push_str("UNCLOSED_TAIL_PAST_16KIB_SECRET");
    let mut v_unclosed = test_vault();
    let mut s_unclosed = StreamScanner::new();
    let mut out_unclosed = String::new();
    for chunk in unclosed.as_bytes().chunks(512) {
        out_unclosed.push_str(
            &s_unclosed
                .push_bytes(chunk, engine, &policy, &mut |k, b| v_unclosed.put(k, b, 1))
                .expect("push"),
        );
    }
    out_unclosed.push_str(
        &s_unclosed
            .flush(engine, &policy, &mut |k, b| v_unclosed.put(k, b, 1))
            .expect("flush"),
    );
    assert!(out_unclosed.contains("{{ref:pem_"));
    assert!(!out_unclosed.contains("UNCLOSEDKEYDATA"));
    assert!(!out_unclosed.contains("UNCLOSED_TAIL_PAST_16KIB_SECRET"));
}

#[test]
fn bearer_and_kv_detectors_cover_all_accepted_whitespace_forms() {
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let mut vault = test_vault();

    let cases = [
        ("Authorization: Bearer\tTabBearerSecret1234567890", "TabBearerSecret1234567890"),
        ("Authorization: Basic\tQWxhZGRpbjpvcGVuIHNlc2FtZQ==", "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="),
        ("token = SpaceEqualsSecret123456", "SpaceEqualsSecret123456"),
        ("token\t:\tTabColonSecret123456", "TabColonSecret123456"),
        ("client_secret = ClientSecretValue999", "ClientSecretValue999"),
        // Short low-entropy values covering all optional-separator keyword spellings (`privatekey` etc.)
        ("private_key = testdata", "testdata"),
        ("privatekey = testdata", "testdata"),
        ("private-key = testdata", "testdata"),
        ("apikey = testdata", "testdata"),
        ("clientsecret = testdata", "testdata"),
        ("accesstoken = testdata", "testdata"),
        ("authtoken = testdata", "testdata"),
        ("slack=xoxo-1234567890abcdef", "xoxo-1234567890abcdef"),
        // Unicode (?i) foldings (Kelvin sign U+212A, long-s U+017F) must NEVER be skipped by ASCII prefilters
        ("to\u{212A}en = testdata", "testdata"),
        ("pa\u{017F}\u{017F}word = testdata", "testdata"),
        ("api\u{212A}ey = testdata", "testdata"),
        ("Ba\u{017F}ic\tQWxhZGRpbjpvcGVuIHNlc2FtZQ==", "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="),
    ];
    for (input, secret) in cases {
        let out = redact_text(engine, &policy, &mut vault, input, 1).expect("redact whitespace form");
        assert!(
            !out.contains(secret),
            "prefilter missed whitespace/unicode secret form in `{input}` -> `{out}`"
        );
        assert!(out.contains("{{ref:sec_"), "missing secret handle for `{input}` -> `{out}`");

        // Also verify 1-byte streaming parity on every case (including Unicode triggers!)
        let mut s_vault = test_vault();
        let mut scanner = StreamScanner::new();
        let mut streamed = String::new();
        for b in input.as_bytes() {
            streamed.push_str(
                &scanner
                    .push_bytes(&[*b], engine, &policy, &mut |k, v| s_vault.put(k, v, 1))
                    .expect("push byte"),
            );
        }
        streamed.push_str(
            &scanner
                .flush(engine, &policy, &mut |k, v| s_vault.put(k, v, 1))
                .expect("flush"),
        );
        assert!(!streamed.contains(secret), "streaming missed `{input}` -> `{streamed}`");
        assert!(streamed.contains("{{ref:sec_"));
    }
}

#[test]
fn streaming_oversized_credential_past_4kib_never_discloses_continuation_and_resumes_after_delimiter() {
    let engine = shared_engine();
    let policy = ScanPolicy::default();

    // 1. Overlong KV password (> 4,096 B MAX_NORMAL_CARRY) followed by ordinary text + second secret
    let long_pw = format!("{}CONTINUATION_PAST_4KIB_SECRET_TAIL", "A".repeat(4_800));
    let payload = format!(
        "header password={long_pw} ordinary_resumed_text key=sk-proj-AfterOverlongSecret1234567890"
    );
    let mut vault = test_vault();
    let mut scanner = StreamScanner::new();
    let mut out = String::new();
    for chunk in payload.as_bytes().chunks(512) {
        let emitted = scanner
            .push_bytes(chunk, engine, &policy, &mut |k, b| vault.put(k, b, 1))
            .expect("push overlong kv");
        assert!(
            !emitted.contains("AAAA") && !emitted.contains("CONTINUATION_PAST_4KIB"),
            "OVERSIZED CREDENTIAL CONTINUATION LEAKED MID-STREAM: {emitted}"
        );
        out.push_str(&emitted);
    }
    out.push_str(
        &scanner
            .flush(engine, &policy, &mut |k, b| vault.put(k, b, 1))
            .expect("flush overlong kv"),
    );
    assert!(out.starts_with("header password={{ref:sec_"), "got: {out}");
    assert!(out.contains(" ordinary_resumed_text key={{ref:sec_"), "did not resume cleanly: {out}");
    assert!(!out.contains("AAAA"), "credential leaked in final output");
    assert!(!out.contains("CONTINUATION_PAST_4KIB"), "tail leaked in final output");
    assert!(!out.contains("AfterOverlongSecret"), "second secret leaked");

    // 2. Overlong Bearer token (> 5 KiB) terminated by newline
    let long_bearer = format!("{}BEARER_TAIL_PAST_4KIB", "B".repeat(5_200));
    let payload2 = format!("Authorization: Bearer\t{long_bearer}\nstatus=ok");
    let mut v2 = test_vault();
    let mut s2 = StreamScanner::new();
    let mut out2 = String::new();
    for chunk in payload2.as_bytes().chunks(333) {
        let emitted = s2
            .push_bytes(chunk, engine, &policy, &mut |k, b| v2.put(k, b, 1))
            .expect("push overlong bearer");
        assert!(
            !emitted.contains("BBBB") && !emitted.contains("BEARER_TAIL_PAST_4KIB"),
            "BEARER CONTINUATION LEAKED: {emitted}"
        );
        out2.push_str(&emitted);
    }
    out2.push_str(
        &s2.flush(engine, &policy, &mut |k, b| v2.put(k, b, 1))
            .expect("flush overlong bearer"),
    );
    assert!(out2.contains("{{ref:sec_"));
    assert!(out2.contains("\nstatus=ok"), "did not resume after newline: {out2}");
    assert!(!out2.contains("BEARER_TAIL_PAST_4KIB"));

    // 3. Unterminated overlong `sk-proj-...` (> 5 KiB) reaching EOF without any delimiter
    let eof_secret = format!("sk-proj-{}EOF_TAIL_PAST_4KIB", "C".repeat(5_000));
    let mut v3 = test_vault();
    let mut s3 = StreamScanner::new();
    let mut out3 = String::new();
    for chunk in eof_secret.as_bytes().chunks(400) {
        let emitted = s3
            .push_bytes(chunk, engine, &policy, &mut |k, b| v3.put(k, b, 1))
            .expect("push eof secret");
        assert!(!emitted.contains("CCCC") && !emitted.contains("EOF_TAIL_PAST_4KIB"));
        out3.push_str(&emitted);
    }
    out3.push_str(
        &s3.flush(engine, &policy, &mut |k, b| v3.put(k, b, 1))
            .expect("flush eof secret"),
    );
    assert!(out3.contains("{{ref:sec_"));
    assert!(!out3.contains("CCCC"));
    assert!(!out3.contains("EOF_TAIL_PAST_4KIB"));

    // 4. Regression for internal token punctuation (`-`, `--`, `_`) landing right on the 4,096 B
    // carry boundary across BOTH delimiter timings (delimiter in next chunk AND delimiter already
    // present in the same chunk), verifying the ENTIRE output is ONE valid secret handle + suffix.
    for punct in ["-", "--", "_"] {
        let base_prefix = format!("sk-proj-{}", "D".repeat(4_088)); // len = 4,096
        let full = format!("{base_prefix}{punct}SECRET_AFTER_PUNCT resumed_cleanly");
        // Also cover a case where trailing punctuation sits directly before the space in the same chunk!
        let trailing_punct_full = format!("{base_prefix}{punct} resumed_cleanly");
        for sample in [full.as_str(), trailing_punct_full.as_str()] {
            let sbytes = sample.as_bytes();
            let cuts = [
                4_095usize,
                4_096,
                (4_096 + punct.len()).min(sbytes.len()),
                (4_096 + punct.len() + 3).min(sbytes.len()),
                sbytes.len(), // delimiter already present in the very first chunk!
            ];
            for first_cut in cuts {
                let mut vp = test_vault();
                let mut sp = StreamScanner::new();
                let mut emitted_all = String::new();
                for chunk in [&sbytes[..first_cut], &sbytes[first_cut..]] {
                    if chunk.is_empty() {
                        continue;
                    }
                    let emitted = sp
                        .push_bytes(chunk, engine, &policy, &mut |k, b| vp.put(k, b, 1))
                        .expect("push punct split");
                    assert!(
                        !emitted.contains("DDDD") && !emitted.contains("SECRET_AFTER_PUNCT"),
                        "PUNCT BOUNDARY LEAK (punct={punct:?}, cut={first_cut}): {emitted}"
                    );
                    emitted_all.push_str(&emitted);
                }
                emitted_all.push_str(
                    &sp.flush(engine, &policy, &mut |k, b| vp.put(k, b, 1))
                        .expect("flush punct split"),
                );
                let handle_only = emitted_all
                    .strip_suffix(" resumed_cleanly")
                    .unwrap_or_else(|| {
                        panic!("missing exact suffix (punct={punct:?}, cut={first_cut}): {emitted_all}")
                    });
                let parsed = broxy_vault::RefHandle::parse(handle_only).unwrap_or_else(|e| {
                    panic!(
                        "output was not exactly ONE valid handle before suffix (punct={punct:?}, cut={first_cut}): `{handle_only}` ({e})"
                    )
                });
                assert_eq!(parsed.kind(), broxy_vault::RefKind::Secret);
            }
        }
    }

    // 5. Two credentials in the SAME buffer crossing 4,096 B with residual punctuation/bytes after
    // the first credential — tested BOTH with short suffix (carry-cap path) AND with >300 B
    // trailing ordinary text (normal `cut > 0` path): residual bytes of credential 1 MUST be
    // suppressed through its own delimiter while preserving all ordinary text and redacting cred 2!
    let long_ordinary_tail = "trailing_ordinary_word ".repeat(16); // > 360 B > SAFE_TAIL_BYTES
    let short_two = format!(
        "sk-proj-{}-.RESIDUAL_CRED1_BYTES between_ok sk-proj-SecondKey1234567890ABCDEF done",
        "E".repeat(4_092)
    );
    let long_two = format!("{short_two} {long_ordinary_tail}end_marker");
    for (sample, expected_suffix) in [
        (short_two.as_str(), "done".to_string()),
        (long_two.as_str(), format!("done {long_ordinary_tail}end_marker")),
    ] {
        let two_bytes = sample.as_bytes();
        for split in [4_096usize, 4_102, two_bytes.len()] {
            let mut vt = test_vault();
            let mut st = StreamScanner::new();
            let mut out_two = String::new();
            for chunk in [&two_bytes[..split], &two_bytes[split..]] {
                if chunk.is_empty() {
                    continue;
                }
                let emitted = st
                    .push_bytes(chunk, engine, &policy, &mut |k, b| vt.put(k, b, 1))
                    .expect("push two creds");
                assert!(
                    !emitted.contains("EEEE")
                        && !emitted.contains("RESIDUAL_CRED1_BYTES")
                        && !emitted.contains("SecondKey"),
                    "TWO-CRED LEAK (split={split}): {emitted}"
                );
                out_two.push_str(&emitted);
            }
            out_two.push_str(
                &st.flush(engine, &policy, &mut |k, b| vt.put(k, b, 1))
                    .expect("flush two creds"),
            );
            // Exact structure: `<handle1> between_ok <handle2> <expected_suffix>`
            let (first_tok, after_first) = out_two.split_once(' ').expect("first space");
            let h1 = broxy_vault::RefHandle::parse(first_tok).expect("handle 1");
            assert_eq!(h1.kind(), broxy_vault::RefKind::Secret);
            let after_between = after_first
                .strip_prefix("between_ok ")
                .unwrap_or_else(|| panic!("missing between_ok (split={split}): `{out_two}`"));
            let (second_tok, tail_part) = after_between.split_once(' ').expect("second space");
            let h2 = broxy_vault::RefHandle::parse(second_tok).expect("handle 2");
            assert_eq!(h2.kind(), broxy_vault::RefKind::Secret);
            assert_ne!(h1.as_str(), h2.as_str());
            assert_eq!(tail_part, expected_suffix, "ordinary tail corrupted (split={split})");
        }
    }

    // 6. Ordinary prefix emitted via normal cut followed immediately by an oversized credential
    // with residual bytes reaching EOF (both with and without a trailing delimiter).
    let prefix_ord = "ordinary_prefix_word ".repeat(20); // > 400 B -> triggers normal cut before cred
    let eof_after_prefix_unterminated = format!(
        "{prefix_ord}sk-proj-{}-.RESIDUAL_EOF_TAIL",
        "F".repeat(3_900)
    );
    let eof_after_prefix_delimited = format!("{eof_after_prefix_unterminated} final_word");
    for (sample, expected_tail) in [
        (eof_after_prefix_unterminated.as_str(), ""),
        (eof_after_prefix_delimited.as_str(), " final_word"),
    ] {
        let mut ve = test_vault();
        let mut se = StreamScanner::new();
        let emitted1 = se
            .push_bytes(sample.as_bytes(), engine, &policy, &mut |k, b| ve.put(k, b, 1))
            .expect("push eof after prefix");
        assert!(
            !emitted1.contains("FFFF") && !emitted1.contains("RESIDUAL_EOF_TAIL"),
            "EOF-after-prefix leaked mid-stream: {emitted1}"
        );
        let emitted2 = se
            .flush(engine, &policy, &mut |k, b| ve.put(k, b, 1))
            .expect("flush eof after prefix");
        assert!(
            !emitted2.contains("FFFF") && !emitted2.contains("RESIDUAL_EOF_TAIL"),
            "EOF-after-prefix leaked on flush: {emitted2}"
        );
        let full_out = format!("{emitted1}{emitted2}");
        let after_prefix = full_out
            .strip_prefix(&prefix_ord)
            .unwrap_or_else(|| panic!("prefix lost: `{full_out}`"));
        let handle_only = after_prefix
            .strip_suffix(expected_tail)
            .unwrap_or_else(|| panic!("tail lost: `{after_prefix}`"));
        let parsed = broxy_vault::RefHandle::parse(handle_only).unwrap_or_else(|e| {
            panic!("not exactly one secret handle after prefix: `{handle_only}` ({e})")
        });
        assert_eq!(parsed.kind(), broxy_vault::RefKind::Secret);
    }

    // 7. Oversized credential with residual bytes immediately preceding BOTH a buffered PEM block
    // AND an oversized (>16 KiB) PEM block: residual bytes MUST NOT leak before the PEM header,
    // and the subsequent PEM block + trailing text MUST be redacted/resumed cleanly!
    let cred_prefix_with_nl = format!("sk-proj-{}-.RESIDUAL_BEFORE_PEM\n", "G".repeat(3_900));
    let cred_prefix_adjacent = format!("sk-proj-{}-.RESIDUAL_BEFORE_PEM", "G".repeat(3_900));
    let small_pem = "-----BEGIN PRIVATE KEY-----\nMIIE_SMALL_PEM_SECRET\n-----END PRIVATE KEY----- after_small";
    let mut big_pem = String::from("-----BEGIN RSA PRIVATE KEY-----\n");
    for i in 0..340usize {
        big_pem.push_str(&format!("MIIE_BIGPEM_{i:04}_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ+/==\n"));
    }
    big_pem.push_str("-----END RSA PRIVATE KEY----- after_big");

    for (cred_prefix, sep, pem_part, expected_after) in [
        (cred_prefix_with_nl.as_str(), "\n", small_pem, " after_small"),
        (cred_prefix_adjacent.as_str(), "", small_pem, " after_small"),
        (cred_prefix_with_nl.as_str(), "\n", big_pem.as_str(), " after_big"),
        (cred_prefix_adjacent.as_str(), "", big_pem.as_str(), " after_big"),
    ] {
        let combined = format!("{cred_prefix}{pem_part}");
        // Split right inside the PEM block so `handle_open_pem` runs with `cred_prefix` still buffered!
        let open_cut = cred_prefix.len() + 40;
        let second_cut = if pem_part.len() > 17_000 {
            cred_prefix.len() + 17_000
        } else {
            combined.len()
        };
        let mut vp = test_vault();
        let mut sp = StreamScanner::new();
        let mut out_pem = String::new();
        let b = combined.as_bytes();
        let slices: Vec<&[u8]> = if second_cut < b.len() {
            vec![&b[..open_cut], &b[open_cut..second_cut], &b[second_cut..]]
        } else {
            vec![&b[..open_cut], &b[open_cut..]]
        };
        for chunk in slices {
            let emitted = sp
                .push_bytes(chunk, engine, &policy, &mut |k, v| vp.put(k, v, 1))
                .expect("push cred+pem");
            assert!(
                !emitted.contains("GGGG")
                    && !emitted.contains("RESIDUAL_BEFORE_PEM")
                    && !emitted.contains("MIIE_SMALL_PEM_SECRET")
                    && !emitted.contains("MIIE_BIGPEM_"),
                "CRED+PEM LEAK: {emitted}"
            );
            out_pem.push_str(&emitted);
        }
        out_pem.push_str(
            &sp.flush(engine, &policy, &mut |k, v| vp.put(k, v, 1))
                .expect("flush cred+pem"),
        );
        // Exact structure: `<sec_handle><sep><pem_handle><expected_after>`
        let assert_exact_two_handles = |actual: &str, mode_label: &str| {
            assert!(
                !actual.contains("GGGG")
                    && !actual.contains("RESIDUAL_BEFORE_PEM")
                    && !actual.contains("MIIE_SMALL_PEM_SECRET")
                    && !actual.contains("MIIE_BIGPEM_"),
                "CRED+PEM LEAK ({mode_label}): {actual}"
            );
            let without_tail = actual
                .strip_suffix(expected_after)
                .unwrap_or_else(|| panic!("missing trailing text `{expected_after}` ({mode_label}) in `{actual}`"));
            let pem_pos = without_tail
                .find("{{ref:pem_")
                .unwrap_or_else(|| panic!("missing pem handle ({mode_label}) in `{without_tail}`"));
            let before_pem = &without_tail[..pem_pos];
            let pem_tok = &without_tail[pem_pos..];
            let sec_tok = before_pem.strip_suffix(sep).unwrap_or_else(|| {
                panic!("missing separator `{sep:?}` before pem ({mode_label}) in `{before_pem}`")
            });
            let h_sec = broxy_vault::RefHandle::parse(sec_tok).expect("valid sec handle before pem");
            assert_eq!(h_sec.kind(), broxy_vault::RefKind::Secret);
            let h_pem = broxy_vault::RefHandle::parse(pem_tok).expect("valid pem handle");
            assert_eq!(h_pem.kind(), broxy_vault::RefKind::Pem);
        };
        assert_exact_two_handles(&out_pem, "multi-chunk-open-pem");

        // (b) Direct `redact_text` (whole scan) MUST preserve full PEM and produce the exact same two-handle structure!
        let mut vw = test_vault();
        let whole_pem = redact_text(engine, &policy, &mut vw, &combined, 1).expect("whole cred+pem");
        assert_exact_two_handles(&whole_pem, "whole-redact-text");

        // (c) Single-chunk streaming with a complete PEM (and also with >300 B trailing text to exercise `cut > 0`)!
        let mut vs = test_vault();
        let mut ss = StreamScanner::new();
        let mut single_out = ss
            .push_bytes(combined.as_bytes(), engine, &policy, &mut |k, v| vs.put(k, v, 1))
            .expect("single-chunk cred+pem");
        single_out.push_str(
            &ss.flush(engine, &policy, &mut |k, v| vs.put(k, v, 1))
                .expect("flush single-chunk cred+pem"),
        );
        assert_exact_two_handles(&single_out, "single-chunk-complete-pem");

        let with_long_tail = format!("{combined} {}", "extra_safe_text ".repeat(24));
        let mut vl = test_vault();
        let mut sl = StreamScanner::new();
        let mut long_single = sl
            .push_bytes(with_long_tail.as_bytes(), engine, &policy, &mut |k, v| vl.put(k, v, 1))
            .expect("single-chunk cred+pem+long-tail");
        long_single.push_str(
            &sl.flush(engine, &policy, &mut |k, v| vl.put(k, v, 1))
                .expect("flush single-chunk cred+pem+long-tail"),
        );
        let stripped = long_single
            .strip_suffix(&format!(" {}", "extra_safe_text ".repeat(24)))
            .expect("missing long trailing ordinary text");
        assert_exact_two_handles(stripped, "single-chunk-complete-pem-cut-gt-0");
    }

    // (e) Split right in the middle of `"-----BEGIN "` after an oversized credential > 4 KiB
    // (enters `DrainingOversizedToken`, preserves rolling tail, catches PEM header on next chunk).
    let cred_over_4k = format!("sk-proj-{}-.RESIDUAL_BEFORE_SPLIT_PEM", "H".repeat(4_092));
    let split_pem_full = format!("{cred_over_4k}{small_pem}");
    let split_at_beg = cred_over_4k.len() + "-----BEG".len();
    let mut v_split_pem = test_vault();
    let mut s_split_pem = StreamScanner::new();
    let b_sp = split_pem_full.as_bytes();
    let mut out_sp = s_split_pem
        .push_bytes(&b_sp[..split_at_beg], engine, &policy, &mut |k, v| v_split_pem.put(k, v, 1))
        .expect("push split beg 1");
    out_sp.push_str(
        &s_split_pem
            .push_bytes(&b_sp[split_at_beg..], engine, &policy, &mut |k, v| v_split_pem.put(k, v, 1))
            .expect("push split beg 2"),
    );
    out_sp.push_str(
        &s_split_pem
            .flush(engine, &policy, &mut |k, v| v_split_pem.put(k, v, 1))
            .expect("flush split beg"),
    );
    assert!(
        !out_sp.contains("HHHH")
            && !out_sp.contains("RESIDUAL_BEFORE_SPLIT_PEM")
            && !out_sp.contains("MIIE_SMALL_PEM_SECRET"),
        "SPLIT PEM HEADER LEAK: {out_sp}"
    );
    let sp_body = out_sp
        .strip_suffix(" after_small")
        .unwrap_or_else(|| panic!("missing tail in split pem: `{out_sp}`"));
    let sp_pem_pos = sp_body.find("{{ref:pem_").expect("missing pem handle in split pem");
    assert_eq!(
        broxy_vault::RefHandle::parse(&sp_body[..sp_pem_pos]).expect("sec handle").kind(),
        broxy_vault::RefKind::Secret
    );
    assert_eq!(
        broxy_vault::RefHandle::parse(&sp_body[sp_pem_pos..]).expect("pem handle").kind(),
        broxy_vault::RefKind::Pem
    );

    // 8. Oversized credential immediately followed (no whitespace) by context-triggered credentials
    // (`password=mysecret123`, `password= mysecret123`, `Bearer aaaaaaaaaaaaaaaa`): neither the
    // oversized residual nor the following low-entropy secret may leak across whole/streaming splits!
    let base_4k = format!("sk-proj-{}-.RESIDUAL_CTX.", "J".repeat(4_092));
    for (suffix_cred, secret_val, mid_split_offset) in [
        ("password=mysecret123 ok", "mysecret123", "pass".len()),
        ("password= mysecret123 ok", "mysecret123", "password= ".len()),
        ("Bearer aaaaaaaaaaaaaaaa ok", "aaaaaaaaaaaaaaaa", "Bearer ".len()),
        ("Bearer aaaaaaaaaaaaaaaa ok", "aaaaaaaaaaaaaaaa", "Bea".len()),
    ] {
        let full = format!("{base_4k}{suffix_cred}");
        // Whole scan
        let mut vw = test_vault();
        let whole = redact_text(engine, &policy, &mut vw, &full, 1).expect("whole ctx");
        assert!(
            !whole.contains("JJJJ") && !whole.contains("RESIDUAL_CTX") && !whole.contains(secret_val),
            "WHOLE CTX LEAK ({suffix_cred}): {whole}"
        );
        assert!(whole.ends_with(" ok"), "tail lost in whole ({suffix_cred}): {whole}");

        // Streaming across single-chunk and mid-trigger / post-trigger splits
        let fb = full.as_bytes();
        for cut in [base_4k.len() + mid_split_offset, fb.len()] {
            let mut vs = test_vault();
            let mut ss = StreamScanner::new();
            let mut out_ctx = String::new();
            for chunk in [&fb[..cut], &fb[cut..]] {
                if chunk.is_empty() {
                    continue;
                }
                let emitted = ss
                    .push_bytes(chunk, engine, &policy, &mut |k, v| vs.put(k, v, 1))
                    .expect("push ctx");
                assert!(
                    !emitted.contains("JJJJ")
                        && !emitted.contains("RESIDUAL_CTX")
                        && !emitted.contains(secret_val),
                    "STREAM CTX LEAK ({suffix_cred}, cut={cut}): {emitted}"
                );
                out_ctx.push_str(&emitted);
            }
            out_ctx.push_str(
                &ss.flush(engine, &policy, &mut |k, v| vs.put(k, v, 1))
                    .expect("flush ctx"),
            );
            assert!(
                !out_ctx.contains("JJJJ")
                    && !out_ctx.contains("RESIDUAL_CTX")
                    && !out_ctx.contains(secret_val),
                "STREAM CTX FINAL LEAK ({suffix_cred}, cut={cut}): {out_ctx}"
            );
            assert!(out_ctx.ends_with(" ok"), "tail lost ({suffix_cred}, cut={cut}): {out_ctx}");
        }
    }

    // 9. Clean SHA-256 or closed PEM inside a >4 KiB non-delimited run must NOT enter
    // `DrainingOversizedToken` or drop trailing ordinary text.
    let sha = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let clean_run = format!("{sha}.{}END_PRESERVED", "x".repeat(4_200));
    let mut vc = test_vault();
    let mut sc = StreamScanner::new();
    let mut out_clean = sc
        .push_bytes(clean_run.as_bytes(), engine, &policy, &mut |k, v| vc.put(k, v, 1))
        .expect("push clean run");
    out_clean.push_str(
        &sc.flush(engine, &policy, &mut |k, v| vc.put(k, v, 1))
            .expect("flush clean run"),
    );
    assert!(out_clean.contains("{{ref:sha_"), "sha missing: {out_clean}");
    assert!(out_clean.ends_with("END_PRESERVED"), "ordinary tail dropped after clean sha!");

    let closed_pem_run = format!(
        "{}-----BEGIN PRIVATE KEY-----\nMIIE_CLOSED_RUN\n-----END PRIVATE KEY-----TAIL_AFTER_CLOSED_PEM",
        "y".repeat(4_000)
    );
    let mut vcp = test_vault();
    let mut scp = StreamScanner::new();
    let mut out_cp = scp
        .push_bytes(closed_pem_run.as_bytes(), engine, &policy, &mut |k, v| vcp.put(k, v, 1))
        .expect("push closed pem run");
    out_cp.push_str(
        &scp.flush(engine, &policy, &mut |k, v| vcp.put(k, v, 1))
            .expect("flush closed pem run"),
    );
    assert!(!out_cp.contains("MIIE_CLOSED_RUN"), "closed pem leaked");
    assert!(out_cp.contains("{{ref:pem_"), "pem handle missing");
    assert!(out_cp.ends_with("TAIL_AFTER_CLOSED_PEM"), "tail dropped after closed pem!");
}

#[test]
fn pem_overlap_preserves_preceding_credential_and_pem_handles() {
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let pem = "-----BEGIN PRIVATE KEY-----\nMIIE_OVERLAP_PEM_BODY\n-----END PRIVATE KEY----- after_pem";
    let over_4k = format!("sk-proj-{}", "C".repeat(4_092));

    let cases: [(&str, &str, &str); 4] = [
        ("", "sk-proj-1234567890123456", "1234567890123456"),
        ("", over_4k.as_str(), "CCCC"),
        ("password=", "MY_GLUED_SECRET_VALUE", "MY_GLUED_SECRET_VALUE"),
        ("Authorization: Bearer ", "MY_GLUED_BEARER_TOKEN_12345", "MY_GLUED_BEARER_TOKEN_12345"),
    ];

    for (lead, secret_body, forbidden_cred) in cases {
        let full = format!("{lead}{secret_body}{pem}");
        let assert_clean_handles = |actual: &str, mode: &str| {
            assert!(
                !actual.contains(forbidden_cred) && !actual.contains("MIIE_OVERLAP_PEM_BODY"),
                "OVERLAP LEAK ({mode}, lead={lead:?}): `{actual}`"
            );
            let inner = actual
                .strip_prefix(lead)
                .unwrap_or_else(|| panic!("missing lead `{lead}` ({mode}): `{actual}`"))
                .strip_suffix(" after_pem")
                .unwrap_or_else(|| panic!("missing tail ({mode}): `{actual}`"));
            let pem_idx = inner
                .find("{{ref:pem_")
                .unwrap_or_else(|| panic!("missing pem handle ({mode}): `{inner}`"));
            let h_sec = broxy_vault::RefHandle::parse(&inner[..pem_idx])
                .unwrap_or_else(|e| panic!("invalid sec handle ({mode}): `{inner}` ({e})"));
            assert_eq!(h_sec.kind(), broxy_vault::RefKind::Secret);
            let h_pem = broxy_vault::RefHandle::parse(&inner[pem_idx..])
                .unwrap_or_else(|e| panic!("invalid pem handle ({mode}): `{inner}` ({e})"));
            assert_eq!(h_pem.kind(), broxy_vault::RefKind::Pem);
        };

        // Whole scan
        let mut vw = test_vault();
        let whole = redact_text(engine, &policy, &mut vw, &full, 1).expect("whole overlap");
        assert_clean_handles(&whole, "whole");

        // Single-chunk stream
        let mut vs = test_vault();
        let mut ss = StreamScanner::new();
        let mut streamed = ss
            .push_bytes(full.as_bytes(), engine, &policy, &mut |k, v| vs.put(k, v, 1))
            .expect("stream single");
        streamed.push_str(
            &ss.flush(engine, &policy, &mut |k, v| vs.put(k, v, 1))
                .expect("flush single"),
        );
        assert_clean_handles(&streamed, "stream-single");

        // Multi-chunk stream splitting inside PEM block
        let open_cut = lead.len() + secret_body.len() + 35;
        let b = full.as_bytes();
        let mut vm = test_vault();
        let mut sm = StreamScanner::new();
        let mut multi = sm
            .push_bytes(&b[..open_cut], engine, &policy, &mut |k, v| vm.put(k, v, 1))
            .expect("stream multi 1");
        multi.push_str(
            &sm.push_bytes(&b[open_cut..], engine, &policy, &mut |k, v| vm.put(k, v, 1))
                .expect("stream multi 2"),
        );
        multi.push_str(
            &sm.flush(engine, &policy, &mut |k, v| vm.put(k, v, 1))
                .expect("flush multi"),
        );
        assert_clean_handles(&multi, "stream-multi-open-pem");
    }
}

#[test]
fn streaming_partial_pem_header_consumed_by_oversized_credential_never_leaks_pem_body() {
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let pem = "-----BEGIN PRIVATE KEY-----\nMIIE_CONSUMED_HDR_BODY\n-----END PRIVATE KEY----- after_small";

    // Directly glued credentials (NO dot or residual text) so the regex consumes the partial
    // `-----BEGIN` bytes inside `span.end` on Chunk 1!
    let sk_over = format!("sk-proj-{}", "H".repeat(4_092));
    let kv_over = format!("password={}", "H".repeat(4_092));
    for (lead, cred_prefix) in [("", sk_over.as_str()), ("password=", kv_over.as_str())] {
        let full = format!("{cred_prefix}{pem}");
        let b = full.as_bytes();
        // Test every split offset inside `"-----BEGIN"` (1..=10 bytes)
        for partial_len in 1..="-----BEGIN".len() {
            let cut = cred_prefix.len() + partial_len;
            let mut v = test_vault();
            let mut s = StreamScanner::new();
            let mut out = s
                .push_bytes(&b[..cut], engine, &policy, &mut |k, d| v.put(k, d, 1))
                .expect("push partial hdr 1");
            assert!(
                !out.contains("HHHH") && !out.contains("MIIE_CONSUMED_HDR_BODY"),
                "LEAK mid-stream (partial_len={partial_len}): `{out}`"
            );
            out.push_str(
                &s.push_bytes(&b[cut..], engine, &policy, &mut |k, d| v.put(k, d, 1))
                    .expect("push partial hdr 2"),
            );
            out.push_str(
                &s.flush(engine, &policy, &mut |k, d| v.put(k, d, 1))
                    .expect("flush partial hdr"),
            );
            assert!(
                !out.contains("HHHH") && !out.contains("MIIE_CONSUMED_HDR_BODY"),
                "CONSUMED PARTIAL PEM HEADER LEAK (lead={lead:?}, partial_len={partial_len}): `{out}`"
            );
            let inner = out
                .strip_prefix(lead)
                .unwrap_or_else(|| panic!("missing lead `{lead}`: `{out}`"))
                .strip_suffix(" after_small")
                .unwrap_or_else(|| panic!("missing tail (partial_len={partial_len}): `{out}`"));
            let pem_idx = inner
                .find("{{ref:pem_")
                .unwrap_or_else(|| panic!("missing pem handle (partial_len={partial_len}): `{inner}`"));
            assert_eq!(
                broxy_vault::RefHandle::parse(&inner[..pem_idx]).expect("sec handle").kind(),
                broxy_vault::RefKind::Secret
            );
            assert_eq!(
                broxy_vault::RefHandle::parse(&inner[pem_idx..]).expect("pem handle").kind(),
                broxy_vault::RefKind::Pem
            );
        }

        // Also test 3-chunk double split inside `"-----BEGIN "` (`-----BEG` | `IN` | ` PRIVATE KEY-----`)
        let cut1 = cred_prefix.len() + "-----BEG".len();
        let cut2 = cred_prefix.len() + "-----BEGIN".len();
        let mut v3 = test_vault();
        let mut s3 = StreamScanner::new();
        let mut out3 = String::new();
        for chunk in [&b[..cut1], &b[cut1..cut2], &b[cut2..]] {
            out3.push_str(
                &s3.push_bytes(chunk, engine, &policy, &mut |k, d| v3.put(k, d, 1))
                    .expect("push 3-chunk"),
            );
        }
        out3.push_str(
            &s3.flush(engine, &policy, &mut |k, d| v3.put(k, d, 1))
                .expect("flush 3-chunk"),
        );
        assert!(!out3.contains("HHHH") && !out3.contains("MIIE_CONSUMED_HDR_BODY"));
        assert!(out3.contains("{{ref:pem_") && out3.ends_with(" after_small"));
    }

    // Trigger consumed inside `kv_secret_re` (`password=<4092 Hs>.Bearer` | ` aaaaaaaaaaaaaaaa ok`,
    // and `password=<4092 Hs>.password= ` | `mysecret123 ok`)
    for (suffix, secret_val, split_rel) in [
        (".Bearer aaaaaaaaaaaaaaaa ok", "aaaaaaaaaaaaaaaa", ".Bearer".len()),
        (".password= mysecret123 ok", "mysecret123", ".password= ".len()),
        (".password= mysecret123 ok", "mysecret123", ".password= mysecret123 ok".len()),
    ] {
        let full = format!("{kv_over}{suffix}");
        let cut = kv_over.len() + split_rel;
        let b = full.as_bytes();
        let mut vt = test_vault();
        let mut st = StreamScanner::new();
        let mut out_t = String::new();
        for chunk in [&b[..cut], &b[cut..]] {
            if chunk.is_empty() {
                continue;
            }
            out_t.push_str(
                &st.push_bytes(chunk, engine, &policy, &mut |k, d| vt.put(k, d, 1))
                    .expect("push kv trigger"),
            );
        }
        out_t.push_str(
            &st.flush(engine, &policy, &mut |k, d| vt.put(k, d, 1))
                .expect("flush kv trigger"),
        );
        assert!(
            !out_t.contains("HHHH") && !out_t.contains(secret_val),
            "CONSUMED KV TRIGGER LEAK ({suffix}, cut={cut}): `{out_t}`"
        );
        assert!(out_t.ends_with(" ok"), "tail lost ({suffix}): `{out_t}`");
    }
}

#[test]
fn embedded_reference_handle_never_cancels_enclosing_secret_or_pem_redaction() {
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let env_ref = "{{ref:env_1234}}";

    let cases: [(&str, &[&str], bool); 11] = [
        (
            "-----BEGIN PRIVATE KEY-----\nMIIE_PART1_SECRET\n{{ref:env_1234}}\nMIIE_PART2_SECRET\n-----END PRIVATE KEY----- after",
            &["MIIE_PART1_SECRET", "MIIE_PART2_SECRET"],
            true,
        ),
        (
            "password=SECRET_LEFT{{ref:env_1234}}SECRET_RIGHT ok",
            &["SECRET_LEFT", "SECRET_RIGHT"],
            true,
        ),
        (
            "password={{notref{{ref:env_1234}}SECRET_RIGHT ok",
            &["notref", "SECRET_RIGHT"],
            true,
        ),
        (
            "password=SECRET_LEFT{{ref:env_1234}}{{SECRET_RIGHT ok",
            &["SECRET_LEFT", "SECRET_RIGHT"],
            true,
        ),
        (
            "password={{ref:env_1234}}{{SECRET_RIGHT ok",
            &["SECRET_RIGHT"],
            true,
        ),
        (
            "password={{notref{{ref:env_1234}}{{SECRET_RIGHT{{ref:sha_1234}}TAIL{PART ok",
            &["notref", "SECRET_RIGHT", "TAIL", "PART"],
            true,
        ),
        (
            "password={{ref:env_1234}}SECRET_RIGHT ok",
            &["SECRET_RIGHT"],
            true,
        ),
        (
            "password=SECRET_LEFT{{ref:env_1234}} ok",
            &["SECRET_LEFT"],
            true,
        ),
        (
            "Authorization: Bearer LEFT_BEARER_TOK{{ref:env_1234}}RIGHT_BEARER_TOK ok",
            &["LEFT_BEARER_TOK", "RIGHT_BEARER_TOK"],
            true,
        ),
        (
            "postgres://admin:DB_PASS_ONE{{ref:env_1234}}DB_PASS_TWO@db.example/prod ok",
            &["DB_PASS_ONE", "DB_PASS_TWO"],
            true,
        ),
        // Already-redacted password handle must remain 100% idempotent!
        ("password={{ref:sec_abcd}} ok", &[], false),
    ];

    for (input, forbidden, expect_env_ref) in cases {
        let mut vw = test_vault();
        let whole = redact_text(engine, &policy, &mut vw, input, 1).expect("whole embedded handle");
        for needle in forbidden {
            assert!(
                !whole.contains(needle),
                "EMBEDDED HANDLE CANCELLED REDACTION (whole) `{needle}` in `{whole}`"
            );
        }
        if expect_env_ref {
            assert!(whole.contains(env_ref), "protected handle lost (whole): `{whole}`");
        } else {
            assert_eq!(whole, input, "already-redacted handle must be idempotent");
        }

        // Also verify streaming (11-byte chunks splitting handle and enclosing secret)
        let mut vs = test_vault();
        let mut ss = StreamScanner::new();
        let mut streamed = String::new();
        for chunk in input.as_bytes().chunks(11) {
            streamed.push_str(
                &ss.push_bytes(chunk, engine, &policy, &mut |k, d| vs.put(k, d, 1))
                    .expect("push embedded"),
            );
        }
        streamed.push_str(
            &ss.flush(engine, &policy, &mut |k, d| vs.put(k, d, 1))
                .expect("flush embedded"),
        );
        for needle in forbidden {
            assert!(
                !streamed.contains(needle),
                "EMBEDDED HANDLE CANCELLED REDACTION (stream) `{needle}` in `{streamed}`"
            );
        }
        if expect_env_ref {
            assert!(streamed.contains(env_ref), "protected handle lost (stream): `{streamed}`");
        } else {
            assert_eq!(streamed, input, "already-redacted handle must be idempotent in stream");
        }
    }

    // Oversized >4 KiB KV password with embedded handle + trailing secret (single-chunk and split
    // right after handle) AND combined with split partial PEM header!
    let over_kv_handle = format!(
        "password={}{env_ref}AFTER_HANDLE_SECRET ok",
        "K".repeat(4_092)
    );
    let b_okh = over_kv_handle.as_bytes();
    for split in [9 + 4_092 + env_ref.len(), b_okh.len()] {
        let mut v = test_vault();
        let mut s = StreamScanner::new();
        let mut out = String::new();
        for chunk in [&b_okh[..split], &b_okh[split..]] {
            if chunk.is_empty() {
                continue;
            }
            out.push_str(
                &s.push_bytes(chunk, engine, &policy, &mut |k, d| v.put(k, d, 1))
                    .expect("push over kv handle"),
            );
        }
        out.push_str(
            &s.flush(engine, &policy, &mut |k, d| v.put(k, d, 1))
                .expect("flush over kv handle"),
        );
        assert!(
            !out.contains("KKKK") && !out.contains("AFTER_HANDLE_SECRET"),
            "OVER-4K EMBEDDED HANDLE LEAK (split={split}): `{out}`"
        );
        assert!(out.contains(env_ref), "embedded handle lost (split={split}): `{out}`");
        assert!(out.ends_with(" ok"), "tail lost (split={split}): `{out}`");
    }

    let combo = format!(
        "password={}{env_ref}-----BEGIN PRIVATE KEY-----\nMIIE_COMBO_BODY\n-----END PRIVATE KEY----- ok",
        "K".repeat(4_092)
    );
    let combo_cut = 9 + 4_092 + env_ref.len() + "-----BEG".len();
    let bc = combo.as_bytes();
    let mut vc = test_vault();
    let mut sc = StreamScanner::new();
    let mut out_c = sc
        .push_bytes(&bc[..combo_cut], engine, &policy, &mut |k, d| vc.put(k, d, 1))
        .expect("push combo 1");
    out_c.push_str(
        &sc.push_bytes(&bc[combo_cut..], engine, &policy, &mut |k, d| vc.put(k, d, 1))
            .expect("push combo 2"),
    );
    out_c.push_str(
        &sc.flush(engine, &policy, &mut |k, d| vc.put(k, d, 1))
            .expect("flush combo"),
    );
    assert!(
        !out_c.contains("KKKK") && !out_c.contains("MIIE_COMBO_BODY"),
        "COMBO LEAK: `{out_c}`"
    );
    assert!(out_c.contains(env_ref) && out_c.contains("{{ref:pem_") && out_c.ends_with(" ok"));
}

#[test]
fn normal_streaming_cut_preserves_credential_suffix_after_long_embedded_handle() {
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let long_handle = "{{ref:sha_1234|len=64|a1b2..8f90}}"; // 34 bytes > 16 B lookback
    let long_tail = "ordinary_tail_word ".repeat(20); // > 380 B > SAFE_TAIL_BYTES

    let cases = [
        (
            format!("password=SECRET_LEFT{long_handle}SECRET_RIGHT {long_tail}end"),
            "SECRET_LEFT",
            "SECRET_RIGHT",
        ),
        (
            format!("Authorization: Bearer LEFT_TOK{long_handle}RIGHT_TOK {long_tail}end"),
            "LEFT_TOK",
            "RIGHT_TOK",
        ),
    ];

    for (input, left_sec, right_sec) in cases {
        let mut vw = test_vault();
        let whole = redact_text(engine, &policy, &mut vw, &input, 1).expect("whole");
        assert!(!whole.contains(left_sec) && !whole.contains(right_sec), "whole leak: {whole}");
        assert!(whole.contains(long_handle), "handle lost in whole: {whole}");

        // Single-chunk stream (forces `find_safe_cut` with `target` near the end of `long_handle`)
        // AND chunked streams splitting right after `long_handle` and every 17 bytes.
        let handle_end = input.find(long_handle).expect("handle") + long_handle.len();
        let b = input.as_bytes();
        let schedules: [Vec<&[u8]>; 3] = [
            vec![b],
            vec![&b[..handle_end], &b[handle_end..]],
            b.chunks(17).collect(),
        ];
        for (sched_idx, chunks) in schedules.into_iter().enumerate() {
            let mut vs = test_vault();
            let mut ss = StreamScanner::new();
            let mut streamed = String::new();
            for chunk in chunks {
                let emitted = ss
                    .push_bytes(chunk, engine, &policy, &mut |k, d| vs.put(k, d, 1))
                    .expect("push");
                assert!(
                    !emitted.contains(left_sec) && !emitted.contains(right_sec),
                    "MID-STREAM SUFFIX LEAK (sched={sched_idx}): `{emitted}`"
                );
                streamed.push_str(&emitted);
            }
            streamed.push_str(
                &ss.flush(engine, &policy, &mut |k, d| vs.put(k, d, 1))
                    .expect("flush"),
            );
            assert_eq!(
                streamed, whole,
                "streaming diverged from whole scan (sched={sched_idx})"
            );
        }
    }

    // Chain of 8 handles (> SAFE_TAIL_BYTES) after `password=abc` followed in Chunk 2 by a
    // low-entropy suffix `SECRET_AFTER_HANDLES ok`: `}}` must NEVER act as a hard separator.
    let chain = long_handle.repeat(8); // 272 B > 256 B
    let chunk1 = format!("password=abc{chain}");
    let chunk2 = "SECRET_AFTER_HANDLES ok";
    let full_chain = format!("{chunk1}{chunk2}");
    let mut vw = test_vault();
    let whole_chain = redact_text(engine, &policy, &mut vw, &full_chain, 1).expect("whole chain");
    let mut vs = test_vault();
    let mut ss = StreamScanner::new();
    let mut out_chain = ss
        .push_bytes(chunk1.as_bytes(), engine, &policy, &mut |k, d| vs.put(k, d, 1))
        .expect("push chain 1");
    out_chain.push_str(
        &ss.push_bytes(chunk2.as_bytes(), engine, &policy, &mut |k, d| vs.put(k, d, 1))
            .expect("push chain 2"),
    );
    out_chain.push_str(
        &ss.flush(engine, &policy, &mut |k, d| vs.put(k, d, 1))
            .expect("flush chain"),
    );
    assert!(
        !out_chain.contains("SECRET_AFTER_HANDLES"),
        "CHAIN SUFFIX LEAK: `{out_chain}`"
    );
    assert_eq!(out_chain, whole_chain);
}

#[test]
fn embedded_handle_arriving_during_oversized_token_drain_never_exposes_rest_of_value() {
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let chunk1 = format!("password={}", "M".repeat(4_200));

    // (a) Whole embedded handle arriving in Chunk 2 while already in `DrainingOversizedToken`
    // (b) Long handle split across Chunk 2 and Chunk 3 while draining
    // (c) Completed handle + non-delimited tail in Chunk 2, then delimiter in Chunk 3
    let schedules: [(&str, Vec<&str>, &str); 4] = [
        (
            "whole-handle-during-drain",
            vec![chunk1.as_str(), "MORE_SECRET{{ref:env_1234}}TRAILING_SECRET ok"],
            " ok",
        ),
        (
            "split-long-handle-during-drain",
            vec![
                chunk1.as_str(),
                "MORE_SECRET{{ref:sha_1234|len=64|a1b2",
                "..8f90}}TRAILING_SECRET ok",
            ],
            " ok",
        ),
        (
            "completed-handle-then-more-drain",
            vec![
                chunk1.as_str(),
                "MORE_SECRET{{ref:sha_1234|len=64|a1b2..8f90}}STILL_SECRET",
                "TRAILING_SECRET ok",
            ],
            " ok",
        ),
        (
            "json-object-close-after-handle",
            vec![chunk1.as_str(), "MORE_SECRET{{ref:env_1234}}} trailing"],
            "} trailing",
        ),
    ];

    for (label, chunks, expected_suffix) in schedules {
        let mut v = test_vault();
        let mut s = StreamScanner::new();
        let mut out = String::new();
        for chunk in chunks {
            let emitted = s
                .push_bytes(chunk.as_bytes(), engine, &policy, &mut |k, d| v.put(k, d, 1))
                .expect("push drain handle");
            assert!(
                !emitted.contains("MMMM")
                    && !emitted.contains("MORE_SECRET")
                    && !emitted.contains("STILL_SECRET")
                    && !emitted.contains("TRAILING_SECRET"),
                "DRAIN HANDLE MID-STREAM LEAK ({label}): `{emitted}`"
            );
            out.push_str(&emitted);
        }
        out.push_str(
            &s.flush(engine, &policy, &mut |k, d| v.put(k, d, 1))
                .expect("flush drain handle"),
        );
        assert!(
            !out.contains("MMMM")
                && !out.contains("MORE_SECRET")
                && !out.contains("STILL_SECRET")
                && !out.contains("TRAILING_SECRET"),
            "DRAIN HANDLE FINAL LEAK ({label}): `{out}`"
        );
        assert!(out.starts_with("password={{ref:sec_"), "missing prefix ({label}): `{out}`");
        assert!(
            out.ends_with(expected_suffix),
            "missing exact suffix `{expected_suffix}` ({label}): `{out}`"
        );
    }

    // Exhaustively check EVERY single byte split inside BOTH a short and a long handle while
    // already draining — explicitly including the split right between the two closing braces `}` | `}`!
    for handle in ["{{ref:env_1234}}", "{{ref:sha_1234|len=64|a1b2..8f90}}"] {
        let tail_payload = format!("MORE_SECRET{handle}TRAILING_SECRET ok");
        let h_start = "MORE_SECRET".len();
        for offset in 0..=handle.len() {
            let cut = h_start + offset;
            let (p1, p2) = tail_payload.split_at(cut);
            let mut v = test_vault();
            let mut s = StreamScanner::new();
            let mut out = String::new();
            for chunk in [chunk1.as_str(), p1, p2] {
                if chunk.is_empty() {
                    continue;
                }
                let emitted = s
                    .push_bytes(chunk.as_bytes(), engine, &policy, &mut |k, d| v.put(k, d, 1))
                    .expect("push exhaustive handle split");
                assert!(
                    !emitted.contains("MMMM")
                        && !emitted.contains("MORE_SECRET")
                        && !emitted.contains("TRAILING_SECRET"),
                    "EXHAUSTIVE HANDLE SPLIT LEAK (handle={handle}, offset={offset}): `{emitted}`"
                );
                out.push_str(&emitted);
            }
            out.push_str(
                &s.flush(engine, &policy, &mut |k, d| v.put(k, d, 1))
                    .expect("flush exhaustive handle split"),
            );
            assert!(
                !out.contains("MMMM")
                    && !out.contains("MORE_SECRET")
                    && !out.contains("TRAILING_SECRET"),
                "EXHAUSTIVE HANDLE SPLIT FINAL LEAK (handle={handle}, offset={offset}): `{out}`"
            );
            assert!(out.starts_with("password={{ref:sec_") && out.ends_with(" ok"));
        }

        // Also test handle split right between `}` | `}` on ENTRY into `DrainingOversizedToken`!
        let entry_first = format!("{chunk1}{}", &handle[..handle.len() - 1]);
        let entry_second = "}TRAILING_SECRET ok";
        let mut ve = test_vault();
        let mut se = StreamScanner::new();
        let mut out_e = se
            .push_bytes(entry_first.as_bytes(), engine, &policy, &mut |k, d| ve.put(k, d, 1))
            .expect("push entry brace split 1");
        out_e.push_str(
            &se.push_bytes(entry_second.as_bytes(), engine, &policy, &mut |k, d| ve.put(k, d, 1))
                .expect("push entry brace split 2"),
        );
        out_e.push_str(
            &se.flush(engine, &policy, &mut |k, d| ve.put(k, d, 1))
                .expect("flush entry brace split"),
        );
        assert!(
            !out_e.contains("MMMM") && !out_e.contains("TRAILING_SECRET"),
            "ENTRY BRACE SPLIT LEAK (handle={handle}): `{out_e}`"
        );
        assert!(out_e.starts_with("password={{ref:sec_") && out_e.ends_with(" ok"));
    }

    // Single `}` followed by space (NOT a handle, e.g. outer JSON close) still terminates cleanly!
    let mut vj = test_vault();
    let mut sj = StreamScanner::new();
    let mut out_j = sj
        .push_bytes(chunk1.as_bytes(), engine, &policy, &mut |k, d| vj.put(k, d, 1))
        .expect("push json close 1");
    out_j.push_str(
        &sj.push_bytes(b"MORE_SECRET{{ref:env_1234}", engine, &policy, &mut |k, d| vj.put(k, d, 1))
            .expect("push json close 2"),
    );
    out_j.push_str(
        &sj.push_bytes(b" ok", engine, &policy, &mut |k, d| vj.put(k, d, 1))
            .expect("push json close 3"),
    );
    out_j.push_str(
        &sj.flush(engine, &policy, &mut |k, d| vj.put(k, d, 1))
            .expect("flush json close"),
    );
    assert!(!out_j.contains("MMMM") && !out_j.contains("MORE_SECRET"));
    assert!(out_j.ends_with("} ok"), "single brace close lost: `{out_j}`");
}

#[test]
fn unfinished_oversized_database_uri_and_jwt_never_disclose_before_terminator() {
    let engine = shared_engine();
    let policy = ScanPolicy::default();

    type UriCase<'a> = (&'a str, Vec<String>, Vec<&'a str>, &'a str, &'a str);
    let uri_cases: Vec<UriCase<'_>> = vec![
        (
            "postgres-over-4k-password-before-at",
            vec![
                format!("postgres://admin:{}", "a".repeat(4_200)),
                "@db.example.com/prod ok".to_string(),
            ],
            vec!["admin", "aaaa", "db.example.com"],
            "",
            " ok",
        ),
        (
            "postgres-over-4k-with-prefix-and-semicolon-comma-brace-in-password",
            vec![
                format!("connect to postgres://admin:{}", "a".repeat(4_200)),
                ";STILL_DB_PASS,MORE}PASS@db.example.com/prod ok".to_string(),
            ],
            vec!["admin", "aaaa", "STILL_DB_PASS", "MORE}PASS", "db.example.com"],
            "connect to ",
            " ok",
        ),
        (
            "postgres-short-password-with-comma-semicolon-brace-before-at",
            vec![
                format!("postgres://admin:foo,bar;baz}}{}", "a".repeat(300)),
                "@db.example.com/prod ok".to_string(),
            ],
            vec!["admin", "foo,bar", "aaaa", "db.example.com"],
            "",
            " ok",
        ),
        (
            "mongodb-srv-over-4k-username-before-colon",
            vec![
                format!("mongodb+srv://{}", "u".repeat(4_200)),
                ":super_secret_pw@cluster.example.net/app ok".to_string(),
            ],
            vec!["uuuu", "super_secret_pw", "cluster.example.net"],
            "",
            " ok",
        ),
        (
            "postgres-over-4k-ending-exactly-at-at-sign",
            vec![
                format!("postgres://admin:{}@", "a".repeat(4_090)),
                "db.example.com/prod ok".to_string(),
            ],
            vec!["admin", "aaaa", "db.example.com"],
            "",
            " ok",
        ),
        (
            "oversized-jwt-payload-over-4k-before-signature",
            vec![
                format!("eyJhbGciOiJIUzI1NiJ9.eyJ{}", "b".repeat(4_200)),
                ".SIGNATURE12345678 ok".to_string(),
            ],
            vec!["eyJhbGciOiJIUzI1NiJ9", "bbbb", "SIGNATURE12345678"],
            "",
            " ok",
        ),
        (
            "oversized-sendgrid-over-4k-before-second-segment",
            vec![
                format!("SG.{}", "c".repeat(4_200)),
                ".SECOND_SEG_12345678 ok".to_string(),
            ],
            vec!["cccc", "SECOND_SEG_12345678"],
            "",
            " ok",
        ),
    ];

    for (label, chunks, forbidden, expected_prefix, expected_suffix) in uri_cases {
        let mut v = test_vault();
        let mut s = StreamScanner::new();
        let mut out = String::new();
        for chunk in &chunks {
            let emitted = s
                .push_bytes(chunk.as_bytes(), engine, &policy, &mut |k, d| v.put(k, d, 1))
                .expect("push uri");
            for needle in &forbidden {
                assert!(
                    !emitted.contains(needle),
                    "UNFINISHED CREDENTIAL LEAK mid-stream ({label}, needle={needle:?}): `{emitted}`"
                );
            }
            out.push_str(&emitted);
        }
        out.push_str(
            &s.flush(engine, &policy, &mut |k, d| v.put(k, d, 1))
                .expect("flush uri"),
        );
        for needle in &forbidden {
            assert!(
                !out.contains(needle),
                "UNFINISHED CREDENTIAL LEAK final ({label}, needle={needle:?}): `{out}`"
            );
        }
        assert!(
            out.starts_with(expected_prefix),
            "missing prefix `{expected_prefix}` ({label}): `{out}`"
        );
        assert!(
            out.ends_with(expected_suffix),
            "missing suffix `{expected_suffix}` ({label}): `{out}`"
        );
        assert!(
            out.contains("{{ref:sec_") || out.contains("{{ref:jwt_"),
            "missing redacted handle ({label}): `{out}`"
        );
    }

    // Combined: oversized DB URI followed directly by a split PEM header (`-----BEG` | `IN PRIVATE KEY-----`)
    let uri_pem_1 = format!("postgres://admin:{}-----BEG", "a".repeat(4_200));
    let uri_pem_2 = "IN PRIVATE KEY-----\nMIIE_URI_PEM_SECRET\n-----END PRIVATE KEY----- ok";
    let mut vp = test_vault();
    let mut sp = StreamScanner::new();
    let mut out_up = sp
        .push_bytes(uri_pem_1.as_bytes(), engine, &policy, &mut |k, d| vp.put(k, d, 1))
        .expect("push uri+pem 1");
    assert!(!out_up.contains("aaaa") && !out_up.contains("admin"));
    out_up.push_str(
        &sp.push_bytes(uri_pem_2.as_bytes(), engine, &policy, &mut |k, d| vp.put(k, d, 1))
            .expect("push uri+pem 2"),
    );
    out_up.push_str(
        &sp.flush(engine, &policy, &mut |k, d| vp.put(k, d, 1))
            .expect("flush uri+pem"),
    );
    assert!(
        !out_up.contains("aaaa")
            && !out_up.contains("admin")
            && !out_up.contains("MIIE_URI_PEM_SECRET"),
        "URI+PEM LEAK: `{out_up}`"
    );
    assert!(out_up.contains("{{ref:sec_") && out_up.contains("{{ref:pem_") && out_up.ends_with(" ok"));

    // Benign non-credential DB URI (no `user:pass@`, has `/db`) must NOT be falsely redacted!
    for benign in [
        "postgres://db.example.com/mydb ok",
        "redis://localhost:6379/0 ok",
        "redis://:@localhost:6379/0 ok",
        "redis://user@localhost:6379/0 ok",
        "redis://localhost:6379/foo@bar ok",
    ] {
        let mut vw = test_vault();
        let whole_b = redact_text(engine, &policy, &mut vw, benign, 1).expect("whole benign uri");
        assert_eq!(whole_b, benign, "false positive in whole scan for `{benign}`");

        let mut vb = test_vault();
        let mut sb = StreamScanner::new();
        let mut out_b = sb
            .push_bytes(benign.as_bytes(), engine, &policy, &mut |k, d| vb.put(k, d, 1))
            .expect("push benign uri");
        out_b.push_str(
            &sb.flush(engine, &policy, &mut |k, d| vb.put(k, d, 1))
                .expect("flush benign uri"),
        );
        assert_eq!(out_b, benign, "false positive in stream scan for `{benign}`");
    }

    // Overlapping inner detector matches (structured `sk-proj-`, KV `password=`, Clean SHA-256,
    // and Clean private IP) inside an unfinished >4 KiB DB password MUST NOT cause early emission
    // of the preceding URI bytes before `@host` arrives! Verify each fixture actually produces its
    // intended inner `RefKind` before asserting per-push suppression.
    let sha = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let overlap_uri_cases: [(&str, String, &str, broxy_vault::RefKind); 4] = [
        (
            "inner-sk-proj-in-db-password",
            format!(
                "postgres://admin:{}-sk-proj-12345678901234567890-{}",
                "a".repeat(3_900),
                "z".repeat(250)
            ),
            "sk-proj-",
            broxy_vault::RefKind::Secret,
        ),
        (
            "inner-kv-password-in-db-password",
            format!(
                "postgres://admin:{}-password=innersecret123-{}",
                "a".repeat(3_900),
                "z".repeat(250)
            ),
            "innersecret123",
            broxy_vault::RefKind::Secret,
        ),
        (
            "inner-clean-sha256-in-db-password",
            format!("postgres://admin:{}-{sha}-{}", "a".repeat(3_900), "z".repeat(250)),
            sha,
            broxy_vault::RefKind::Sha256,
        ),
        (
            "inner-clean-ip-in-db-password",
            format!("postgres://admin:{}-10.20.30.40-{}", "a".repeat(3_900), "z".repeat(250)),
            "10.20.30.40",
            broxy_vault::RefKind::Env,
        ),
    ];

    for (label, chunk1, inner_needle, expected_inner_kind) in overlap_uri_cases {
        let pre_spans = engine.find_spans(&chunk1, &policy);
        assert!(
            pre_spans.iter().any(|s| s.kind == expected_inner_kind),
            "fixture `{label}` did not produce expected inner {expected_inner_kind:?}: {pre_spans:?}"
        );
        let mut vo = test_vault();
        let mut so = StreamScanner::new();
        let mut out_o = String::new();
        for chunk in [chunk1.as_str(), "@db.example.com/prod ok"] {
            let emitted = so
                .push_bytes(chunk.as_bytes(), engine, &policy, &mut |k, d| vo.put(k, d, 1))
                .expect("push overlap uri");
            assert!(
                !emitted.contains("postgres://")
                    && !emitted.contains("admin")
                    && !emitted.contains("aaaa")
                    && !emitted.contains("zzzz")
                    && !emitted.contains(inner_needle)
                    && !emitted.contains("db.example.com"),
                "OVERLAP URI MID-STREAM LEAK ({label}): `{emitted}`"
            );
            out_o.push_str(&emitted);
        }
        out_o.push_str(
            &so.flush(engine, &policy, &mut |k, d| vo.put(k, d, 1))
                .expect("flush overlap uri"),
        );
        assert!(
            !out_o.contains("postgres://")
                && !out_o.contains("admin")
                && !out_o.contains("aaaa")
                && !out_o.contains("zzzz")
                && !out_o.contains(inner_needle)
                && !out_o.contains("db.example.com"),
            "OVERLAP URI FINAL LEAK ({label}): `{out_o}`"
        );
        assert!(out_o.starts_with("{{ref:sec_") && out_o.ends_with(" ok"), "bad ({label}): `{out_o}`");
    }

    // Password-only, mixed-case scheme, and apostrophe-bearing Redis/Rediss/Postgres/AMQPS URIs
    // MUST be redacted across whole-string, 1-byte/13-byte streaming, and oversized >4 KiB streaming!
    for (uri_case, forbidden_pw, expected_prefix, expected_suffix) in [
        ("redis://:my_low_entropy_pass@cache.example:6379/0 ok", "my_low_entropy_pass", "", " ok"),
        ("REDIS://:my_low_entropy_pass@cache.example:6379/0 ok", "my_low_entropy_pass", "", " ok"),
        ("ReDiSs://:pa'ss'word@cache.example:6380/1 ok", "pa'ss'word", "", " ok"),
        ("redis://:pa'ss'word@cache.example:6379/0 ok", "pa'ss'word", "", " ok"),
        ("Postgres://Admin:pa'ss@db.example/app ok", "pa'ss", "", " ok"),
        ("AMQPS://:my_low_entropy_pass@mq.example/vhost ok", "my_low_entropy_pass", "", " ok"),
        ("'redis://:my_low_entropy_pass@cache.example:6379/0' ok", "my_low_entropy_pass", "'", "' ok"),
    ] {
        let mut vw = test_vault();
        let whole_r = redact_text(engine, &policy, &mut vw, uri_case, 1).expect("whole empty-user uri");
        assert!(
            !whole_r.contains(forbidden_pw)
                && whole_r.starts_with(expected_prefix)
                && whole_r.contains("{{ref:sec_")
                && whole_r.ends_with(expected_suffix),
            "URI WHOLE LEAK (`{uri_case}`): `{whole_r}`"
        );

        for chunk_size in [1usize, 13, uri_case.len()] {
            let mut vs = test_vault();
            let mut ss = StreamScanner::new();
            let mut out_r = String::new();
            for chunk in uri_case.as_bytes().chunks(chunk_size) {
                let emitted = ss
                    .push_bytes(chunk, engine, &policy, &mut |k, d| vs.put(k, d, 1))
                    .expect("push empty-user uri");
                assert!(
                    !emitted.contains(forbidden_pw),
                    "URI MID-STREAM LEAK (`{uri_case}`, chunk={chunk_size}): `{emitted}`"
                );
                out_r.push_str(&emitted);
            }
            out_r.push_str(
                &ss.flush(engine, &policy, &mut |k, d| vs.put(k, d, 1))
                    .expect("flush empty-user uri"),
            );
            assert_eq!(
                out_r, whole_r,
                "URI stream vs whole mismatch (`{uri_case}`, chunk={chunk_size})"
            );
        }
    }

    // Oversized >4 KiB mixed-case Redis URI with apostrophe in password before `@`
    let redis_over_1 = format!("REDIS://:{}", "r".repeat(4_200));
    let redis_over_2 = "'still_secret_after_apostrophe@cache.example:6379/0 ok";
    let mut vr = test_vault();
    let mut sr = StreamScanner::new();
    let mut out_ro = sr
        .push_bytes(redis_over_1.as_bytes(), engine, &policy, &mut |k, d| vr.put(k, d, 1))
        .expect("push over redis 1");
    assert!(!out_ro.contains("rrrr") && !out_ro.contains("REDIS://"));
    out_ro.push_str(
        &sr.push_bytes(redis_over_2.as_bytes(), engine, &policy, &mut |k, d| vr.put(k, d, 1))
            .expect("push over redis 2"),
    );
    out_ro.push_str(
        &sr.flush(engine, &policy, &mut |k, d| vr.put(k, d, 1))
            .expect("flush over redis"),
    );
    assert!(
        !out_ro.contains("rrrr")
            && !out_ro.contains("still_secret_after_apostrophe")
            && !out_ro.contains("cache.example"),
        "OVER REDIS APOSTROPHE LEAK: `{out_ro}`"
    );
    assert!(out_ro.starts_with("{{ref:sec_") && out_ro.ends_with(" ok"));
}

#[test]
fn quoted_kv_values_with_spaces_and_json_quoted_keys_are_redacted_whole_and_streamed() {
    let engine = shared_engine();
    let policy = ScanPolicy::default();

    let cases: [(&str, &[&str], &[&str]); 7] = [
        (r#"password="red fox sleeps" ok"#, &["red fox sleeps", "red fox"], &["password=\"{{ref:sec_", "\" ok"]),
        ("password='red fox sleeps' ok", &["red fox sleeps", "red fox"], &["password='{{ref:sec_", "' ok"]),
        (
            r#"{"password":"my_low_entropy_pass","user":"alice"}"#,
            &["my_low_entropy_pass", "alice"],
            &[r#"{"password":"{{ref:sec_"#, r#"","user":"{{ref:sec_"#, r#""}"#],
        ),
        (
            r#"{"password": "red fox sleeps", "user": "alice"}"#,
            &["red fox sleeps", "alice"],
            &[r#"{"password": "{{ref:sec_"#, r#"", "user": "{{ref:sec_"#, r#""}"#],
        ),
        (
            r#"{"password": "hello \"escaped\" secret", "ok": true}"#,
            &["escaped", "secret"],
            &[r#"{"password": "{{ref:sec_"#, r#"", "ok": true}"#],
        ),
        (
            r#"{"password": "left {{ref:env_1234}} right", "ok": true}"#,
            &["left ", " right"],
            &["{{ref:env_1234}}", r#"", "ok": true}"#],
        ),
        (
            "'api_key': 'red fox sleeps' ok",
            &["red fox sleeps"],
            &["'api_key': '{{ref:sec_", "' ok"],
        ),
    ];

    for (input, forbidden, required) in cases {
        let mut vw = test_vault();
        let whole = redact_text(engine, &policy, &mut vw, input, 1).expect("whole quoted kv");
        for needle in forbidden {
            assert!(!whole.contains(needle), "QUOTED KV WHOLE LEAK `{needle}` in `{whole}`");
        }
        for req in required {
            assert!(whole.contains(req), "QUOTED KV WHOLE missing `{req}` in `{whole}`");
        }

        for chunk_size in [1usize, 9, input.len()] {
            let mut vs = test_vault();
            let mut ss = StreamScanner::new();
            let mut streamed = String::new();
            for chunk in input.as_bytes().chunks(chunk_size) {
                let emitted = ss
                    .push_bytes(chunk, engine, &policy, &mut |k, d| vs.put(k, d, 1))
                    .expect("push quoted kv");
                for needle in forbidden {
                    assert!(
                        !emitted.contains(needle),
                        "QUOTED KV MID-STREAM LEAK `{needle}` (chunk={chunk_size}): `{emitted}`"
                    );
                }
                streamed.push_str(&emitted);
            }
            streamed.push_str(
                &ss.flush(engine, &policy, &mut |k, d| vs.put(k, d, 1))
                    .expect("flush quoted kv"),
            );
            assert_eq!(streamed, whole, "quoted kv stream mismatch (chunk={chunk_size})");
        }
    }

    // Oversized >4 KiB double-quoted password with spaces AND a chunk-split `\"` escape!
    let q_chunk1 = format!("password=\"{}\\", "word ".repeat(900));
    let q_chunk2 = "\"still secret with spaces\" ok";
    let mut vq = test_vault();
    let mut sq = StreamScanner::new();
    let mut out_q = sq
        .push_bytes(q_chunk1.as_bytes(), engine, &policy, &mut |k, d| vq.put(k, d, 1))
        .expect("push over quoted 1");
    assert!(!out_q.contains("word "), "over quoted mid-stream leak: `{out_q}`");
    out_q.push_str(
        &sq.push_bytes(q_chunk2.as_bytes(), engine, &policy, &mut |k, d| vq.put(k, d, 1))
            .expect("push over quoted 2"),
    );
    out_q.push_str(
        &sq.flush(engine, &policy, &mut |k, d| vq.put(k, d, 1))
            .expect("flush over quoted"),
    );
    assert!(
        !out_q.contains("word ") && !out_q.contains("still secret") && !out_q.contains("spaces"),
        "OVER QUOTED ESCAPE LEAK: `{out_q}`"
    );
    assert!(out_q.starts_with("password=\"{{ref:sec_") && out_q.ends_with("\" ok"), "bad: `{out_q}`");

    // Quoted JSON key across carry-cap horizontal whitespace: `"password"` + 4300 spaces + `:` + 4300 spaces + `"red fox sleeps"`
    let ws = " ".repeat(4_300);
    let json_ws = format!(r#""password"{ws}:{ws}"red fox sleeps" ok"#);
    let mut vjw = test_vault();
    let whole_jw = redact_text(engine, &policy, &mut vjw, &json_ws, 1).expect("whole json ws");
    assert!(!whole_jw.contains("red fox sleeps"));
    let mut vjs = test_vault();
    let mut sjs = StreamScanner::new();
    let mut out_jw = String::new();
    for chunk in json_ws.as_bytes().chunks(512) {
        let emitted = sjs
            .push_bytes(chunk, engine, &policy, &mut |k, d| vjs.put(k, d, 1))
            .expect("push json ws");
        assert!(!emitted.contains("red fox"));
        out_jw.push_str(&emitted);
    }
    out_jw.push_str(
        &sjs.flush(engine, &policy, &mut |k, d| vjs.put(k, d, 1))
            .expect("flush json ws"),
    );
    assert_eq!(out_jw, whole_jw);

    // Benign short / empty JSON fields must NOT bleed into neighboring fields
    for benign in [
        r#"{"password": "", "other": "visible_value"}"#,
        r#"{"token": "short", "msg": "hello world"}"#,
        r#"{"password": "{{ref:sec_abcd}}", "ok": true}"#,
        "Enter your password:\nauthentication failed",
    ] {
        let mut vb = test_vault();
        let out_b = redact_text(engine, &policy, &mut vb, benign, 1).expect("benign json");
        assert_eq!(out_b, benign, "unexpected redaction on benign JSON `{benign}`");
    }

    // Valid RFC 8259 JSON whitespace (newlines/CRLF/tabs/spaces) around `:` for quoted keys
    let json_nl_cases = [
        ("{\n  \"password\"\n  :\n  \"my_low_entropy_pass\"\n}", "my_low_entropy_pass"),
        ("{\n  \"password\":\n    \"red fox sleeps\"\n}", "red fox sleeps"),
        ("{\r\n  \"api_key\"\r\n  :\r\n    \"my_low_entropy_pass\"\r\n}", "my_low_entropy_pass"),
        ("{'password'\n:\n  'red fox sleeps'}", "red fox sleeps"),
        ("{\"db-password\"\n:\n  \"my_low_entropy_pass\"}", "my_low_entropy_pass"),
    ];
    for (input, secret) in json_nl_cases {
        let mut vw = test_vault();
        let whole_nl = redact_text(engine, &policy, &mut vw, input, 1).expect("whole json nl");
        assert!(!whole_nl.contains(secret), "JSON NL WHOLE LEAK (`{input}`): `{whole_nl}`");
        assert!(whole_nl.contains("{{ref:sec_"));

        for chunk_size in [1usize, 7, input.len()] {
            let mut vs = test_vault();
            let mut ss = StreamScanner::new();
            let mut streamed = String::new();
            for chunk in input.as_bytes().chunks(chunk_size) {
                let emitted = ss
                    .push_bytes(chunk, engine, &policy, &mut |k, d| vs.put(k, d, 1))
                    .expect("push json nl");
                assert!(!emitted.contains(secret), "JSON NL MID-STREAM LEAK: `{emitted}`");
                streamed.push_str(&emitted);
            }
            streamed.push_str(
                &ss.flush(engine, &policy, &mut |k, d| vs.put(k, d, 1))
                    .expect("flush json nl"),
            );
            assert_eq!(streamed, whole_nl, "json nl stream mismatch (chunk={chunk_size})");
        }
    }

    // Carry-cap (>4 KiB) JSON whitespace WITH newlines before AND after `:` on quoted key
    let nl_ws_1 = "\n  ".repeat(1_500); // 4,500 B
    let nl_ws_2 = "\r\n\t ".repeat(1_200); // 4,800 B
    let json_nl_over = format!("{{\"password\"{nl_ws_1}:{nl_ws_2}\"my_low_entropy_pass\"}}");
    let mut vnw = test_vault();
    let whole_nlo = redact_text(engine, &policy, &mut vnw, &json_nl_over, 1).expect("whole nl over");
    assert!(!whole_nlo.contains("my_low_entropy_pass"));
    let mut vns = test_vault();
    let mut sns = StreamScanner::new();
    let mut out_nlo = String::new();
    for chunk in json_nl_over.as_bytes().chunks(512) {
        let emitted = sns
            .push_bytes(chunk, engine, &policy, &mut |k, d| vns.put(k, d, 1))
            .expect("push nl over");
        assert!(!emitted.contains("my_low_entropy_pass"));
        out_nlo.push_str(&emitted);
    }
    out_nlo.push_str(
        &sns.flush(engine, &policy, &mut |k, d| vns.put(k, d, 1))
            .expect("flush nl over"),
    );
    assert_eq!(out_nlo, whole_nlo);

    // Enclosing quoted KV value MUST retain quote state across an unfinished >4 KiB inner URI/JWT!
    let quoted_inner_cases: [(&str, String, &str, &str, &str); 3] = [
        (
            "double-quoted-enclosing-unfinished-db-uri",
            format!("password=\"prefix postgres://admin:{}", "a".repeat(4_100)),
            "@db.example/prod trailing secret with spaces\" ok",
            "password=\"{{ref:sec_",
            "\" ok",
        ),
        (
            "single-quoted-enclosing-unfinished-db-uri",
            format!("password='prefix postgres://admin:{}", "a".repeat(4_100)),
            "@db.example/prod trailing secret with spaces' ok",
            "password='{{ref:sec_",
            "' ok",
        ),
        (
            "double-quoted-enclosing-unfinished-jwt",
            format!("password=\"prefix eyJhbGciOiJIUzI1NiJ9.eyJ{}", "b".repeat(4_100)),
            ".SIGNATURE12345678 trailing secret with spaces\" ok",
            "password=\"{{ref:sec_",
            "\" ok",
        ),
    ];
    for (label, c1, c2, exp_prefix, exp_suffix) in quoted_inner_cases {
        let mut vqi = test_vault();
        let mut sqi = StreamScanner::new();
        let mut out_qi = String::new();
        for chunk in [c1.as_str(), c2] {
            let emitted = sqi
                .push_bytes(chunk.as_bytes(), engine, &policy, &mut |k, d| vqi.put(k, d, 1))
                .expect("push quoted inner");
            assert!(
                !emitted.contains("aaaa")
                    && !emitted.contains("bbbb")
                    && !emitted.contains("trailing secret")
                    && !emitted.contains("with spaces")
                    && !emitted.contains("db.example")
                    && !emitted.contains("SIGNATURE12345678"),
                "QUOTED INNER MID-STREAM LEAK ({label}): `{emitted}`"
            );
            out_qi.push_str(&emitted);
        }
        out_qi.push_str(
            &sqi.flush(engine, &policy, &mut |k, d| vqi.put(k, d, 1))
                .expect("flush quoted inner"),
        );
        assert!(
            !out_qi.contains("aaaa")
                && !out_qi.contains("bbbb")
                && !out_qi.contains("trailing secret")
                && !out_qi.contains("with spaces"),
            "QUOTED INNER FINAL LEAK ({label}): `{out_qi}`"
        );
        assert!(
            out_qi.starts_with(exp_prefix) && out_qi.ends_with(exp_suffix),
            "bad ({label}): `{out_qi}`"
        );
    }

    // Tentative PEM header inside a quoted password (both `< 8`-byte prefix and `>= 8`-byte prefix,
    // plus >300 B preceding prose and >4 KiB quoted password) MUST NOT discard password context!
    let prose_300 = "ordinary_prose_word ".repeat(18);
    let tentative_cases: [(&str, String, &str, Vec<&str>); 4] = [
        (
            "short-prefix-tentative-pem-inside-quoted-pw",
            "password=\"abc-----BEGIN ".to_string(),
            "FOO----- still secret password\" ok",
            vec!["abc", "FOO", "still secret"],
        ),
        (
            "long-prefix-tentative-pem-inside-quoted-pw",
            "password=\"abcdefgh-----BEGIN ".to_string(),
            "CERTIFICATE----- still secret password\" ok",
            vec!["abcdefgh", "CERTIFICATE", "still secret"],
        ),
        (
            "prose-plus-short-prefix-tentative-pem",
            format!("{prose_300}password=\"abc-----BEGIN "),
            "FOO----- still secret password\" ok",
            vec!["abc", "FOO", "still secret"],
        ),
        (
            "over-4k-quoted-pw-tentative-non-private-pem",
            format!("password=\"{}-----BEGIN RSA PRIVATE", "word ".repeat(900)),
            " FOO----- still secret tail\" ok",
            vec!["word ", "FOO", "still secret tail"],
        ),
    ];
    for (label, c1, c2, forbidden) in tentative_cases {
        let mut vt = test_vault();
        let mut st = StreamScanner::new();
        let mut out_t = String::new();
        for chunk in [c1.as_str(), c2] {
            let emitted = st
                .push_bytes(chunk.as_bytes(), engine, &policy, &mut |k, d| vt.put(k, d, 1))
                .expect("push tentative pem");
            for needle in &forbidden {
                assert!(
                    !emitted.contains(needle),
                    "TENTATIVE PEM MID-STREAM LEAK ({label}, needle={needle:?}): `{emitted}`"
                );
            }
            out_t.push_str(&emitted);
        }
        out_t.push_str(
            &st.flush(engine, &policy, &mut |k, d| vt.put(k, d, 1))
                .expect("flush tentative pem"),
        );
        for needle in &forbidden {
            assert!(
                !out_t.contains(needle),
                "TENTATIVE PEM FINAL LEAK ({label}, needle={needle:?}): `{out_t}`"
            );
        }
        assert!(out_t.contains("password=\"{{ref:sec_") && out_t.ends_with("\" ok"), "bad ({label}): `{out_t}`");
    }

    // Short `< 8`-byte password prefix immediately before a CONFIRMED PEM (both normal and >16 KiB)
    let mut big_pem_body = String::from("-----BEGIN PRIVATE KEY-----\n");
    for i in 0..340usize {
        big_pem_body.push_str(&format!("MIIE_BIG_{i:04}_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ+/==\n"));
    }
    big_pem_body.push_str("-----END PRIVATE KEY----- ok");
    for (label, pem_body) in [
        ("normal-pem", "-----BEGIN PRIVATE KEY-----\nMIIE_SMALL\n-----END PRIVATE KEY----- ok"),
        ("oversized-16k-pem", big_pem_body.as_str()),
    ] {
        let full = format!("password=\"abc{pem_body}");
        let split1 = "password=\"abc-----BEGIN PRIVATE KEY-----\n".len();
        let b = full.as_bytes();
        let mut vp = test_vault();
        let mut sp = StreamScanner::new();
        let mut out_p = String::new();
        for chunk in [&b[..split1], &b[split1..]] {
            let emitted = sp
                .push_bytes(chunk, engine, &policy, &mut |k, d| vp.put(k, d, 1))
                .expect("push short prefix pem");
            assert!(
                !emitted.contains("abc") && !emitted.contains("MIIE_"),
                "SHORT PREFIX PEM MID-STREAM LEAK ({label}): `{emitted}`"
            );
            out_p.push_str(&emitted);
        }
        out_p.push_str(
            &sp.flush(engine, &policy, &mut |k, d| vp.put(k, d, 1))
                .expect("flush short prefix pem"),
        );
        assert!(
            !out_p.contains("abc") && !out_p.contains("MIIE_"),
            "SHORT PREFIX PEM FINAL LEAK ({label}): `{out_p}`"
        );
        assert!(
            out_p.starts_with("password=\"{{ref:sec_")
                && out_p.contains("{{ref:pem_")
                && out_p.ends_with(" ok"),
            "bad ({label}): `{out_p}`"
        );
    }
}

#[test]
fn malformed_pem_header_never_hides_following_private_key() {
    let engine = shared_engine();
    let policy = ScanPolicy::default();

    let cases = [
        (
            "-----BEGIN GARBAGE\n-----BEGIN PRIVATE KEY-----\nMIIE_HIDDEN_BY_MALFORMED\n-----END PRIVATE KEY----- after",
            "MIIE_HIDDEN_BY_MALFORMED",
        ),
        (
            "-----BEGIN -----BEGIN RSA PRIVATE KEY-----\nMIIE_ZERO_GAP_SECRET\n-----END RSA PRIVATE KEY----- after",
            "MIIE_ZERO_GAP_SECRET",
        ),
        (
            "-----BEGIN FAKE PRIVATE KEY\n-----BEGIN PRIVATE KEY-----\nMIIE_FAKE_LABEL_SECRET\n-----END PRIVATE KEY----- after",
            "MIIE_FAKE_LABEL_SECRET",
        ),
    ];

    for (input, secret_body) in cases {
        // Whole scan
        let mut vw = test_vault();
        let whole = redact_text(engine, &policy, &mut vw, input, 1).expect("whole malformed pem");
        assert!(!whole.contains(secret_body), "WHOLE PEM HIDDEN: `{whole}`");
        assert!(whole.contains("{{ref:pem_") && whole.ends_with(" after"), "bad whole: `{whole}`");

        // 1-byte streaming AND single-chunk streaming
        for chunk_size in [1usize, 13, input.len()] {
            let mut vs = test_vault();
            let mut ss = StreamScanner::new();
            let mut streamed = String::new();
            for chunk in input.as_bytes().chunks(chunk_size) {
                let emitted = ss
                    .push_bytes(chunk, engine, &policy, &mut |k, d| vs.put(k, d, 1))
                    .expect("push malformed pem");
                assert!(
                    !emitted.contains(secret_body),
                    "STREAM PEM HIDDEN mid-stream (chunk={chunk_size}): `{emitted}`"
                );
                streamed.push_str(&emitted);
            }
            streamed.push_str(
                &ss.flush(engine, &policy, &mut |k, d| vs.put(k, d, 1))
                    .expect("flush malformed pem"),
            );
            assert!(!streamed.contains(secret_body), "STREAM PEM HIDDEN: `{streamed}`");
            assert_eq!(streamed, whole, "stream vs whole mismatch (chunk={chunk_size})");
        }
    }
}

#[test]
fn carry_cap_during_horizontal_whitespace_retains_pending_auth_trigger() {
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let ws_4300 = " ".repeat(4_300);
    let tabs_4300 = "\t".repeat(4_300);

    let cases: Vec<(String, &str, bool)> = vec![
        (format!("Authorization: Bearer{ws_4300}aaaaaaaaaaaaaaaa ok"), "aaaaaaaaaaaaaaaa", true),
        (
            format!("Authorization: Ba\u{017F}ic{tabs_4300}QWxhZGRpbjpvcGVuIHNlc2FtZQ== ok"),
            "QWxhZGRpbjpvcGVuIHNlc2FtZQ==",
            true,
        ),
        (format!("password={ws_4300}testdata ok"), "testdata", true),
        (format!("password={ws_4300}\"testdata\" ok"), "testdata", true),
        (format!("password{ws_4300}={ws_4300}testdata ok"), "testdata", true),
        (
            format!("pa\u{017F}\u{017F}word{tabs_4300}:{ws_4300}testdata ok"),
            "testdata",
            true,
        ),
        (
            format!("password={ws_4300}{} ok", "A".repeat(4_500)),
            "AAAA",
            false, // oversized value compressed to one handle
        ),
    ];

    for (input, forbidden_secret, check_exact_whole) in cases {
        let mut vw = test_vault();
        let whole = redact_text(engine, &policy, &mut vw, &input, 1).expect("whole ws trigger");
        assert!(!whole.contains(forbidden_secret), "whole leaked `{forbidden_secret}`");

        // Test 512-byte chunks AND split right before the secret value (followed by 1-byte chunks
        // across the trigger->value transition, then 512-byte chunks for oversized tails).
        let sec_pos = input.rfind(forbidden_secret).expect("secret pos");
        let b = input.as_bytes();
        let one_byte_end = (sec_pos + 32).min(b.len());
        let mut one_byte_tail: Vec<&[u8]> = vec![&b[..sec_pos]];
        for idx in sec_pos..one_byte_end {
            one_byte_tail.push(&b[idx..idx + 1]);
        }
        if one_byte_end < b.len() {
            one_byte_tail.extend(b[one_byte_end..].chunks(512));
        }
        let schedules: [Vec<&[u8]>; 2] = [b.chunks(512).collect(), one_byte_tail];

        for (sched_idx, chunks) in schedules.into_iter().enumerate() {
            let mut vs = test_vault();
            let mut ss = StreamScanner::new();
            let mut streamed = String::new();
            for chunk in chunks {
                let emitted = ss
                    .push_bytes(chunk, engine, &policy, &mut |k, d| vs.put(k, d, 1))
                    .expect("push ws trigger");
                assert!(
                    !emitted.contains(forbidden_secret),
                    "WS TRIGGER LEAK mid-stream (sched={sched_idx}, secret={forbidden_secret})"
                );
                streamed.push_str(&emitted);
            }
            streamed.push_str(
                &ss.flush(engine, &policy, &mut |k, d| vs.put(k, d, 1))
                    .expect("flush ws trigger"),
            );
            assert!(
                !streamed.contains(forbidden_secret),
                "WS TRIGGER LEAK final (sched={sched_idx}, secret={forbidden_secret})"
            );
            assert!(streamed.contains("{{ref:sec_"), "missing secret handle (sched={sched_idx})");
            assert!(streamed.ends_with(" ok"), "missing tail (sched={sched_idx})");
            if check_exact_whole {
                assert_eq!(
                    streamed, whole,
                    "streaming diverged from whole (sched={sched_idx}, secret={forbidden_secret})"
                );
            }
        }
    }
}

#[test]
fn nested_recognized_credentials_inside_quoted_password_preserve_quote_state() {
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let pad = "a".repeat(4_100);
    let short_pad = "a".repeat(280);

    let cases: Vec<(&str, String, &str, &str)> = vec![
        (
            "dq-full-jwt",
            format!("password=\"eyJhbGciOiJIUzI1NiJ9.eyJ{pad}.SIG12345678"),
            " private_secret_tail\" public_ok",
            "\" public_ok",
        ),
        (
            "sq-full-jwt",
            format!("password='eyJhbGciOiJIUzI1NiJ9.eyJ{pad}.SIG12345678"),
            " private_secret_tail' public_ok",
            "' public_ok",
        ),
        (
            "dq-prefix-jwt",
            format!("password=\"prefix eyJhbGciOiJIUzI1NiJ9.eyJ{pad}.SIG12345678"),
            " private_secret_tail\" public_ok",
            "\" public_ok",
        ),
        (
            "sq-prefix-jwt",
            format!("password='prefix eyJhbGciOiJIUzI1NiJ9.eyJ{pad}.SIG12345678"),
            " private_secret_tail' public_ok",
            "' public_ok",
        ),
        (
            "dq-short-prefix-jwt",
            format!("password=\"prefix eyJhbGciOiJIUzI1NiJ9.eyJ{short_pad}.SIG12345678"),
            " private_secret_tail\" public_ok",
            "\" public_ok",
        ),
        (
            "dq-full-redis",
            format!("password=\"redis://user:pass@cache.example/{pad}"),
            " private_secret_tail\" public_ok",
            "\" public_ok",
        ),
        (
            "sq-full-redis",
            format!("password='redis://user:pass@cache.example/{pad}"),
            " private_secret_tail' public_ok",
            "' public_ok",
        ),
        (
            "dq-full-sendgrid",
            format!("password=\"SG.0123456789abcdefghij.{pad}"),
            " private_secret_tail\" public_ok",
            "\" public_ok",
        ),
        (
            "sq-full-sendgrid",
            format!("password='SG.0123456789abcdefghij.{pad}"),
            " private_secret_tail' public_ok",
            "' public_ok",
        ),
        (
            "dq-escaped-prefix-jwt",
            format!("password=\"a \\\"b\\\" eyJhbGciOiJIUzI1NiJ9.eyJ{pad}.SIG12345678"),
            " private \\\"still\\\" private_secret_tail\" public_ok",
            "\" public_ok",
        ),
        (
            "dq-jwt-trailing-backslash",
            format!("password=\"eyJhbGciOiJIUzI1NiJ9.eyJ{pad}.SIG12345678\\"),
            "\" still private_secret_tail\" public_ok",
            "\" public_ok",
        ),
        (
            "json-multiline-key-nested-jwt",
            format!("\"password\"\n:\n\"eyJhbGciOiJIUzI1NiJ9.eyJ{pad}.SIG12345678"),
            " private_secret_tail\" public_ok",
            "\" public_ok",
        ),
    ];

    for (label, c1, c2, exp_suffix) in cases {
        let full = format!("{c1}{c2}");
        let mut vw = test_vault();
        let whole = redact_text(engine, &policy, &mut vw, &full, 1).expect("whole nested kv");
        assert!(
            !whole.contains("private_secret_tail") && whole.ends_with(exp_suffix),
            "whole failed ({label}): `{whole}`"
        );

        let mut vs = test_vault();
        let mut ss = StreamScanner::new();
        let mut streamed = String::new();
        for chunk in [c1.as_str(), c2] {
            let emitted = ss
                .push_bytes(chunk.as_bytes(), engine, &policy, &mut |k, d| vs.put(k, d, 1))
                .expect("push nested kv");
            assert_no_nested_kv_leak(label, "mid-stream", &emitted);
            streamed.push_str(&emitted);
        }
        streamed.push_str(
            &ss.flush(engine, &policy, &mut |k, d| vs.put(k, d, 1))
                .expect("flush nested kv"),
        );
        assert_no_nested_kv_leak(label, "final", &streamed);
        assert!(
            streamed.ends_with(exp_suffix),
            "missing public suffix ({label}): `{streamed}`"
        );
    }
}

fn assert_no_nested_kv_leak(label: &str, stage: &str, text: &str) {
    for needle in [
        "prefix",
        "aaaa",
        "SIG12345678",
        "cache.example",
        "private_secret_tail",
        "still",
    ] {
        assert!(
            !text.contains(needle),
            "NESTED QUOTED KV LEAK ({label}, {stage}, needle={needle:?}): `{text}`"
        );
    }
}

#[test]
fn confirmed_inline_pem_inside_quoted_password_preserves_enclosing_quote_state() {
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let pw_4300 = "a".repeat(4_300);
    let pw_4100 = "a".repeat(4_100);
    let pw_3900 = "a".repeat(3_900);
    let small_body = "MIIE_SMALL_INLINE_KEY_BODY_0123456789ABCDEF+/==";
    let big_body = "MIIE_LARGE_INLINE_KEY_0123456789ABCDEF+/==".repeat(405);
    assert!(big_body.len() > 17_000);

    for (q_label, q) in [("dq", '"'), ("sq", '\'')] {
        let exp_suffix = format!("{q} public_ok");
        for (sz_label, body) in [("small", small_body), ("17k", big_body.as_str())] {
            let half = body.len() / 2;
            let schedules: [(&str, Vec<String>); 4] = [
                (
                    "4300-then-single-chunk-inline-pem",
                    vec![
                        format!("password={q}{pw_4300}"),
                        format!("-----BEGIN PRIVATE KEY-----{body}-----END PRIVATE KEY----- private_secret_tail{q} public_ok"),
                    ],
                ),
                (
                    "4300-then-split-header-body-footer-inline-pem",
                    vec![
                        format!("password={q}{pw_4300}-----BEGIN PRIVATE"),
                        format!(" KEY-----{}", &body[..half]),
                        format!("{}-----END PRIVATE", &body[half..]),
                        format!(" KEY----- private_secret_tail{q} public_ok"),
                    ],
                ),
                (
                    "4100-with-open-pem-header-then-inline-footer",
                    vec![
                        format!("password={q}{pw_4100}-----BEGIN PRIVATE KEY-----{}", &body[..half.min(100)]),
                        format!("{}-----END PRIVATE KEY----- private_secret_tail{q} public_ok", &body[half.min(100)..]),
                    ],
                ),
                (
                    "short-3b-prefix-then-inline-pem",
                    vec![
                        format!("password={q}abc-----BEGIN PRIVATE KEY-----{body}"),
                        format!("-----END PRIVATE KEY----- private_secret_tail{q} public_ok"),
                    ],
                ),
            ];
            for (sched_label, chunks) in schedules {
                let tag = format!("{q_label}-{sz_label}-{sched_label}");
                run_inline_pem_case(engine, &policy, &tag, &chunks, &exp_suffix);
            }
        }
        // Flush-path (< 4 KiB single chunk) AND two consecutive inline PEMs inside one quoted value.
        let flush_chunks = vec![format!(
            "password={q}{pw_3900}-----BEGIN PRIVATE KEY-----{small_body}-----END PRIVATE KEY----- private_secret_tail{q} public_ok"
        )];
        run_inline_pem_case(engine, &policy, &format!("{q_label}-3900-flush"), &flush_chunks, &exp_suffix);

        let double_pem_chunks = vec![
            format!("password={q}{pw_4300}"),
            format!(
                "-----BEGIN PRIVATE KEY-----BODY_ONE-----END PRIVATE KEY----- mid_private \
                 -----BEGIN PRIVATE KEY-----BODY_TWO-----END PRIVATE KEY----- private_secret_tail{q} public_ok"
            ),
        ];
        run_inline_pem_case(
            engine,
            &policy,
            &format!("{q_label}-two-inline-pems"),
            &double_pem_chunks,
            &exp_suffix,
        );
    }

    // Control: multi-line PEM (`\n` inside body) closes single-line KV, so text after footer stays visible.
    let mut vm = test_vault();
    let mut sm = StreamScanner::new();
    let mut out_m = String::new();
    for chunk in [
        format!("password=\"{pw_4300}"),
        "-----BEGIN PRIVATE KEY-----\nMIIE_MULTILINE\n-----END PRIVATE KEY----- visible_after_multiline_pem"
            .to_string(),
    ] {
        out_m.push_str(
            &sm.push_bytes(chunk.as_bytes(), engine, &policy, &mut |k, d| vm.put(k, d, 1))
                .expect("push multiline control"),
        );
    }
    out_m.push_str(
        &sm.flush(engine, &policy, &mut |k, d| vm.put(k, d, 1))
            .expect("flush multiline control"),
    );
    assert!(
        !out_m.contains("aaaa")
            && !out_m.contains("MIIE_MULTILINE")
            && out_m.contains("{{ref:pem_")
            && out_m.ends_with("visible_after_multiline_pem"),
        "bad multiline PEM control: `{out_m}`"
    );
}

fn run_inline_pem_case(
    engine: &ScannerEngine,
    policy: &ScanPolicy,
    label: &str,
    chunks: &[String],
    exp_suffix: &str,
) {
    let mut vault = test_vault();
    let mut scanner = StreamScanner::new();
    let mut streamed = String::new();
    for chunk in chunks {
        let emitted = scanner
            .push_bytes(chunk.as_bytes(), engine, policy, &mut |k, d| vault.put(k, d, 1))
            .expect("push inline pem");
        assert_no_inline_pem_leak(label, "mid-stream", &emitted);
        streamed.push_str(&emitted);
    }
    streamed.push_str(
        &scanner
            .flush(engine, policy, &mut |k, d| vault.put(k, d, 1))
            .expect("flush inline pem"),
    );
    assert_no_inline_pem_leak(label, "final", &streamed);
    assert!(
        streamed.contains("{{ref:pem_") && streamed.ends_with(exp_suffix),
        "bad inline PEM output ({label}): `{streamed}`"
    );
}

fn assert_no_inline_pem_leak(label: &str, stage: &str, text: &str) {
    for needle in [
        "aaaa",
        "abc",
        "MIIE_",
        "BODY_ONE",
        "BODY_TWO",
        "mid_private",
        "private_secret_tail",
    ] {
        assert!(
            !text.contains(needle),
            "INLINE PEM QUOTED KV LEAK ({label}, {stage}, needle={needle:?}): `{text}`"
        );
    }
}

#[test]
fn closed_quoted_value_ending_inside_complete_pem_never_splits_pem_before_footer() {
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let pw_4100 = "a".repeat(4_100);

    for (q_label, q) in [("dq", '"'), ("sq", '\'')] {
        let cases = [
            (
                "newline-inside-complete-pem",
                format!(
                    "password={q}{pw_4100}-----BEGIN PRIVATE KEY-----\nMIIE_BODY_LINE_1\nMIIE_BODY_LINE_2\n-----END PRIVATE KEY----- public_after_pem"
                ),
            ),
            (
                "quote-inside-complete-pem",
                format!(
                    "password={q}{pw_4100}-----BEGIN PRIVATE KEY-----MIIE_PART_1{q}MIIE_PART_2-----END PRIVATE KEY----- public_after_pem"
                ),
            ),
        ];
        for (case_label, full) in cases {
            let mut vw = test_vault();
            let whole = redact_text(engine, &policy, &mut vw, &full, 1).expect("whole closed pem");
            assert!(
                !whole.contains("aaaa")
                    && !whole.contains("MIIE_")
                    && whole.contains("{{ref:pem_")
                    && whole.ends_with(" public_after_pem"),
                "whole failed ({q_label}-{case_label}): `{whole}`"
            );

            // Feed in one chunk so `handle_carry_cap` -> `handle_quoted_kv_carry` (`!unclosed_at_eof`)
            // runs while the full PEM is already buffered, plus a second schedule split after footer.
            let schedules: [Vec<&[u8]>; 2] = [
                vec![full.as_bytes()],
                vec![
                    &full.as_bytes()[..full.len() - " public_after_pem".len()],
                    " public_after_pem".as_bytes(),
                ],
            ];
            for (sched_idx, chunks) in schedules.into_iter().enumerate() {
                let mut vs = test_vault();
                let mut ss = StreamScanner::new();
                let mut out = String::new();
                for chunk in chunks {
                    let emitted = ss
                        .push_bytes(chunk, engine, &policy, &mut |k, d| vs.put(k, d, 1))
                        .expect("push closed pem");
                    assert!(
                        !emitted.contains("aaaa")
                            && !emitted.contains("MIIE_")
                            && !emitted.contains("END PRIVATE KEY"),
                        "CLOSED KV SPLIT PEM MID-STREAM LEAK ({q_label}-{case_label}, sched={sched_idx}): `{emitted}`"
                    );
                    out.push_str(&emitted);
                }
                out.push_str(
                    &ss.flush(engine, &policy, &mut |k, d| vs.put(k, d, 1))
                        .expect("flush closed pem"),
                );
                assert!(
                    !out.contains("aaaa")
                        && !out.contains("MIIE_")
                        && !out.contains("END PRIVATE KEY"),
                    "CLOSED KV SPLIT PEM FINAL LEAK ({q_label}-{case_label}, sched={sched_idx}): `{out}`"
                );
                assert!(
                    out.contains("{{ref:pem_") && out.ends_with(" public_after_pem"),
                    "bad closed-kv pem output ({q_label}-{case_label}, sched={sched_idx}): `{out}`"
                );
            }
        }
    }

    // Bonus: single-quoted value terminated by an apostrophe inside an unfinished Redis URI.
    let mut vr = test_vault();
    let mut sr = StreamScanner::new();
    let mut out_r = String::new();
    for chunk in [
        format!("password='{pw_4100}redis://user:pa'ss_part"),
        "@cache.example/0 public_after_uri".to_string(),
    ] {
        let emitted = sr
            .push_bytes(chunk.as_bytes(), engine, &policy, &mut |k, d| vr.put(k, d, 1))
            .expect("push apostrophe uri");
        assert!(
            !emitted.contains("aaaa") && !emitted.contains("ss_part") && !emitted.contains("cache.example"),
            "APOSTROPHE URI MID-STREAM LEAK: `{emitted}`"
        );
        out_r.push_str(&emitted);
    }
    out_r.push_str(
        &sr.flush(engine, &policy, &mut |k, d| vr.put(k, d, 1))
            .expect("flush apostrophe uri"),
    );
    assert!(
        !out_r.contains("aaaa")
            && !out_r.contains("ss_part")
            && !out_r.contains("cache.example")
            && out_r.ends_with(" public_after_uri"),
        "bad apostrophe uri output: `{out_r}`"
    );
}

#[test]
fn long_whitespace_before_quoted_nested_credential_preserves_outer_quote_state() {
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let ws_4100 = " ".repeat(4_100);
    let json_ws_4100 = "\n ".repeat(2_050);
    let big_body = "b".repeat(4_100);

    for (q_label, q) in [("dq", '"'), ("sq", '\'')] {
        let exp_suffix = format!("{q} public_ok");
        let cases: [(&str, Vec<String>); 6] = [
            (
                "spaces-then-short-unfinished-redis",
                vec![
                    format!("password={ws_4100}{q}redis://user:pass_part1"),
                    format!("@cache.example/0 private_secret_tail{q} public_ok"),
                ],
            ),
            (
                "spaces-then-oversized-unfinished-redis",
                vec![
                    format!("password={ws_4100}{q}redis://user:pass_part1"),
                    big_body.clone(),
                    format!("@cache.example/0 private_secret_tail{q} public_ok"),
                ],
            ),
            (
                "spaces-then-short-unfinished-jwt",
                vec![
                    format!("password={ws_4100}{q}eyJhbGciOiJIUzI1NiJ9.eyJpayload"),
                    format!(".SIG12345678 private_secret_tail{q} public_ok"),
                ],
            ),
            (
                "spaces-then-oversized-unfinished-jwt",
                vec![
                    format!("password={ws_4100}{q}eyJhbGciOiJIUzI1NiJ9.eyJ"),
                    big_body.clone(),
                    format!(".SIG12345678 private_secret_tail{q} public_ok"),
                ],
            ),
            (
                "spaces-then-unfinished-sendgrid",
                vec![
                    format!("password={ws_4100}{q}SG.0123456789abcdefghij"),
                    format!(".secondseg1234567890 private_secret_tail{q} public_ok"),
                ],
            ),
            (
                "json-multiline-ws-then-unfinished-redis",
                vec![
                    format!("{q}password{q}{json_ws_4100}:{json_ws_4100}{q}redis://user:pass_part1"),
                    format!("@cache.example/0 private_secret_tail{q} public_ok"),
                ],
            ),
        ];

        for (label, chunks) in cases {
            let tag = format!("{q_label}-{label}");
            let mut vault = test_vault();
            let mut scanner = StreamScanner::new();
            let mut out = String::new();
            for chunk in &chunks {
                let emitted = scanner
                    .push_bytes(chunk.as_bytes(), engine, &policy, &mut |k, d| vault.put(k, d, 1))
                    .expect("push long ws nested");
                assert_no_long_ws_nested_leak(&tag, "mid-stream", &emitted);
                out.push_str(&emitted);
            }
            out.push_str(
                &scanner
                    .flush(engine, &policy, &mut |k, d| vault.put(k, d, 1))
                    .expect("flush long ws nested"),
            );
            assert_no_long_ws_nested_leak(&tag, "final", &out);
            assert!(
                out.contains("{{ref:sec_") && out.ends_with(&exp_suffix),
                "bad long-ws nested output ({tag}): `{out}`"
            );
        }
    }
}

fn assert_no_long_ws_nested_leak(label: &str, stage: &str, text: &str) {
    for needle in [
        "pass_part1",
        "bbbb",
        "cache.example",
        "SIG12345678",
        "secondseg1234567890",
        "private_secret_tail",
    ] {
        assert!(
            !text.contains(needle),
            "LONG-WS NESTED KV LEAK ({label}, {stage}, needle={needle:?}): `{text}`"
        );
    }
}

fn gate_cases(default: u32) -> u32 {
    std::env::var("BROXY_GATE_CASES").map_or(default, |value| {
        default.max(value.parse().expect("BROXY_GATE_CASES must be a u32"))
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(ProptestConfig::default().cases)))]
    #[test]
    fn prop_chunk_invariance_over_arbitrary_splits(
        prefix in "[a-zA-Z0-9 _\nа-яА-Я]{0,120}",
        mid in "[a-zA-Z0-9 _\nа-яА-Я]{1,120}",
        suffix in "[a-zA-Z0-9 _\nа-яА-Я]{0,120}",
        key_body in "[A-Za-z0-9]{24,40}",
        cut_sizes in proptest::collection::vec(1usize..64usize, 1..40),
    ) {
        let engine = shared_engine();
        let policy = ScanPolicy::default();
        let secret = format!("sk-proj-{key_body}");
        let sha = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let full = format!("{prefix} {secret} {mid} {sha} {suffix}");

        let mut v_whole = test_vault();
        let whole = redact_text(engine, &policy, &mut v_whole, &full, 1).expect("whole");
        static SHORT: OnceLock<ScannerEngine> = OnceLock::new();
        let small = SHORT.get_or_init(|| ScannerEngine::for_short_input().expect("short engine"));
        prop_assert_eq!(small.find_spans(&full, &policy), engine.find_spans(&full, &policy));
        prop_assert!(!whole.contains(&secret));
        prop_assert!(!whole.contains(sha));

        let mut v_stream = test_vault();
        let mut scanner = StreamScanner::new();
        let bytes = full.as_bytes();
        let mut pos = 0usize;
        let mut out = String::new();
        for &step in &cut_sizes {
            if pos >= bytes.len() {
                break;
            }
            let end = (pos + step).min(bytes.len());
            let chunk = scanner
                .push_bytes(&bytes[pos..end], engine, &policy, &mut |k, b| v_stream.put(k, b, 1))
                .expect("push");
            out.push_str(&chunk);
            pos = end;
        }
        if pos < bytes.len() {
            let chunk = scanner
                .push_bytes(&bytes[pos..], engine, &policy, &mut |k, b| v_stream.put(k, b, 1))
                .expect("push rest");
            out.push_str(&chunk);
        }
        out.push_str(
            &scanner
                .flush(engine, &policy, &mut |k, b| v_stream.put(k, b, 1))
                .expect("flush"),
        );

        prop_assert_eq!(out, whole);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(ProptestConfig::default().cases)))]
    #[test]
    fn prop_private_ip_scrubbed_and_semver_preserved(
        a in 0u8..=255,
        b in 0u8..=255,
        maj in 1u8..20,
        min in 0u8..99,
        patch in 0u8..99,
    ) {
        let engine = shared_engine();
        let policy = ScanPolicy::default();
        let mut vault = test_vault();
        let ip = format!("192.168.{a}.{b}");
        let ver = format!("v{maj}.{min}.{patch}");
        let input = format!("server={ip} version={ver} local=127.0.0.1");
        let out = redact_text(engine, &policy, &mut vault, &input, 1).expect("redact");
        prop_assert!(!out.contains(&ip));
        prop_assert!(out.contains(&ver));
        prop_assert!(out.contains("127.0.0.1"));
    }
}

/// Compare the complete wire output, including handle identities and bytes joining emissions.
fn partitioned(input: &str, widths: &[usize]) -> Result<String, TestCaseError> {
    let mut scanner = StreamScanner::new();
    let mut vault = test_vault();
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let mut store = |kind, raw: &[u8]| vault.put(kind, raw, 1);
    let mut remaining = input.as_bytes();
    let mut out = String::new();
    for &width in widths.iter().cycle() {
        if remaining.is_empty() {
            break;
        }
        let (part, tail) = remaining.split_at(remaining.len().min(width));
        out.push_str(&scanner.push_bytes(part, engine, &policy, &mut store)?);
        remaining = tail;
    }
    out.push_str(&scanner.flush(engine, &policy, &mut store)?);
    Ok(out)
}

// Exercise both small inputs (where every byte can be cut cheaply) and
// the original overflow windows, with the same oracle on both sides.
fn input_extent(overflow: std::ops::Range<usize>) -> BoxedStrategy<usize> {
    // The short local suite devotes every draw to the original overflow cases.
    if gate_cases(1) < 128 {
        return overflow.boxed();
    }
    prop_oneof![8 => 32usize..256, 1 => overflow].boxed()
}

fn check_quoted_uri(
    widths: &[usize],
    prefix: usize,
    userinfo: usize,
    host: usize,
) -> Result<(), TestCaseError> {
    let input = format!(
        "password='{}redis://user:{}pa'ss@host/0 public",
        "v".repeat(prefix),
        "u".repeat(userinfo)
    );
    let output = partitioned(&input, widths)?;
    prop_assert!(!output.contains("vvvv") && !output.contains("ss@host"));
    prop_assert!(output.ends_with(" public"));
    let input = format!("mysql://user:password@{}}}db/path public", "h".repeat(host));
    let output = partitioned(&input, widths)?;
    prop_assert!(
        !output.contains("hhhh") && !output.contains("db/path") && output.ends_with(" public")
    );
    Ok(())
}

fn check_embedded_handles<'a>(
    widths: &[usize],
    first: usize,
    middle: usize,
    tail: &str,
    ids: impl IntoIterator<Item = &'a str>,
) -> Result<(), TestCaseError> {
    let mut input = format!("password={}", "X".repeat(first));
    for id in ids {
        input.push_str(&format!("{{{{ref:env_{id}}}}}{}", "v".repeat(middle)));
    }
    input.push_str(tail);
    input.push_str(" public");
    let output = partitioned(&input, widths)?;
    prop_assert!(!output.contains("XXXX") && !output.contains("vvvv") && !output.contains(tail));
    prop_assert!(output.ends_with(" public"));
    Ok(())
}

// Preserve the minimized inputs from scanner_props.proptest-regressions when
// changing generator distributions (a seed alone depends on the strategy).
#[test]
fn minimized_partition_regressions() -> Result<(), TestCaseError> {
    check_quoted_uri(&[52], 4241, 177, 4163)?;
    check_embedded_handles(&[67], 3824, 232, "xkkemenmjjdvpdgbe", ["ef1e", "dae3"])?;
    check_embedded_handles(
        &[654, 781, 528, 772, 1652, 1159],
        3818,
        871,
        "pxbplgljkyciywz",
        [
            "6f9cd",
            "a9ba1fcfc9ce2b",
            "967b0e6297ee",
            "e9006a8bb",
            "815c009af83d331",
        ],
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(12)))]

    #[test]
    fn credential_partitions(
        width in proptest::collection::vec(1usize..1024, 1..12),
        pad in input_extent(4096usize..4600), id in "[0-9a-f]{4,16}",
        tail in "[A-Z]{8,24}",
    ) {
        let handle = format!("{{{{ref:env_{id}}}}}");
        let input = format!("password={}{}{} ok", "z".repeat(pad), handle, tail);
        let brace = "password=".len() + pad + handle.len() - 1;
        let expected = partitioned(&input, &[input.len()])?;
        for output in [partitioned(&input, &width)?, partitioned(&input, &[brace, 1])?] {
            prop_assert_eq!(&output, &expected);
            prop_assert!(!output.contains("zzzz") && !output.contains(&tail));
            prop_assert!(output.ends_with(" ok"));
        }
    }

    #[test]
    fn pem_partitions(
        width in proptest::collection::vec(1usize..1800, 1..10),
        size in input_extent(16385usize..17900), malformed in "[A-Z]{0,40}",
    ) {
        let input = format!("-----BEGIN {malformed}\n-----BEGIN PRIVATE KEY-----{}-----END PRIVATE KEY----- ok", "X".repeat(size));
        let actual = partitioned(&input, &width)?;
        prop_assert_eq!(&actual, &partitioned(&input, &[input.len()])?);
        prop_assert!(actual.contains("{{ref:pem_") && !actual.contains("XXXX") && actual.ends_with(" ok"), "PEM boundary");
    }

    #[test]
    fn uri_partitions(
        scheme in prop::sample::select(vec!["postgres","rediss","redis","amqp","amqps","mongodb+srv","mysql"]),
        upper in any::<u16>(), pad in input_extent(4100usize..4400),
        widths in proptest::collection::vec(1usize..850, 1..10),
    ) {
        let name: String = scheme.chars().enumerate().map(|(i,c)| if upper & (1 << i) == 0 { c } else { c.to_ascii_uppercase() }).collect();
        let authority = format!("{name}://alice:{}'password", "Z".repeat(pad));
        let input = format!("{authority}@cache.example/0 ok");
        let actual = partitioned(&input, &widths)?;
        prop_assert_eq!(&actual, &partitioned(&input, &[authority.len(), 1])?);
        prop_assert!(!actual.contains("ZZZ") && !actual.contains("password") && !actual.contains("cache.example"));
        prop_assert!(actual.ends_with(" ok"));
    }

    #[test]
    fn nested_quoted_partitions(
        quote in prop::sample::select(vec!['"', '\'']), sep in prop::sample::select(vec![':', '=']),
        whitespace in proptest::sample::select(vec![" ", "\t", "\n\t", "\r\n"]),
        long in input_extent(4100usize..4300), nested in prop::sample::select(vec![
            "redis://user:private@cache.example/0", "eyJ123456789.eyJ123456789.SIGNATURE12345678",
            "SG.0123456789abcdefgh.0123456789abcdefgh",
            "-----BEGIN PRIVATE KEY-----MIIE_PRIVATE-----END PRIVATE KEY-----",
        ]),
        widths in proptest::collection::vec(1usize..800, 1..10),
    ) {
        let ws = whitespace.repeat(long);
        let input = format!("{quote}password{quote}{ws}{sep}{ws}{quote}{nested} {} inner secret{quote} ok", "x".repeat(long));
        let actual = partitioned(&input, &widths)?;
        prop_assert_eq!(&actual, &partitioned(&input, &[input.len()])?);
        prop_assert!(!actual.contains("inner secret") && !actual.contains("xxxx") && !actual.contains(nested));
        let suffix = format!("{quote} ok");
        prop_assert!(actual.ends_with(&suffix));
    }

    #[test]
    fn folded_triggers_after_long_whitespace(
        first in prop::sample::select(vec!['s','S','ſ']), second in prop::sample::select(vec!['k','K','K']),
        pad in input_extent(4097usize..4400), widths in proptest::collection::vec(1usize..500, 1..8),
    ) {
        let ws = " ".repeat(pad);
        let input = format!("pa{first}{first}word{ws}=sensitive_value and api{second}ey={ws}sensitive_token ok");
        let actual = partitioned(&input, &widths)?;
        let expected = redact_text(shared_engine(), &ScanPolicy::default(), &mut test_vault(), &input, 1)?;
        prop_assert!(!expected.contains("sensitive_"));
        prop_assert_eq!(&actual, &expected);
        prop_assert!(!actual.contains("sensitive_"));
        prop_assert!(actual.ends_with(" ok"));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(16)))]

    #[test]
    fn nested_escapes_and_multiline_pem(
        widths in proptest::collection::vec(1usize..700, 1..9),
        pad in input_extent(3700usize..4500), salt in "[a-z]{2,12}",
        quote in prop::sample::select(vec!['"', '\'']),
        eol in prop::sample::select(vec!["\r","\r\n","\n"]),
    ) {
        let body = format!("{salt}_HIDDEN_MATERIAL");
        let run = "v".repeat(pad);
        let header = "-----BEGIN PRIVATE KEY-----";
        let footer = "-----END PRIVATE KEY-----";
        let multiline = format!("password={quote}{run}{header}{eol}{body}{eol}{footer} public");
        let actual = partitioned(&multiline, &widths)?;
        prop_assert!(!actual.contains("vvvv") && !actual.contains(&body));
        prop_assert!(actual.contains("{{ref:pem_") && actual.ends_with(" public"), "lost PEM or public suffix");

        let quoted = format!("password=\"{run}\\\" still private {body}\\\\\" public");
        let at_escape = "password=\"".len() + pad + 1;
        let actual = partitioned(&quoted, &[at_escape, 1])?;
        prop_assert_eq!(&actual, &partitioned(&quoted, &widths)?);
        prop_assert!(!actual.contains("still private") && !actual.contains(&body));
        prop_assert!(actual.ends_with("\" public"));
    }

    #[test]
    fn quoted_uri_crossings(
        widths in proptest::collection::vec(1usize..1400, 1..5),
        prefix in input_extent(3750usize..4350), userinfo in 0usize..650, host in input_extent(4096usize..4200),
    ) {
        check_quoted_uri(&widths, prefix, userinfo, host)?;
    }

    #[test]
    fn embedded_handles_before_drain_and_between_frames(
        widths in proptest::collection::vec(1usize..1800, 1..8),
        first in input_extent(3350usize..4070), middle in 100usize..900, tail in "[a-z]{9,20}",
        ids in proptest::collection::vec("[a-f0-9]{4,16}", 2..6),
    ) {
        check_embedded_handles(&widths, first, middle, &tail, ids.iter().map(String::as_str))?;
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(16)))]

    #[test]
    fn forced_cut_through_keyword(
        prefix in 3824usize..3843, widths in proptest::collection::vec(1usize..500, 1..10),
        key in prop::sample::select(vec!["paſſword", "private-Key", "auth-token"]),
    ) {
        let input = format!("{}.{key}\"{}:\r\n\"hidden diagnostic value\" ok", "x".repeat(prefix), " ".repeat(4400));
        let actual = partitioned(&input, &widths)?;
        prop_assert!(!actual.contains("hidden diagnostic") && actual.ends_with("\" ok"));
    }

    #[test]
    fn utf8_partition_matches_lossy_decoding(
        bytes in prop::collection::vec(any::<u8>(), 0..320),
        widths in prop::collection::vec(1usize..17, 1..16),
    ) {
        let engine = shared_engine();
        let mut scanner = StreamScanner::new();
        let mut vault = test_vault();
        let policy = ScanPolicy::default();
        let mut out = String::new();
        let mut remaining = bytes.as_slice();
        for &width in widths.iter().cycle() {
            if remaining.is_empty() { break; }
            let (part, tail) = remaining.split_at(remaining.len().min(width));
            out.push_str(&scanner.push_bytes(part, engine, &policy, &mut |k, d| vault.put(k, d, 1))?);
            remaining = tail;
        }
        out.push_str(&scanner.flush(engine, &policy, &mut |k, d| vault.put(k, d, 1))?);
        let decoded = String::from_utf8_lossy(&bytes);
        let expected = redact_text(engine, &policy, &mut test_vault(), &decoded, 1)?;
        prop_assert_eq!(out, expected);
    }
}

#[test]
fn a_failed_store_keeps_later_chunks_and_flush_fail_closed() {
    let mut scanner = StreamScanner::new();
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let mut fail = |_: broxy_vault::RefKind, _: &[u8]| Err(broxy_vault::VaultError::Sealed);
    let data = format!("password={}", "abc".repeat(2000));
    let failure = scanner.push_bytes(data.as_bytes(), engine, &policy, &mut fail);
    let cause = Err(broxy_scanner::ScannerError::Vault(broxy_vault::VaultError::Sealed));
    assert_eq!(failure, cause);
    let mut vault = test_vault();
    let mut store = |k, d: &[u8]| vault.put(k, d, 1);
    assert_eq!(scanner.push_bytes(b"continuation", engine, &policy, &mut store), cause);
    assert_eq!(scanner.flush(engine, &policy, &mut store), cause);
}

#[test]
fn duplicate_records_match_sequential_store_with_immediate_expiry() -> Result<(), broxy_scanner::ScannerError> {
    use broxy_scanner::domain::stream::redact_whole;

    let engine = shared_engine();
    let policy = ScanPolicy::default();
    let input = "password=same_sensitive_value host=private.internal\n".repeat(4);
    for (ttl_ms, time) in [(0, 1), (100, 1), (100, u64::MAX)] {
        let config = VaultConfig { ttl_ms, ..VaultConfig::default() };
        let fresh = || Vault::with_salt(config, SessionSalt::from_bytes([8; 32]));
        let mut cached = fresh();
        let mut sequence = fresh();
        let actual = redact_text(engine, &policy, &mut cached, &input, time)?;
        let expected = redact_whole(engine, &policy, &input, &mut |k, d| sequence.put(k, d, time))?;
        assert_eq!(actual, expected);
        assert_eq!(cached.stats(), sequence.stats());
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(12)))]
    #[test]
    fn dangling_escape_at_eof(
        value in "[a-z ]{12,80}", widths in prop::collection::vec(1usize..12, 1..6),
    ) {
        let input = format!("password=\"{value}\\");
        let output = partitioned(&input, &widths)?;
        let prefix = "password=\"";
        let wire = output.strip_prefix(prefix).ok_or_else(|| TestCaseError::fail("missing trigger"))?;
        prop_assert!(broxy_vault::RefHandle::parse(wire).is_ok());
        let mut vault = test_vault();
        let encoded = redact_text(shared_engine(), &ScanPolicy::default(), &mut vault, &input, 1)?;
        prop_assert_eq!(encoded.as_str(), output.as_str());
        let parsed = broxy_vault::RefHandle::parse(wire).expect("handle");
        let expected = format!("{value}\\");
        prop_assert!(vault.verify_stored_eq(&parsed, expected.as_bytes(), 1)?);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(4)))]
    #[test]
    fn independent_cut_after_every_input_byte(
        mask in prop::collection::vec(any::<u8>(), 2400),
        extent in input_extent(16400usize..17200), key in "[a-zA-Z0-9]{16,36}"
    ) {
        let input = format!("π password=\"{key}-----BEGIN PRIVATE KEY-----{}-----END PRIVATE KEY----- sensitive tail\" public", "M".repeat(extent));
        let mut widths = Vec::new();
        let mut last = 0;
        for offset in 1..input.len() {
            if mask[offset / 8] & (1 << (offset % 8)) != 0 {
                widths.push(offset - last);
                last = offset;
            }
        }
        widths.push(input.len() - last);
        let output = partitioned(&input, &widths)?;
        prop_assert_eq!(&output, &partitioned(&input, &[input.len()])?);
        prop_assert!(!output.contains("MMMM") && !output.contains(&key) && !output.contains("sensitive tail"));
        prop_assert!(output.ends_with("\" public"));
    }
}

#[test]
fn inventory_incident_preserves_metadata_and_owns_only_credential_values() -> Result<(), TestCaseError> {
    let engine = shared_engine();
    let policy = ScanPolicy::default();
    for record in [
        "br=codex/owned-birman-observed-auto-20261118",
        "branch=feature/migrate-macbook-repos-to-vint-20261129",
        "5: keyintent | git=yes | br=codex/owned-birman-observed-auto-20261118 | sha=169a7dfe",
        "release/v2.1.0-rc1-2026-11-29",
    ] {
        assert!(engine.find_spans(record, &policy).is_empty(), "{record}");
    }
    for value in [
        "sk-proj-lowercase-even-without-digits",
        "sk-ant-api-lowercase-only-with-separators",
        "github_pat_abcd0123456789abcdef0123456789",
        "xoxb-lowercase-only-with-separators",
        "Zp2wAa9mFh7rVk4uSc6jYt0eNg8lBx==",
        "a13bd67f42089cea328d5cf1486eb079",
        "a13bd67f42089cea328d5cf1486eb079c91e45a721b036fc2854cb761ae03d49",
        "bxpyw23qg6mct7vkau5zjr4nhesf2idl",
        "HxQwZaBsDtVfRnMgLjPkYcUx",
        "SGVsbG8=Zp2wAa9mFh7rVk4uSc6jYt0eNg8lBx==",
        "AKIAIOSFODNN7EXAMPLE+Zp2wAa9mFh7rVk4uSc6jYt0eQQ==",
    ] {
        let record = format!("br={value}");
        let expected = test_vault().put(broxy_vault::RefKind::Secret, value.as_bytes(), 1)?;
        assert_eq!(partitioned(&record, &[1])?, format!("br={}", expected.as_str()));
    }
    let value = "Zp2wAa9mFh7rVk4uSc6jYt0e";
    let key_handle = test_vault().put(broxy_vault::RefKind::Secret, value.as_bytes(), 1)?;
    assert_eq!(partitioned(&format!("{value}=ok"), &[1])?, format!("{}=ok", key_handle.as_str()));
    let nested = "sk-aaa-aaaaaaa-20000101";
    let nested_handle = test_vault().put(broxy_vault::RefKind::Secret, nested.as_bytes(), 1)?;
    assert_eq!(partitioned(&format!("br=codex/{nested}"), &[1])?, format!("br=codex/{}", nested_handle.as_str()));
    let auth = "lowercase-opaque-credential";
    let auth_handle = test_vault().put(broxy_vault::RefKind::Secret, auth.as_bytes(), 1)?;
    assert_eq!(partitioned(&format!("Authorization: {auth}"), &[1])?, format!("Authorization: {}", auth_handle.as_str()));
    Ok(())
}

fn inventory_slug() -> impl Strategy<Value = String> {
    (
        prop_oneof![Just("codex"), Just("feature"), Just("release")],
        proptest::collection::vec(prop::sample::select(vec!["migrate", "owned", "birman", "observed", "macbook", "repos", "vint", "auto", "build", "packages"]), 2..7),
        2000u16..2100,
        1u8..13,
        1u8..29,
    ).prop_map(|(prefix, words, year, month, day)| {
        format!("{prefix}/{}-{year}{month:02}{day:02}", words.join("-"))
    })
}

fn inventory_credential() -> impl Strategy<Value = (broxy_vault::RefKind, String)> {
    use broxy_vault::RefKind::{Jwt, Secret};
    prop_oneof![
        "sk-[a-z0-9]{24,48}".prop_map(|v| (Secret, v)),
        "ghp_[a-zA-Z0-9]{24,40}".prop_map(|v| (Secret, v)),
        "AKIA[A-Z0-9]{16}".prop_map(|v| (Secret, v)),
        "eyJ[a-zA-Z0-9]{12}\\.eyJ[a-zA-Z0-9]{16}\\.[a-zA-Z0-9]{16}".prop_map(|v| (Jwt, v)),
        "postgres://user:[a-z]{12}@db\\.example/app".prop_map(|v| (Secret, v)),
        "[a-zA-Z0-9]{8}".prop_map(|tail| (Secret, format!("Zp2wAa9mFh7rVk4uSc6jYt0e{tail}"))),
        ("[a-zA-Z0-9+/]{8}", any::<bool>()).prop_map(|(tail, two)| {
            let end = if two { "gQ==" } else { "rjE=" };
            (Secret, format!("Zp2wAa9mFh7rVk4uSc6jYt0e{tail}{end}"))
        }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(96)))]

    #[test]
    fn structured_inventory_is_public(slug in inventory_slug(), sha in "[0-9a-f]{7,12}",
        package in "[a-z]{3,10}_[a-z]{3,10}", sep in prop_oneof![Just(" | "), Just("|")]) {
        let input = format!("branch={slug}{sep}sha={sha}{sep}path=/src/{package}/main.rs{sep}repo={package}");
        let out = redact_text(shared_engine(), &ScanPolicy::default(), &mut test_vault(), &input, 1)?;
        prop_assert_eq!(out, input);
    }

    #[test]
    fn credential_owns_exact_inventory_value(
        field in prop_oneof![Just("br"), Just("branch"), Just("tag"), Just("path")],
        delimiter in prop_oneof![Just("="), Just(":")],
        (kind, value) in inventory_credential(),
    ) {
        let prefix = format!("git=yes | {field}{delimiter}");
        let input = format!("{prefix}{value}|sha=169a7dfe");
        let spans = shared_engine().find_spans(&input, &ScanPolicy::default());
        prop_assert_eq!(spans.len(), 1);
        prop_assert_eq!((spans[0].start, spans[0].end, spans[0].kind),
            (prefix.len(), prefix.len() + value.len(), kind));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(gate_cases(96)))]
    #[test]
    fn inventory_stream_matches_exact_batch_render(
        pad in 0usize..520, slug in inventory_slug(), (kind, value) in inventory_credential(),
        id in "[a-f0-9]{8}", widths in proptest::collection::vec(1usize..300, 1..20),
    ) {
        let handle = format!("{{{{ref:env_{id}}}}}");
        let prefix = format!("{}br={slug} | saved={handle} | branch=", " ".repeat(pad));
        let input = format!("{prefix}{value} | status=ok\n");
        let expected = test_vault().put(kind, value.as_bytes(), 1)?;
        let expected = format!("{prefix}{} | status=ok\n", expected.as_str());
        let batch = redact_text(shared_engine(), &ScanPolicy::default(), &mut test_vault(), &input, 1)?;
        prop_assert_eq!(&batch, &expected);
        for chunks in [&[1][..], &[256], widths.as_slice()] {
            prop_assert_eq!(partitioned(&input, chunks)?, batch.as_str());
        }
    }
}
