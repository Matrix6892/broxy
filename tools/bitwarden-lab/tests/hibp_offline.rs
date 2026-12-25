//! Part B proof tests: offline HIBP k-Anonymity adapter, `Add-Padding: true`, `:0` drop,
//! constant-time matching, fail-closed `Unavailable`, and prefix-level request deduplication.

use bitwarden_lab::domain::{
    bitwarden::{
        InnerItem, InnerLogin, InnerUri, InnerVaultPayload, PlaintextPolicy, build_encrypted_export,
    },
    corpus::{SYNTH_KDF_SALT, SYNTH_MASTER_PASSWORD, SYNTH_NOW_EPOCH_DAYS},
    crypto::KdfParams,
    hibp::{
        CountBucket, HibpRangeRequest, HibpStatus, MAX_HIBP_RANGE_BYTES, Sha1Prefix,
        evaluate_hibp_range_response, sha1_hex_upper_zeroizing, split_sha1_prefix_suffix,
    },
};
use bitwarden_lab::shell::{
    hibp_mock::{HibpClientError, MOCK_PADDED_LINES, MockHibpClient, build_padded_range},
    importer::{ImportConfig, MockSiteProbe, StrictVault, import_bitwarden_export},
};
use broxy_gate2d::domain::vault::LocalBrowserAutofill;
use broxy_ru_pii::LocalSink;
use broxy_vault::SinkPolicy;
use std::collections::BTreeMap;

type TestRes = Result<(), Box<dyn std::error::Error>>;

#[test]
fn sha1_prefix_contract_known_vector_and_add_padding_header() -> TestRes {
    let hex = sha1_hex_upper_zeroizing(b"password");
    assert_eq!(hex.as_slice(), b"5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
    let (prefix, suffix) = split_sha1_prefix_suffix(&hex)?;
    assert_eq!(prefix.to_ascii_string(), "5BAA6");
    assert_eq!(suffix.as_slice(), b"1E4C9B93F3F0682250B6CF8331B7EE68FD8");

    let req = HibpRangeRequest::new(prefix);
    assert!(req.add_padding());
    assert_eq!(req.required_header(), ("Add-Padding", "true"));
    assert_eq!(
        req.endpoint_url(),
        "https://api.pwnedpasswords.com/range/5BAA6"
    );

    // Invalid prefix inputs must fail closed.
    for bad in ["5baa6", "5BAA", "5BAA61", "5BAAG", "", "     ", "5BAA\n"] {
        assert!(
            Sha1Prefix::parse(bad).is_err(),
            "expected reject for {bad:?}"
        );
    }
    Ok(())
}

#[test]
fn discards_zero_padding_lines_and_classifies_low_high_buckets() -> TestRes {
    let hex = sha1_hex_upper_zeroizing(b"synth-hibp-target");
    let (_prefix, suffix) = split_sha1_prefix_suffix(&hex)?;
    // Exact suffix match with `:0` padding MUST be ignored -> Clean (never Breached!).
    let padded_only = build_padded_range(
        &[(*suffix, 0), (*b"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 7)],
        MOCK_PADDED_LINES,
    );
    assert_eq!(
        evaluate_hibp_range_response(&padded_only, &suffix),
        HibpStatus::Clean
    );

    // Count 1..=100 -> Low; > 100 -> High (with realistic >= 800 padded lines).
    let low_1 = build_padded_range(&[(*suffix, 1)], MOCK_PADDED_LINES);
    let low_100 = build_padded_range(&[(*suffix, 100)], MOCK_PADDED_LINES);
    let high_101 = build_padded_range(&[(*suffix, 101)], MOCK_PADDED_LINES);
    assert_eq!(
        evaluate_hibp_range_response(&low_1, &suffix),
        HibpStatus::Breached {
            count_bucket: CountBucket::Low
        }
    );
    assert_eq!(
        evaluate_hibp_range_response(&low_100, &suffix),
        HibpStatus::Breached {
            count_bucket: CountBucket::Low
        }
    );
    assert_eq!(
        evaluate_hibp_range_response(&high_101, &suffix),
        HibpStatus::Breached {
            count_bucket: CountBucket::High
        }
    );
    Ok(())
}

#[test]
fn malformed_truncated_non_hex_oversized_and_errors_become_unavailable_never_clean() -> TestRes {
    let hex = sha1_hex_upper_zeroizing(b"any-password");
    let (_prefix, suffix) = split_sha1_prefix_suffix(&hex)?;

    let oversized = vec![b'A'; MAX_HIBP_RANGE_BYTES + 1];
    let bad_bodies: Vec<(&str, Vec<u8>)> = vec![
        ("empty", b"".to_vec()),
        ("only_crlf", b"\r\n".to_vec()),
        ("invalid_utf8", vec![0xff, 0xfe, 0x00]),
        ("missing_colon", b"1E4C9B93F3F0682250B6CF8331B7EE68FD8\r\n".to_vec()),
        ("truncated_suffix_34", b"1E4C9B93F3F0682250B6CF8331B7EE68FD:5\r\n".to_vec()),
        ("overlong_suffix_36", b"1E4C9B93F3F0682250B6CF8331B7EE68FD80:5\r\n".to_vec()),
        ("lowercase_hex_suffix", b"1e4c9b93f3f0682250b6cf8331b7ee68fd8:5\r\n".to_vec()),
        ("non_hex_char", b"1E4C9B93F3F0682250B6CF8331B7EE68FDG:5\r\n".to_vec()),
        ("non_numeric_count", b"1E4C9B93F3F0682250B6CF8331B7EE68FD8:abc\r\n".to_vec()),
        ("negative_count", b"1E4C9B93F3F0682250B6CF8331B7EE68FD8:-1\r\n".to_vec()),
        ("extra_colon", b"1E4C9B93F3F0682250B6CF8331B7EE68FD8:5:9\r\n".to_vec()),
        ("mid_empty_line", b"1E4C9B93F3F0682250B6CF8331B7EE68FD8:5\r\n\r\n00000000000000000000000000000000000:0\r\n".to_vec()),
        ("oversized_gt_512kib", oversized),
    ];

    for (label, body) in bad_bodies {
        let status = evaluate_hibp_range_response(&body, &suffix);
        assert_eq!(
            status,
            HibpStatus::Unavailable,
            "{label} must fail closed as Unavailable, never Clean"
        );
    }
    Ok(())
}

#[test]
fn deduplicates_queries_for_duplicate_passwords_and_prefix_collisions() -> TestRes {
    // Deterministically find two DISTINCT passwords sharing the exact same 5-hex SHA-1 prefix.
    let pw_a = "SynthPrefixAnchor!2026";
    let (shared_prefix, suf_a) =
        split_sha1_prefix_suffix(&sha1_hex_upper_zeroizing(pw_a.as_bytes()))?;
    let mut pw_b = String::new();
    for n in 0u32..5_000_000u32 {
        let cand = format!("SynthColl_{n}");
        let hex = sha1_hex_upper_zeroizing(cand.as_bytes());
        if let Ok((p, _)) = split_sha1_prefix_suffix(&hex)
            && p == shared_prefix
        {
            pw_b = cand;
            break;
        }
    }
    assert!(
        !pw_b.is_empty(),
        "expected 20-bit prefix collision within 5M candidates"
    );
    assert_ne!(pw_a, pw_b);

    let pw_err = "SynthUnavailableClientPw!99";
    let (err_prefix, _) = split_sha1_prefix_suffix(&sha1_hex_upper_zeroizing(pw_err.as_bytes()))?;

    let payload = InnerVaultPayload {
        encrypted: false,
        folders: Vec::new(),
        items: vec![
            make_item("dup-1", pw_a),
            make_item("dup-2", pw_a),
            make_item("coll-3", &pw_b),
            make_item("err-4", pw_err),
        ],
    };
    let export = build_encrypted_export(
        &payload,
        SYNTH_MASTER_PASSWORD,
        SYNTH_KDF_SALT,
        KdfParams::pbkdf2(100_000)?,
        "22222222-3333-4444-8555-666666666666",
        [0x77u8; 16],
        [0x88u8; 16],
    )?;

    let mut hibp = MockHibpClient::new();
    hibp.insert_raw(
        shared_prefix,
        build_padded_range(&[(*suf_a, 250)], MOCK_PADDED_LINES),
    );
    hibp.insert_error(err_prefix, HibpClientError::Timeout);

    let policy = SinkPolicy::from_allowed([LocalBrowserAutofill::sink_id()?]);
    let mut vault = StrictVault::new(policy)?;

    let probe = MockSiteProbe::from_map(BTreeMap::new());
    let report = import_bitwarden_export(
        &export,
        SYNTH_MASTER_PASSWORD,
        &mut vault,
        Some(&mut hibp),
        &probe,
        ImportConfig {
            now_ms: 50,
            now_epoch_days: SYNTH_NOW_EPOCH_DAYS,
            plaintext_policy: PlaintextPolicy::Reject,
        },
    )?;

    // 4 items (2 identical + 1 distinct collision + 1 separate) -> ONLY 2 unique prefix queries!
    assert_eq!(report.unique_hibp_prefixes, 2);
    assert_eq!(hibp.recorded_requests().len(), 2);
    assert!(
        hibp.recorded_requests()
            .iter()
            .all(HibpRangeRequest::add_padding)
    );

    let st_0 = report.items.first().ok_or("item 0")?.hibp_status;
    let st_1 = report.items.get(1).ok_or("item 1")?.hibp_status;
    let st_2 = report.items.get(2).ok_or("item 2")?.hibp_status;
    let st_3 = report.items.get(3).ok_or("item 3")?.hibp_status;
    assert_eq!(
        st_0,
        HibpStatus::Breached {
            count_bucket: CountBucket::High
        }
    );
    assert_eq!(st_1, st_0);
    assert_eq!(st_2, HibpStatus::Clean);
    assert_eq!(st_3, HibpStatus::Unavailable);
    let _ = vault.burn();
    Ok(())
}

fn make_item(id: &str, pw: &str) -> InnerItem {
    InnerItem {
        id: id.to_owned(),
        item_type: 1,
        folder_id: None,
        name: id.to_owned(),
        notes: None,
        revision_date: Some("2026-12-01T00:00:00Z".to_owned()),
        password_history: None,
        login: Some(InnerLogin {
            uris: vec![InnerUri {
                uri: Some(format!("https://{id}.hibp-synth.test/login")),
            }],
            username: Some("u".to_owned()),
            password: Some(pw.to_owned()),
            totp: None,
            password_revision_date: Some("2026-12-01T00:00:00Z".to_owned()),
        }),
    }
}
