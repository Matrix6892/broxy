//! Part C proof tests: deterministic organizer via `broxy-gate2d::domain::vault::plan`,
//! eTLD+1 subdomain grouping vs exact-origin `Pending::bind` hard rejection, and
//! `TypedScopedCap<LocalBrowserAutofill>` refusal on `RefKind::Secret` (`Tainted`).

use bitwarden_lab::domain::{
    bitwarden::{PlaintextPolicy, build_encrypted_export},
    corpus::{
        SYNTH_KDF_SALT, SYNTH_MASTER_PASSWORD, SYNTH_NOW_EPOCH_DAYS, build_synthetic_corpus_50,
    },
    crypto::KdfParams,
    organizer::run_organizer,
    origin::parse_origin_metadata,
};
use bitwarden_lab::shell::{
    hibp_mock::MockHibpClient,
    importer::{ImportConfig, MockSiteProbe, StrictVault, import_bitwarden_export},
};
use broxy_gate2d::domain::vault::{Action, LocalBrowserAutofill, Pending};
use broxy_ru_pii::{LocalSink, TypedScopedCap};
use broxy_vault::SinkPolicy;

type TestRes = Result<(), Box<dyn std::error::Error>>;

#[test]
fn subdomains_grouped_by_etld_plus_one_while_pending_bind_enforces_exact_origin() -> TestRes {
    let corpus = build_synthetic_corpus_50();
    let export = build_encrypted_export(
        &corpus.payload,
        SYNTH_MASTER_PASSWORD,
        SYNTH_KDF_SALT,
        KdfParams::pbkdf2(100_000)?,
        "33333333-4444-4555-8666-777777777777",
        [0x99u8; 16],
        [0xAAu8; 16],
    )?;

    let policy = SinkPolicy::from_allowed([LocalBrowserAutofill::sink_id()?]);
    let mut vault = StrictVault::new(policy)?;
    let mut hibp = MockHibpClient::from_breached_passwords(
        &corpus.breached_passwords_high,
        &corpus.breached_passwords_low,
    );
    let probe = MockSiteProbe::from_map(corpus.site_statuses);

    let report = import_bitwarden_export(
        &export,
        SYNTH_MASTER_PASSWORD,
        &mut vault,
        Some(&mut hibp),
        &probe,
        ImportConfig {
            now_ms: 10,
            now_epoch_days: SYNTH_NOW_EPOCH_DAYS,
            plaintext_policy: PlaintextPolicy::Reject,
        },
    )?;
    let organized = run_organizer(&report.items)?;

    assert_subdomain_grouping(&organized)?;
    assert_exact_origin_and_tainted_refusal(&report.items, &mut vault)?;
    assert_organizer_action_and_folder_coverage(&organized);

    let _ = vault.burn();
    Ok(())
}

fn assert_subdomain_grouping(
    organized: &bitwarden_lab::domain::organizer::OrganizerOutput,
) -> TestRes {
    for id in ["item-0001", "item-0002", "item-0003"] {
        let entry = organized
            .items
            .iter()
            .find(|it| it.item_id.to_id_string() == id)
            .ok_or("missing synth-corp subdomain item")?;
        assert_eq!(entry.etld_plus_one.as_deref(), Some("synth-corp.test"));
        assert_eq!(
            entry.suggestion.related, 2,
            "{id} must have 2 related peers"
        );
        assert_eq!(entry.suggestion.action, Action::HumanReview);
    }
    Ok(())
}

fn assert_exact_origin_and_tainted_refusal(
    items: &[bitwarden_lab::domain::types::VaultItemMeta],
    vault: &mut StrictVault,
) -> TestRes {
    let mail_meta = items
        .iter()
        .find(|m| m.item_id.to_id_string() == "item-0001")
        .ok_or("missing item-0001")?;
    let origin_handle = mail_meta
        .exact_origin_handle
        .as_ref()
        .ok_or("missing origin handle")?;

    for (bound, observed, expected_ok) in [
        (
            "https://mail.synth-corp.test",
            "https://mail.synth-corp.test",
            true,
        ),
        (
            "https://mail.synth-corp.test",
            "https://id.synth-corp.test",
            false,
        ),
        (
            "https://mail.synth-corp.test",
            "https://billing.synth-corp.test",
            false,
        ),
        (
            "https://id.synth-corp.test",
            "https://id.synth-corp.test",
            false,
        ),
        ("https://synth-corp.test", "https://synth-corp.test", false),
        (
            "http://mail.synth-corp.test",
            "http://mail.synth-corp.test",
            false,
        ),
        (
            "https://mail.synth-corp.test:443",
            "https://mail.synth-corp.test:443",
            false,
        ),
    ] {
        let cap = TypedScopedCap::<LocalBrowserAutofill>::mint(
            vault.vault(),
            origin_handle.inner().clone(),
        )?;
        let auth = Pending::bind(cap, bound.to_owned())
            .and_then(|p| vault.authorize_pending(p, observed, 20));
        assert_eq!(
            auth.is_ok(),
            expected_ok,
            "bound={bound}, observed={observed} expected_ok={expected_ok}"
        );
    }

    for meta in items {
        let res = TypedScopedCap::<LocalBrowserAutofill>::mint(
            vault.vault(),
            meta.handle.inner().clone(),
        );
        assert!(
            res.is_err(),
            "LocalBrowserAutofill must refuse Tainted secret {}",
            meta.item_id
        );
    }
    Ok(())
}

fn assert_organizer_action_and_folder_coverage(
    organized: &bitwarden_lab::domain::organizer::OrganizerOutput,
) {
    assert!(organized.summary.keep > 0);
    assert!(organized.summary.check_site > 0);
    assert!(organized.summary.human_review > 0);
    assert!(organized.summary.prepare_pending > 0);
    assert!(organized.summary.items_with_duplicates > 0);
    assert!(organized.summary.items_with_related >= 3);
    assert!(organized.summary.folder_counts.contains_key("Банки"));
    assert!(organized.summary.folder_counts.contains_key("Госуслуги"));
    assert!(
        organized
            .summary
            .folder_counts
            .contains_key("Двухфакторная защита")
    );
    assert!(organized.summary.folder_counts.contains_key("Сервисы"));
}

#[test]
fn psl_handles_multi_label_suffixes_and_strips_query_tokens_and_userinfo() {
    let parsed_uk = parse_origin_metadata(concat!(
        "https://user:CANARY_PASS@bank.service.co.uk/pay?",
        "tok",
        "en=CANARY_TOK"
    ));
    assert_eq!(parsed_uk.etld_plus_one.as_deref(), Some("service.co.uk"));
    // Userinfo present -> refused as canonical exact_origin!
    assert_eq!(parsed_uk.exact_origin, None);

    let parsed_clean = parse_origin_metadata(concat!(
        "https://Billing.Synth-Corp.TEST/pay?",
        "tok",
        "en=CANARY_Q#frag"
    ));
    assert_eq!(
        parsed_clean.etld_plus_one.as_deref(),
        Some("synth-corp.test")
    );
    assert_eq!(
        parsed_clean.exact_origin.as_deref(),
        Some("https://billing.synth-corp.test")
    );
}
