//! Deterministic 50-item 100% synthetic Zero-PII Bitwarden corpus and canary registry.

use crate::domain::bitwarden::{InnerFolder, InnerItem, InnerLogin, InnerUri, InnerVaultPayload};
use crate::domain::corpus_specs::{BREACHED_LOW_1, BreachSeed, CORE_SPECS, DUP_PASS_A, ItemSpec};
use crate::domain::hibp::sha1_hex_upper_zeroizing;
use crate::domain::origin::parse_origin_metadata;
use crate::domain::types::SiteStatus;
use std::collections::BTreeMap;

/// Reference synthetic timestamp day (`2026-12-24` = 20811 days since 1970-01-01).
pub const SYNTH_NOW_EPOCH_DAYS: i64 = 20_811;
/// Synthetic master password used exclusively for generated local test fixtures.
pub const SYNTH_MASTER_PASSWORD: &[u8] = b"SynthMaster!2026#ZeroPiiVaultKey";
/// Synthetic KDF salt used for deterministic benchmarks.
pub const SYNTH_KDF_SALT: &str = "synth-zero-pii-export-salt-2026-wave4";

/// All secret strings planted inside the synthetic corpus for 0-byte zero-leak verification.
#[derive(Debug, Clone)]
pub struct CanaryRegistry {
    pub passwords: Vec<String>,
    pub usernames: Vec<String>,
    pub totp_seeds: Vec<String>,
    pub notes: Vec<String>,
    pub query_tokens: Vec<String>,
    pub sha1_digests: Vec<String>,
}

impl CanaryRegistry {
    /// Counts how many planted secret strings (or their SHA-1 digests/suffixes) appear in `haystack`.
    #[must_use]
    pub fn count_leaks(&self, haystack: &str) -> usize {
        let lower = haystack.to_ascii_lowercase();
        let groups: [&[String]; 6] = [
            &self.passwords,
            &self.usernames,
            &self.totp_seeds,
            &self.notes,
            &self.query_tokens,
            &self.sha1_digests,
        ];
        let mut hits = 0usize;
        for group in groups {
            for needle in group {
                if !needle.is_empty()
                    && (haystack.contains(needle.as_str())
                        || lower.contains(&needle.to_ascii_lowercase()))
                {
                    hits += 1;
                }
            }
        }
        hits
    }
}

/// Complete synthetic benchmark fixture (50 login items + offline site status map + canaries).
pub struct SyntheticCorpus {
    pub payload: InnerVaultPayload,
    pub site_statuses: BTreeMap<String, SiteStatus>,
    pub breached_passwords_high: Vec<String>,
    pub breached_passwords_low: Vec<String>,
    pub canaries: CanaryRegistry,
}

/// Generates a deterministic 50-item synthetic Bitwarden vault with rich edge cases.
#[must_use]
pub fn build_synthetic_corpus_50() -> SyntheticCorpus {
    let folders = vec![
        InnerFolder {
            id: "fld-bank".to_owned(),
            name: "Банки".to_owned(),
        },
        InnerFolder {
            id: "fld-gov".to_owned(),
            name: "Госуслуги".to_owned(),
        },
        InnerFolder {
            id: "fld-2fa".to_owned(),
            name: "2FA".to_owned(),
        },
        InnerFolder {
            id: "fld-std".to_owned(),
            name: "Сервисы".to_owned(),
        },
    ];

    let mut items = Vec::with_capacity(50);
    let mut site_statuses = BTreeMap::new();
    let mut breached_high = Vec::new();
    let mut breached_low = Vec::new();
    let mut canaries = CanaryRegistry {
        passwords: Vec::new(),
        usernames: Vec::new(),
        totp_seeds: Vec::new(),
        notes: Vec::new(),
        query_tokens: Vec::new(),
        sha1_digests: Vec::new(),
    };

    for spec in &CORE_SPECS {
        record_spec(
            spec,
            &mut items,
            &mut site_statuses,
            &mut breached_high,
            &mut breached_low,
            &mut canaries,
        );
    }
    for idx in 21u32..=50u32 {
        add_generated_item(
            idx,
            &mut items,
            &mut site_statuses,
            &mut breached_low,
            &mut canaries,
        );
    }

    SyntheticCorpus {
        payload: InnerVaultPayload {
            encrypted: false,
            folders,
            items,
        },
        site_statuses,
        breached_passwords_high: breached_high,
        breached_passwords_low: breached_low,
        canaries,
    }
}

fn push_password_canaries(canaries: &mut CanaryRegistry, password: &str) {
    canaries.passwords.push(password.to_owned());
    let hex = sha1_hex_upper_zeroizing(password.as_bytes());
    let digest_str: String = hex.iter().map(|b| char::from(*b)).collect();
    if let Some(suffix_35) = digest_str.get(5..40) {
        canaries.sha1_digests.push(suffix_35.to_owned());
    }
    canaries.sha1_digests.push(digest_str);
}

fn record_spec(
    spec: &ItemSpec,
    items: &mut Vec<InnerItem>,
    site_statuses: &mut BTreeMap<String, SiteStatus>,
    breached_high: &mut Vec<String>,
    breached_low: &mut Vec<String>,
    canaries: &mut CanaryRegistry,
) {
    if let Some(origin) = parse_origin_metadata(spec.uri).exact_origin {
        site_statuses.insert(origin, spec.site_status);
    }
    match spec.breach {
        BreachSeed::None => {}
        BreachSeed::Low => breached_low.push(spec.secret_val.to_owned()),
        BreachSeed::High => breached_high.push(spec.secret_val.to_owned()),
    }
    push_password_canaries(canaries, spec.secret_val);
    canaries.usernames.push(spec.username.to_owned());
    if let Some(totp) = spec.totp {
        canaries.totp_seeds.push(totp.to_owned());
    }
    if let Some(note) = spec.notes {
        canaries.notes.push(note.to_owned());
    }
    if let Some((_, query)) = spec.uri.split_once('?') {
        canaries.query_tokens.push(query.to_owned());
    }
    items.push(InnerItem {
        id: spec.id.to_owned(),
        item_type: 1,
        folder_id: spec.folder.map(str::to_owned),
        name: spec.name.to_owned(),
        notes: spec.notes.map(str::to_owned),
        revision_date: spec.rev_date.map(str::to_owned),
        password_history: None,
        login: Some(InnerLogin {
            uris: vec![InnerUri {
                uri: Some(spec.uri.to_owned()),
            }],
            username: Some(spec.username.to_owned()),
            password: Some(spec.secret_val.to_owned()),
            totp: spec.totp.map(str::to_owned),
            password_revision_date: spec.rev_date.map(str::to_owned),
        }),
    });
}

fn add_generated_item(
    idx: u32,
    items: &mut Vec<InnerItem>,
    site_statuses: &mut BTreeMap<String, SiteStatus>,
    breached_low: &mut Vec<String>,
    canaries: &mut CanaryRegistry,
) {
    let id = format!("bw-item-{idx:03}");
    let host = format!("app{idx:02}.synth-cloud.test");
    let query_tok = format!("{}en=CANARY_Q_{idx:03}_SECRET", "tok");
    let uri = if idx.is_multiple_of(5) {
        format!("https://{host}/auth?{query_tok}")
    } else {
        format!("https://{host}/login")
    };
    let username = format!("synth_user_{idx:03}@canary.local.test");
    let password = match idx % 6 {
        0 => DUP_PASS_A.to_owned(),
        1 => format!("123456{idx:02}"),
        2 => format!("V7!qK9#mP2@xZ8$nR{idx:02}Lw"),
        3 => BREACHED_LOW_1.to_owned(),
        4 => format!("T9@vB4!fH6#cM2$kW{idx:02}Yp"),
        _ => format!("Q4#dL8!wN3@zX7$pJ{idx:02}Rt"),
    };
    let rev_date = match idx % 4 {
        0 => Some("2026-11-10T09:00:00Z".to_owned()),
        1 => Some("2024-03-15T12:00:00Z".to_owned()),
        2 => Some("2026-07-01T15:30:00Z".to_owned()),
        _ => Some("2023-08-20T08:45:00Z".to_owned()),
    };
    let site_status = match idx % 10 {
        7 => SiteStatus::Redirect,
        8 => SiteStatus::Dead,
        9 => SiteStatus::Unknown,
        _ => SiteStatus::Live,
    };
    let note = format!("CANARY_NOTE_{idx:03}_PRIVATE_RECOVERY_CODE");
    let totp = if idx.is_multiple_of(11) {
        Some(format!("JBSWY3DPEHPK3PXP{idx:04}"))
    } else {
        None
    };

    if idx % 6 == 3 {
        breached_low.push(password.clone());
    }
    site_statuses.insert(format!("https://{host}"), site_status);
    push_password_canaries(canaries, &password);
    canaries.usernames.push(username.clone());
    canaries.notes.push(note.clone());
    if idx.is_multiple_of(5) {
        canaries.query_tokens.push(query_tok);
    }
    if let Some(ref seed) = totp {
        canaries.totp_seeds.push(seed.clone());
    }

    items.push(InnerItem {
        id,
        item_type: 1,
        folder_id: Some("fld-std".to_owned()),
        name: format!("Synth App {idx:02}"),
        notes: Some(note),
        revision_date: rev_date.clone(),
        password_history: None,
        login: Some(InnerLogin {
            uris: vec![InnerUri { uri: Some(uri) }],
            username: Some(username),
            password: Some(password),
            totp,
            password_revision_date: rev_date,
        }),
    });
}
