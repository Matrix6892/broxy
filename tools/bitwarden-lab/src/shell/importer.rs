//! Zero-secret-exposure Bitwarden v2 importer strictly bounded inside `broxy-vault` (`MlockPolicy::Strict`).

mod vault_guard;

pub use vault_guard::{MockSiteProbe, SiteProbe, StrictVault};

use crate::domain::bitwarden::{
    ExportError, InnerVaultPayload, PlaintextPolicy, build_encrypted_export, decrypt_export_bytes,
};
use crate::domain::crypto::KdfParams;
use crate::domain::hibp::{
    HibpRangeRequest, HibpStatus, Sha1Prefix, evaluate_hibp_range_group,
    sha1_hex_upper_zeroizing, split_sha1_prefix_suffix,
};
use crate::domain::origin::{classify_account, parse_origin_metadata};
use crate::domain::types::{
    LocalItemId, StrengthBucket, TypeError, VaultItemMeta, classify_age,
};
use crate::shell::hibp_mock::HibpRangeClient;
use broxy_vault::{MlockPolicy, MlockedBuffer, VaultError};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::BTreeMap;
use std::fmt;
use std::time::Instant;
use zeroize::Zeroizing;

/// Configuration arguments injected into the importer (time & plaintext policy).
#[derive(Debug, Clone, Copy)]
pub struct ImportConfig {
    pub now_ms: u64,
    pub now_epoch_days: i64,
    pub plaintext_policy: PlaintextPolicy,
}

/// Non-secret summary and allowlist metadata emitted by the Vault import boundary.
#[derive(Debug, Clone)]
pub struct ImportReport {
    pub items: Vec<VaultItemMeta>,
    pub skipped_non_login: usize,
    pub skipped_empty_password: usize,
    pub unique_hibp_prefixes: usize,
    pub hibp_scan_ms: f64,
    pub mlocked_vault_entries: usize,
}

/// Errors returned by the Vault-bounded Bitwarden importer.
#[derive(Debug)]
pub enum ImportError {
    Export(ExportError),
    Vault(VaultError),
    Type(TypeError),
    StrictMlockRequired,
    InnerJsonMalformed,
    ReuseGroupOverflow,
    EntropyFailed,
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Export(err) => write!(f, "export error: {err}"),
            Self::Vault(err) => write!(f, "vault error: {err}"),
            Self::Type(err) => write!(f, "type error: {err}"),
            Self::StrictMlockRequired => {
                f.write_str("target Vault must enforce MlockPolicy::Strict")
            }
            Self::InnerJsonMalformed => f.write_str("decrypted Bitwarden payload JSON malformed"),
            Self::ReuseGroupOverflow => f.write_str("reuse group counter overflow"),
            Self::EntropyFailed => f.write_str("OS entropy generation failed"),
        }
    }
}

impl std::error::Error for ImportError {}

struct PendingHibpCheck {
    item_index: usize,
    prefix: Sha1Prefix,
    suffix: Zeroizing<[u8; 35]>,
}

/// Generates a Bitwarden `passwordProtected` JSON v2 export using CSPRNG IVs.
pub fn generate_encrypted_export_v2(
    payload: &InnerVaultPayload,
    master_password: &[u8],
    salt: &str,
    kdf: KdfParams,
) -> Result<Vec<u8>, ImportError> {
    let rng = SystemRandom::new();
    let mut val_iv = [0u8; 16];
    let mut data_iv = [0u8; 16];
    rng.fill(&mut val_iv)
        .map_err(|_| ImportError::EntropyFailed)?;
    rng.fill(&mut data_iv)
        .map_err(|_| ImportError::EntropyFailed)?;
    build_encrypted_export(
        payload,
        master_password,
        salt,
        kdf,
        "7d9f1b2c-4a6e-4f08-9b31-5c2a8e1d7f04",
        val_iv,
        data_iv,
    )
    .map_err(ImportError::Export)
}

/// Imports a Bitwarden `passwordProtected` JSON v2 export strictly inside the `Vault` boundary:
/// - Decrypts into `Zeroizing<Vec<u8>>` -> page-locked `MlockedBuffer` (`MlockPolicy::Strict`).
/// - Places raw passwords and TOTP seeds immediately into `Vault::put(RefKind::Secret, ...)`.
/// - Runs `zxcvbn` and SHA-1 prefix-deduplicated HIBP checks strictly inside the boundary.
/// - Zeroizes and drops all plaintext, digests, and suffixes before emitting `VaultItemMeta`.
pub fn import_bitwarden_export<C: HibpRangeClient, P: SiteProbe>(
    raw_export: &[u8],
    master_password: &[u8],
    vault: &mut StrictVault,
    hibp_client: Option<&mut C>,
    site_probe: &P,
    cfg: ImportConfig,
) -> Result<ImportReport, ImportError> {
    vault.vault().ensure_active().map_err(ImportError::Vault)?;
    let plain_vec = decrypt_export_bytes(raw_export, master_password, cfg.plaintext_policy)
        .map_err(ImportError::Export)?;
    let mut mlocked_json =
        MlockedBuffer::try_new(&plain_vec, MlockPolicy::Strict).map_err(ImportError::Vault)?;
    drop(plain_vec);

    let payload: InnerVaultPayload = serde_json::from_slice(mlocked_json.as_bytes())
        .map_err(|_| ImportError::InnerJsonMalformed)?;
    mlocked_json.burn();

    let folders: BTreeMap<String, String> = payload
        .folders
        .iter()
        .map(|f| (f.id.clone(), f.name.clone()))
        .collect();

    let mut acc = ImportAccumulator {
        items: Vec::with_capacity(payload.items.len()),
        reuse_groups: BTreeMap::new(),
        hibp_checks: Vec::new(),
        hibp_hash_ms: 0.0,
        skipped_non_login: 0,
        skipped_empty_password: 0,
    };
    let want_hibp = hibp_client.is_some();

    for item in &payload.items {
        import_single_item(
            item,
            &folders,
            vault,
            site_probe,
            cfg,
            want_hibp,
            &mut acc,
        )?;
    }

    // Drop and zeroize the entire decrypted Bitwarden payload before any external HIBP lookup.
    drop(payload);

    let (unique_hibp_prefixes, hibp_scan_ms) = match hibp_client {
        Some(client) => {
            let start = Instant::now();
            let prefixes = run_deduplicated_hibp_scan(client, &acc.hibp_checks, &mut acc.items);
            let ms = acc.hibp_hash_ms + start.elapsed().as_secs_f64() * 1000.0;
            (prefixes, ms)
        }
        None => (0, 0.0),
    };
    drop(acc.hibp_checks);

    let stats = vault.stats();
    if stats.mlocked_entries != stats.live_entries {
        return Err(ImportError::StrictMlockRequired);
    }
    Ok(ImportReport {
        items: acc.items,
        skipped_non_login: acc.skipped_non_login,
        skipped_empty_password: acc.skipped_empty_password,
        unique_hibp_prefixes,
        hibp_scan_ms,
        mlocked_vault_entries: stats.mlocked_entries,
    })
}

struct ImportAccumulator {
    items: Vec<VaultItemMeta>,
    reuse_groups: BTreeMap<String, u64>,
    hibp_checks: Vec<PendingHibpCheck>,
    hibp_hash_ms: f64,
    skipped_non_login: usize,
    skipped_empty_password: usize,
}

fn import_single_item<P: SiteProbe>(
    item: &crate::domain::bitwarden::InnerItem,
    folders: &BTreeMap<String, String>,
    vault: &mut StrictVault,
    site_probe: &P,
    cfg: ImportConfig,
    want_hibp: bool,
    acc: &mut ImportAccumulator,
) -> Result<(), ImportError> {
    if item.item_type != 1 {
        acc.skipped_non_login += 1;
        return Ok(());
    }
    let Some(login) = item.login.as_ref() else {
        acc.skipped_non_login += 1;
        return Ok(());
    };
    let Some(pw) = login.password.as_deref().filter(|p| !p.is_empty()) else {
        acc.skipped_empty_password += 1;
        return Ok(());
    };

    let totp_opt = login
        .totp
        .as_deref()
        .filter(|t| !t.is_empty())
        .map(str::as_bytes);
    let first_uri = login
        .uris
        .iter()
        .find_map(|u| u.uri.as_deref())
        .unwrap_or("");
    let parsed_origin = parse_origin_metadata(first_uri);
    let exact_origin_bytes = parsed_origin.exact_origin.as_deref().map(str::as_bytes);

    // Atomic per-item admission: either ALL entries (password, optional TOTP, optional exact origin)
    // fit and lock cleanly, or ZERO new entries from this item are written to the vault.
    let vaulted = vault.put_item_atomic(pw.as_bytes(), totp_opt, exact_origin_bytes, cfg.now_ms)?;
    let handle = vaulted.secret;
    let has_totp = vaulted.has_totp;
    let exact_origin_handle = vaulted.origin;

    let next_group =
        u64::try_from(acc.reuse_groups.len()).map_err(|_| ImportError::ReuseGroupOverflow)?;
    let reuse_group = *acc
        .reuse_groups
        .entry(handle.inner().lookup_key())
        .or_insert(next_group);

    // Run zxcvbn strictly inside the Vault boundary; retain only the coarse StrengthBucket.
    let strength_bucket = StrengthBucket::from_zxcvbn(zxcvbn::zxcvbn(pw, &[]).score());

    let folder_name = item
        .folder_id
        .as_deref()
        .and_then(|id| folders.get(id).map(String::as_str));
    let account_class = classify_account(
        parsed_origin.etld_plus_one.as_deref(),
        folder_name,
        has_totp,
    );
    let site_status = site_probe.probe(
        parsed_origin.exact_origin.as_deref(),
        parsed_origin.etld_plus_one.as_deref(),
    );
    let age_bucket = classify_age(
        login.password_revision_date.as_deref(),
        item.revision_date.as_deref(),
        cfg.now_epoch_days,
    );

    let item_index = acc.items.len();
    if want_hibp {
        let hash_start = Instant::now();
        let hex = sha1_hex_upper_zeroizing(pw.as_bytes());
        if let Ok((prefix, suffix)) = split_sha1_prefix_suffix(&hex) {
            acc.hibp_checks.push(PendingHibpCheck {
                item_index,
                prefix,
                suffix,
            });
        }
        acc.hibp_hash_ms += hash_start.elapsed().as_secs_f64() * 1000.0;
    }

    let seq = u32::try_from(item_index + 1).map_err(|_| ImportError::ReuseGroupOverflow)?;
    let local_id = LocalItemId::from_seq(seq).map_err(ImportError::Type)?;
    acc.items.push(VaultItemMeta {
        item_id: local_id,
        handle,
        etld_plus_one: parsed_origin.etld_plus_one,
        exact_origin_handle,
        reuse_group,
        strength_bucket,
        age_bucket,
        has_totp,
        account_class,
        site_status,
        hibp_status: HibpStatus::Unchecked,
    });
    Ok(())
}

/// Groups pending HIBP checks by 5-hex SHA-1 prefix so each prefix response is fetched ONCE,
/// parsed ONCE across all items in that prefix group, and dropped immediately before fetching
/// the next prefix (peak response RAM = 1 range body).
fn run_deduplicated_hibp_scan<C: HibpRangeClient>(
    client: &mut C,
    checks: &[PendingHibpCheck],
    items: &mut [VaultItemMeta],
) -> usize {
    let mut by_prefix: BTreeMap<Sha1Prefix, Vec<&PendingHibpCheck>> = BTreeMap::new();
    for check in checks {
        by_prefix.entry(check.prefix).or_default().push(check);
    }
    let unique_count = by_prefix.len();
    for (prefix, group) in by_prefix {
        let req = HibpRangeRequest::new(prefix);
        let suffixes: Vec<&[u8; 35]> = group.iter().map(|c| &*c.suffix).collect();
        let statuses = match client.fetch_range(&req) {
            Ok(body) => {
                let res = evaluate_hibp_range_group(&body, None, &suffixes);
                drop(body);
                res
            }
            Err(_) => vec![HibpStatus::Unavailable; group.len()],
        };
        for (check, status) in group.iter().zip(statuses) {
            if let Some(meta) = items.get_mut(check.item_index) {
                meta.hibp_status = status;
            }
        }
    }
    unique_count
}
