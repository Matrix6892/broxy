//! End-to-end empirical benchmark harness on the 50-item synthetic corpus (CPU, 100% offline).

use crate::domain::bitwarden::PlaintextPolicy;
use crate::domain::corpus::{
    SYNTH_KDF_SALT, SYNTH_MASTER_PASSWORD, SYNTH_NOW_EPOCH_DAYS, build_synthetic_corpus_50,
};
use crate::domain::crypto::KdfParams;
use crate::domain::hibp::HibpStatus;
use crate::domain::organizer::{OrganizerSummary, run_organizer};
use crate::domain::types::LocalItemId;
use crate::shell::hibp_mock::MockHibpClient;
use crate::shell::importer::{
    ImportConfig, MockSiteProbe, StrictVault, generate_encrypted_export_v2, import_bitwarden_export,
};
use crate::shell::wal_matrix::{ScenarioOutcome, run_all_14_wal_scenarios};
use broxy_gate2d::domain::vault::{LocalBrowserAutofill, Pending};
use broxy_ru_pii::{LocalSink, TypedScopedCap};
use broxy_vault::SinkPolicy;
use serde::Serialize;
use std::fs;
use std::path::Path;
use std::time::Instant;

/// Complete JSON telemetry emitted by the `bitwarden-lab` CLI.
#[derive(Serialize)]
pub struct BenchReport {
    pub corpus_items: usize,
    pub pbkdf2_iterations: u32,
    pub argon2_memory_mib: u32,
    pub argon2_iterations: u32,
    pub argon2_parallelism: u32,
    pub pbkdf2_import_ms: f64,
    pub argon2_import_ms: f64,
    pub hibp_mock_scan_ms: f64,
    pub organizer_plan_ms: f64,
    pub vm_hwm_kib: u64,
    pub vm_hwm_mib: f64,
    pub unique_hibp_prefixes: usize,
    pub hibp_breached_count: usize,
    pub hibp_clean_count: usize,
    pub mlocked_vault_entries: usize,
    pub zero_leak_meta_hits: usize,
    pub zero_leak_debug_hits: usize,
    pub zero_leak_plan_hits: usize,
    pub subdomain_group_related_count: usize,
    pub exact_origin_cross_subdomain_rejected: bool,
    pub secret_handle_autofill_rejected: bool,
    pub organizer_summary: OrganizerSummary,
    pub wal_scenarios_passed: usize,
    pub wal_scenarios_total: usize,
    pub wal_scenarios: Vec<ScenarioOutcome>,
}

/// Runs the complete Wave 4 offline synthetic benchmark (Parts A, B, C, and D).
pub fn run_full_benchmark(wal_work_dir: &Path) -> Result<BenchReport, String> {
    let corpus = build_synthetic_corpus_50();
    let pbkdf2_iters = 600_000u32;
    let argon2_mem = 64u32;
    let argon2_iters = 3u32;
    let argon2_par = 4u32;

    let (pbkdf2_export, argon2_export) = build_benchmark_exports(
        &corpus.payload,
        pbkdf2_iters,
        argon2_iters,
        argon2_mem,
        argon2_par,
    )?;
    let probe = MockSiteProbe::from_map(corpus.site_statuses.clone());
    let cfg = ImportConfig {
        now_ms: 1_000,
        now_epoch_days: SYNTH_NOW_EPOCH_DAYS,
        plaintext_policy: PlaintextPolicy::Reject,
    };

    let (corpus_items, pbkdf2_import_ms) = measure_single_import(&pbkdf2_export, &probe, cfg)?;
    let (_argon_items, argon2_import_ms) = measure_single_import(&argon2_export, &probe, cfg)?;

    let mut vault = build_strict_vault()?;
    let mut hibp = MockHibpClient::from_breached_passwords(
        &corpus.breached_passwords_high,
        &corpus.breached_passwords_low,
    );
    let rep = import_bitwarden_export(
        &pbkdf2_export,
        SYNTH_MASTER_PASSWORD,
        &mut vault,
        Some(&mut hibp),
        &probe,
        cfg,
    )
    .map_err(|e| e.to_string())?;
    let hibp_mock_scan_ms = rep.hibp_scan_ms;

    let t3 = Instant::now();
    let organized = run_organizer(&rep.items).map_err(|e| e.to_string())?;
    let organizer_plan_ms = elapsed_ms(t3);

    let (zero_leak_meta_hits, zero_leak_debug_hits, zero_leak_plan_hits) =
        audit_zero_leaks(&corpus.canaries, &rep.items, &organized)?;
    let (subdomain_group_related_count, exact_origin_cross_subdomain_rejected) =
        verify_subdomain_vs_exact_origin(&rep.items, &organized.items, vault.vault_mut())?;
    let secret_handle_autofill_rejected = rep.items.first().is_some_and(|first| {
        TypedScopedCap::<LocalBrowserAutofill>::mint(vault.vault(), first.handle.inner().clone())
            .is_err()
    });
    let mlocked_vault_entries = rep.mlocked_vault_entries;
    let _ = vault.burn();

    let wal_scenarios = run_all_14_wal_scenarios(wal_work_dir)?;
    let wal_scenarios_passed = wal_scenarios.iter().filter(|s| s.overall.is_pass()).count();
    let wal_scenarios_total = wal_scenarios.len();
    let (hibp_breached_count, hibp_clean_count) = count_hibp_outcomes(&rep.items);
    let vm_hwm_kib = read_vm_hwm_kib();
    let vm_hwm_mib = f64::from(u32::try_from(vm_hwm_kib).unwrap_or(u32::MAX)) / 1024.0;

    Ok(BenchReport {
        corpus_items,
        pbkdf2_iterations: pbkdf2_iters,
        argon2_memory_mib: argon2_mem,
        argon2_iterations: argon2_iters,
        argon2_parallelism: argon2_par,
        pbkdf2_import_ms,
        argon2_import_ms,
        hibp_mock_scan_ms,
        organizer_plan_ms,
        vm_hwm_kib,
        vm_hwm_mib,
        unique_hibp_prefixes: rep.unique_hibp_prefixes,
        hibp_breached_count,
        hibp_clean_count,
        mlocked_vault_entries,
        zero_leak_meta_hits,
        zero_leak_debug_hits,
        zero_leak_plan_hits,
        subdomain_group_related_count,
        exact_origin_cross_subdomain_rejected,
        secret_handle_autofill_rejected,
        organizer_summary: organized.summary,
        wal_scenarios_passed,
        wal_scenarios_total,
        wal_scenarios,
    })
}

fn build_benchmark_exports(
    payload: &crate::domain::bitwarden::InnerVaultPayload,
    pbkdf2_iters: u32,
    argon2_iters: u32,
    argon2_mem: u32,
    argon2_par: u32,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let pbkdf2_kdf = KdfParams::pbkdf2(pbkdf2_iters).map_err(|e| e.to_string())?;
    let argon2_kdf =
        KdfParams::argon2id(argon2_iters, argon2_mem, argon2_par).map_err(|e| e.to_string())?;
    let pbkdf2 =
        generate_encrypted_export_v2(payload, SYNTH_MASTER_PASSWORD, SYNTH_KDF_SALT, pbkdf2_kdf)
            .map_err(|e| e.to_string())?;
    let argon2 =
        generate_encrypted_export_v2(payload, SYNTH_MASTER_PASSWORD, SYNTH_KDF_SALT, argon2_kdf)
            .map_err(|e| e.to_string())?;
    Ok((pbkdf2, argon2))
}

fn measure_single_import(
    raw_export: &[u8],
    probe: &MockSiteProbe,
    cfg: ImportConfig,
) -> Result<(usize, f64), String> {
    let mut vault = build_strict_vault()?;
    let start = Instant::now();
    let rep = import_bitwarden_export::<MockHibpClient, _>(
        raw_export,
        SYNTH_MASTER_PASSWORD,
        &mut vault,
        None,
        probe,
        cfg,
    )
    .map_err(|e| e.to_string())?;
    let ms = elapsed_ms(start);
    let _ = vault.burn();
    Ok((rep.items.len(), ms))
}

fn audit_zero_leaks(
    canaries: &crate::domain::corpus::CanaryRegistry,
    items: &[crate::domain::types::VaultItemMeta],
    organized: &crate::domain::organizer::OrganizerOutput,
) -> Result<(usize, usize, usize), String> {
    let meta_json = serde_json::to_string(items).map_err(|e| e.to_string())?;
    let debug_dump = format!("{items:?}");
    let plan_json = serde_json::to_string(organized).map_err(|e| e.to_string())?;
    Ok((
        canaries.count_leaks(&meta_json),
        canaries.count_leaks(&debug_dump),
        canaries.count_leaks(&plan_json),
    ))
}

fn count_hibp_outcomes(items: &[crate::domain::types::VaultItemMeta]) -> (usize, usize) {
    let breached = items
        .iter()
        .filter(|m| matches!(m.hibp_status, HibpStatus::Breached { .. }))
        .count();
    let clean = items
        .iter()
        .filter(|m| matches!(m.hibp_status, HibpStatus::Clean))
        .count();
    (breached, clean)
}

fn verify_subdomain_vs_exact_origin(
    meta: &[crate::domain::types::VaultItemMeta],
    organized: &[crate::domain::organizer::OrganizedItem],
    vault: &mut broxy_vault::Vault,
) -> Result<(usize, bool), String> {
    let first_id = LocalItemId::from_seq(1).map_err(|e| e.to_string())?;
    let related = organized
        .iter()
        .find(|item| item.item_id == first_id)
        .map_or(0, |item| item.suggestion.related);
    let mail_handle = meta
        .iter()
        .find(|item| item.item_id == first_id)
        .and_then(|item| item.exact_origin_handle.as_ref())
        .ok_or_else(|| "missing origin handle for item-0001".to_owned())?;

    let cap1 = TypedScopedCap::<LocalBrowserAutofill>::mint(vault, mail_handle.inner().clone())
        .map_err(|e| e.to_string())?;
    let cross_obs_rejected = Pending::bind(cap1, "https://mail.synth-corp.test".to_owned())
        .and_then(|p| p.authorize("https://id.synth-corp.test", vault, 1_005))
        .is_err();

    let cap2 = TypedScopedCap::<LocalBrowserAutofill>::mint(vault, mail_handle.inner().clone())
        .map_err(|e| e.to_string())?;
    let cross_bind_rejected = Pending::bind(cap2, "https://id.synth-corp.test".to_owned())
        .and_then(|p| p.authorize("https://id.synth-corp.test", vault, 1_006))
        .is_err();

    let cap3 = TypedScopedCap::<LocalBrowserAutofill>::mint(vault, mail_handle.inner().clone())
        .map_err(|e| e.to_string())?;
    let exact_ok = Pending::bind(cap3, "https://mail.synth-corp.test".to_owned())
        .and_then(|p| p.authorize("https://mail.synth-corp.test", vault, 1_007))
        .is_ok();

    Ok((
        related,
        cross_obs_rejected && cross_bind_rejected && exact_ok,
    ))
}

fn build_strict_vault() -> Result<StrictVault, String> {
    let sink = LocalBrowserAutofill::sink_id().map_err(|e| e.to_string())?;
    let policy = SinkPolicy::from_allowed([sink]);
    StrictVault::new(policy).map_err(|e| e.to_string())
}

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

fn read_vm_hwm_kib() -> u64 {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let num_str = rest.split_whitespace().next().unwrap_or("0");
            return num_str.parse::<u64>().unwrap_or(0);
        }
    }
    0
}
