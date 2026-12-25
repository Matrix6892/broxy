//! Exports all 3 workloads × 5 arms + naive-vs-append-only cache proof as JSON for `run_live_ab.py`.

use broxy_vault::{RefHandle, RefKind};
use broxy_wire_opt::{
    AliasKind, AppendOnlyAliaser, NaiveRenumberingAliaser, SYSTEM_PROMPT_PRIMER,
    TokenizationProfile, WorkloadId, build_workloads, compute_prefix_cache_metrics, evaluate_all,
    oracle_questions,
};
use serde::Serialize;

#[derive(Serialize)]
struct ExportBundle {
    tokenizer_note: String,
    cache_trap: CacheTrapExport,
    workloads: Vec<WorkloadMeta>,
    reports: Vec<broxy_wire_opt::ArmReport>,
}

#[derive(Serialize)]
struct CacheTrapExport {
    naive_renumbering: broxy_wire_opt::PrefixCacheMetrics,
    append_only: broxy_wire_opt::PrefixCacheMetrics,
    naive_dict_only_prefix_bytes: Vec<usize>,
    append_only_prefix_bytes: Vec<usize>,
}

#[derive(Serialize)]
struct WorkloadMeta {
    id: WorkloadId,
    slug: String,
    title_ru: String,
    entity_equivalences: Vec<EntityEquivalence>,
}

#[derive(Serialize)]
struct EntityEquivalence {
    logical_id: String,
    accepted_forms: Vec<String>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bundle = build_workloads();
    let reports = evaluate_all(&bundle)?;
    let cache_trap = build_cache_trap()?;
    let workloads = vec![
        WorkloadMeta {
            id: WorkloadId::HashUuid,
            slug: WorkloadId::HashUuid.slug().to_string(),
            title_ru: WorkloadId::HashUuid.title_ru().to_string(),
            entity_equivalences: Vec::new(),
        },
        WorkloadMeta {
            id: WorkloadId::Odata1c,
            slug: WorkloadId::Odata1c.slug().to_string(),
            title_ru: WorkloadId::Odata1c.title_ru().to_string(),
            entity_equivalences: Vec::new(),
        },
        WorkloadMeta {
            id: WorkloadId::MisClinical,
            slug: WorkloadId::MisClinical.slug().to_string(),
            title_ru: WorkloadId::MisClinical.title_ru().to_string(),
            entity_equivalences: vec![
                EntityEquivalence {
                    logical_id: "patient_1".to_string(),
                    accepted_forms: vec!["@M1".to_string(), "env_c301".to_string(), "c1000000-0000-4000-8000-000000000101".to_string()],
                },
                EntityEquivalence {
                    logical_id: "patient_2".to_string(),
                    accepted_forms: vec!["@M2".to_string(), "env_c302".to_string(), "c1000000-0000-4000-8000-000000000102".to_string()],
                },
            ],
        },
    ];
    let _ = oracle_questions(WorkloadId::HashUuid);
    let payload = ExportBundle {
        tokenizer_note: "tiktoken/tokenizers unavailable offline; using calibrated BPE pre-tokenization (o200k_calibrated_offline and cl100k_calibrated_offline)".to_string(),
        cache_trap,
        workloads,
        reports,
    };
    let json = serde_json::to_string_pretty(&payload)?;
    println!("{json}");
    Ok(())
}

fn ref_tok(kind: RefKind, hex_id: &str) -> Result<String, Box<dyn std::error::Error>> {
    Ok(RefHandle::build(kind, hex_id, &[])?.as_str().to_string())
}

fn build_cache_trap() -> Result<CacheTrapExport, Box<dyn std::error::Error>> {
    let sys = SYSTEM_PROMPT_PRIMER;
    let e1 = ref_tok(RefKind::Env, "a101")?;
    let e2 = ref_tok(RefKind::Env, "a102")?;
    let e3 = ref_tok(RefKind::Env, "a103")?;
    let e4 = ref_tok(RefKind::Env, "a104")?;
    let e5 = ref_tok(RefKind::Env, "a105")?;
    let b1 = ref_tok(RefKind::Env, "b201")?;
    let b2 = ref_tok(RefKind::Env, "b202")?;
    let b3 = ref_tok(RefKind::Env, "b203")?;
    let s1 = ref_tok(RefKind::Sha256, "d7b9209a1725")?;
    let s2 = ref_tok(RefKind::Sha256, "a4c18f029b73")?;
    let pad = " позиция=поставка_оборудования статус=проведен ставка=НДС20% комментарий=плановая_сверка_реестра_за_период";
    let turns = [
        format!("T1 {e1} {e2} {s1} {b1}") + &pad.repeat(6),
        format!("T2 {e2} {e2} {e2} {e3} {b2}") + &pad.repeat(5),
        format!("T3 {e3} {e3} {e3} {e3} {e4} {b3}") + &pad.repeat(5),
        format!("T4 {e4} {e4} {e4} {e4} {e4} {s2}") + &pad.repeat(5),
        format!("T5 {e5} {e5} {e5} {e5} {e5} {e5}") + &pad.repeat(5),
    ];
    let kind_for = |h: &RefHandle| match h.kind() {
        RefKind::Sha256 | RefKind::Hash | RefKind::Uuid => AliasKind::Hash,
        _ => {
            if h.lookup_key().starts_with("env_b") {
                AliasKind::BankAccount
            } else {
                AliasKind::Company
            }
        }
    };
    let mut naive = NaiveRenumberingAliaser::new();
    let mut naive_prompts = Vec::new();
    for t in &turns {
        naive_prompts.push(naive.push_turn_and_render(sys, t, kind_for)?);
    }
    let mut append = AppendOnlyAliaser::new();
    let mut append_prompts = Vec::new();
    let mut cumulative = format!("{sys}\n");
    for (idx, t) in turns.iter().enumerate() {
        let prev = append.ledger().len();
        let turn_num = u32::try_from(idx + 1)?;
        let encoded = append.encode_text(t, kind_for, turn_num)?;
        cumulative.push_str(&format!("\n[T{}]\n{encoded}\n", idx + 1));
        let delta = append.ledger_since(prev);
        if !delta.is_empty() {
            cumulative.push_str("NEW_ALIASES:");
            for b in delta {
                cumulative.push(' ');
                cumulative.push_str(b.token.as_str());
                cumulative.push('=');
                cumulative.push_str(&b.target.lookup_key());
            }
            cumulative.push('\n');
        }
        append_prompts.push(cumulative.clone());
    }
    let naive_m = compute_prefix_cache_metrics(&naive_prompts, TokenizationProfile::O200kCalibrated)?;
    let append_m = compute_prefix_cache_metrics(&append_prompts, TokenizationProfile::O200kCalibrated)?;
    let naive_dict_only_prefix_bytes = naive_m.per_turn.iter().map(|s| s.byte_lcp).collect();
    let append_only_prefix_bytes = append_m.per_turn.iter().map(|s| s.byte_lcp).collect();
    Ok(CacheTrapExport {
        naive_renumbering: naive_m,
        append_only: append_m,
        naive_dict_only_prefix_bytes,
        append_only_prefix_bytes,
    })
}
