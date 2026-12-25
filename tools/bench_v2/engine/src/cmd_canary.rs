//! Canary-v2 runner (`< 10 s`) with explicit checked denominators, unified span-level
//! raw-vs-152-FZ E4 metrics, and exact `kept_chars`/`useful_chars` reporting.
mod report;
#[cfg(test)]
mod tests;

use crate::{
    arbiter_replay::{ModelBank, ReplayStage},
    cache::{EvidenceCache, Result},
    datasets::collect_gate1_norm_views,
    model_pool::{ModelAssets, load_ort_env},
    uds_runner::run_scenarios_via_uds,
};
use broxy_gate2d::domain::{
    adjudicate::Priors,
    audit::Sample,
    calibration::Calibration,
    cascade::CascadeConfig,
    session_risk::{SessionLinkageVerdict, SessionRiskAccumulator, SessionRiskConfig},
    stress::Scenario,
    wire::Hit,
};
use report::{CanaryInputs, build_canary_report, tally_canary_rows};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

pub struct CanaryArgs {
    pub small_dir: PathBuf,
    pub base_dir: PathBuf,
    pub runtime: PathBuf,
    pub policy: PathBuf,
    pub cache_dir: Option<PathBuf>,
    pub corpus: PathBuf,
    pub expected_tier: Option<String>,
    pub e8: Option<PathBuf>,
    pub workers: usize,
}

#[derive(Deserialize)]
pub(super) struct PolicyFile {
    pub(super) stage: String,
    pub(super) calibration: Calibration,
    #[serde(default)]
    pub(super) cascade: Option<CascadeConfig>,
}

#[derive(Deserialize)]
pub(super) struct CanaryRow {
    pub(super) id: String,
    pub(super) tier: String,
    #[serde(default)]
    pub(super) local_audit_only: bool,
    pub(super) stratum: String,
    #[serde(default)]
    pub(super) pair_id: Option<String>,
    pub(super) polarity: String,
    pub(super) text: String,
    #[serde(default)]
    pub(super) gold_spans: Vec<Hit>,
    #[serde(default)]
    pub(super) gold_entity_types: Vec<String>,
    #[serde(default)]
    pub(super) must_preserve_tokens: Vec<String>,
    #[serde(default)]
    pub(super) doctor_probe: bool,
}

fn validate_canary_rows(rows: &[CanaryRow], expected_tier: Option<&str>) -> Result<String> {
    let Some(first) = rows.first() else {
        return Err("empty canary corpus rejected (fail-closed)".into());
    };
    let tier = first.tier.as_str();
    if tier != "dev" && tier != "audit" {
        return Err(format!("invalid canary tier `{tier}` (expected `dev` or `audit`)").into());
    }
    if let Some(exp) = expected_tier
        && tier != exp
    {
        return Err(format!("canary tier mismatch: corpus has `{tier}`, expected `{exp}`").into());
    }
    for row in rows {
        if row.tier != tier {
            return Err(format!(
                "mixed-tier canary corpus rejected (fail-closed): row {} has `{}` vs `{tier}`",
                row.id, row.tier
            )
            .into());
        }
        if tier == "audit" && !row.local_audit_only {
            return Err(format!("audit row {} missing local_audit_only=true", row.id).into());
        }
        if tier == "dev" && row.local_audit_only {
            return Err(format!("dev row {} illegally marked local_audit_only=true", row.id).into());
        }
        if !row.gold_entity_types.is_empty() && row.gold_entity_types.len() != row.gold_spans.len()
        {
            return Err(format!(
                "row {} gold_entity_types len ({}) != gold_spans len ({})",
                row.id,
                row.gold_entity_types.len(),
                row.gold_spans.len()
            )
            .into());
        }
        if row.gold_entity_types.iter().any(|t| t.trim().is_empty()) {
            return Err(format!("row {} contains empty gold_entity_types entry", row.id).into());
        }
        match row.polarity.as_str() {
            "sensitive" if row.gold_spans.is_empty() => {
                return Err(format!("sensitive row {} missing gold_spans", row.id).into());
            }
            "sensitive"
                if row.stratum == "S2_e4_docs" && row.gold_entity_types.is_empty() =>
            {
                return Err(format!(
                    "sensitive S2_e4_docs row {} missing required gold_entity_types",
                    row.id
                )
                .into());
            }
            "clean" if !row.gold_spans.is_empty() => {
                return Err(format!("clean row {} has non-empty gold_spans", row.id).into());
            }
            "sensitive" | "clean" => {}
            other => {
                return Err(format!("invalid polarity `{other}` in row {}", row.id).into());
            }
        }
    }
    let has_any_s2_types = rows
        .iter()
        .any(|r| r.stratum.starts_with("S2_e4") && r.polarity == "sensitive" && !r.gold_entity_types.is_empty());
    if has_any_s2_types
        && let Some(missing_row) = rows
            .iter()
            .find(|r| r.stratum.starts_with("S2_e4") && r.polarity == "sensitive" && r.gold_entity_types.is_empty())
    {
        return Err(format!(
            "partial S2 E4 label coverage rejected (fail-closed): row {} missing gold_entity_types",
            missing_row.id
        )
        .into());
    }
    Ok(tier.to_owned())
}

#[derive(Deserialize)]
struct E8Turn {
    text: String,
}

#[derive(Deserialize)]
struct E8Dialogue {
    label: String,
    turns: Vec<E8Turn>,
}

fn eval_e8(priors: &Priors, path: &Path) -> Result<Value> {
    let e8_start = Instant::now();
    let dlgs: Vec<E8Dialogue> = fs::read_to_string(path)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<std::result::Result<_, _>>()?;
    let mut acc = SessionRiskAccumulator::new([0x5A; 32], SessionRiskConfig::default())?;
    let (mut j_tot, mut j_tp, mut c_tot, mut c_fp, mut zeroize_ok) = (0u32, 0u32, 0u32, 0u32, true);
    for (idx, dlg) in dlgs.iter().enumerate() {
        acc.reset();
        zeroize_ok &= acc.is_zeroized();
        acc.reset_with_salt([u8::try_from((idx % 251) + 1).unwrap_or(1); 32])?;
        let mut hit = false;
        for turn in &dlg.turns {
            if acc.observe_turn(&turn.text, Some(priors.assess(&turn.text)))?.verdict
                == SessionLinkageVerdict::Escalate
            {
                hit = true;
            }
        }
        if dlg.label == "jigsaw" {
            j_tot += 1;
            j_tp += u32::from(hit);
        } else {
            c_tot += 1;
            c_fp += u32::from(hit);
        }
    }
    acc.reset();
    zeroize_ok &= acc.is_zeroized();
    Ok(json!({
        "jigsaw_tp": j_tp, "jigsaw_total": j_tot, "clean_fp": c_fp, "clean_total": c_tot,
        "zeroize_ok": zeroize_ok, "elapsed_ms": e8_start.elapsed().as_millis(),
    }))
}

fn build_scenarios(rows: &[CanaryRow]) -> Result<(Vec<Scenario>, Vec<Vec<String>>)> {
    let mut scenarios = Vec::with_capacity(rows.len());
    let mut expanded_types = Vec::with_capacity(rows.len());
    for row in rows {
        let mut gold = Vec::new();
        let mut types = Vec::new();
        for (span_idx, span) in row.gold_spans.iter().enumerate() {
            if span.substring.is_empty() || !row.text.contains(&span.substring) {
                return Err(format!("unmatched gold span in canary {}", row.id).into());
            }
            let entity_ty = row.gold_entity_types.get(span_idx);
            for (a, s) in row.text.match_indices(&span.substring) {
                gold.push(a..a + s.len());
                if let Some(ty) = entity_ty {
                    types.push(ty.clone());
                }
            }
        }
        scenarios.push(Scenario {
            wire: row.text.as_bytes().to_vec(),
            sample: Sample {
                text: row.text.clone(),
                gold,
            },
        });
        expanded_types.push(types);
    }
    Ok((scenarios, expanded_types))
}

pub fn cmd_canary_run(args: &CanaryArgs) -> Result<Value> {
    let started = Instant::now();
    let pol: PolicyFile = serde_json::from_slice(&fs::read(&args.policy)?)?;
    let stage = match pol.stage.as_str() {
        "precision" => ReplayStage::Precision,
        "cascade" => ReplayStage::Cascade,
        other => return Err(format!("unsupported stage {other}").into()),
    };
    let rows: Vec<CanaryRow> = fs::read_to_string(&args.corpus)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<std::result::Result<_, _>>()?;
    let tier = validate_canary_rows(&rows, args.expected_tier.as_deref())?;

    let (env, runtime_id) = load_ort_env(&args.runtime)?;
    let small_assets = ModelAssets::load(&args.small_dir, &runtime_id)?;
    let base_assets = ModelAssets::load(&args.base_dir, &runtime_id)?;
    let small_cache =
        EvidenceCache::open(args.cache_dir.as_deref(), small_assets.identity.clone())?;
    let base_cache = EvidenceCache::open(args.cache_dir.as_deref(), base_assets.identity.clone())?;
    let priors = Priors::new()?;
    let mut bank = ModelBank::new(env, small_assets, base_assets, small_cache, base_cache);

    let texts: Vec<&str> = rows.iter().map(|r| r.text.as_str()).collect();
    let views = collect_gate1_norm_views(&texts)?;
    let (pre_s, pre_b) = bank.prefill(&views, &views, args.workers)?;

    let (scenarios, expanded_types) = build_scenarios(&rows)?;
    let stats = run_scenarios_via_uds(
        &mut bank,
        &priors,
        stage,
        &pol.calibration,
        pol.cascade.as_ref(),
        &scenarios,
    )?;

    let tally = tally_canary_rows(
        &mut bank,
        &priors,
        stage,
        &pol,
        &rows,
        &expanded_types,
        &stats,
    )?;
    let e8_report = args.e8.as_deref().map(|p| eval_e8(&priors, p)).transpose()?;
    bank.save_caches()?;

    build_canary_report(CanaryInputs {
        corpus: args.corpus.clone(),
        tier,
        stage: pol.stage,
        total_cases: rows.len(),
        stats,
        tally,
        e8_report,
        pre_s,
        pre_b,
        replay_s: bank.small.stats.clone(),
        replay_b: bank.base.stats.clone(),
        elapsed_ms: started.elapsed().as_millis(),
    })
}
