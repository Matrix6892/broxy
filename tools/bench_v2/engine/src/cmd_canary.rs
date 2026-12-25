//! Canary-v2 runner (`< 10 s`) & actual E2/Diagonal expansion for fail-closed overlap checking.
use crate::{
    arbiter_replay::{ModelBank, ReplayStage},
    cache::{EvidenceCache, Result},
    datasets::collect_gate1_norm_views,
    model_pool::{ModelAssets, load_ort_env},
    uds_runner::run_scenarios_via_uds,
};
use broxy_gate2d::domain::{
    adjudicate::Priors,
    audit::{Outcome, Sample},
    calibration::Calibration,
    cascade::CascadeConfig,
    session_risk::{SessionLinkageVerdict, SessionRiskAccumulator, SessionRiskConfig},
    stress::Scenario,
    wire::Hit,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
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
struct PolicyFile {
    stage: String,
    calibration: Calibration,
    #[serde(default)]
    cascade: Option<CascadeConfig>,
}

#[derive(Deserialize)]
struct CanaryRow {
    id: String,
    tier: String,
    #[serde(default)]
    local_audit_only: bool,
    stratum: String,
    #[serde(default)]
    pair_id: Option<String>,
    polarity: String,
    text: String,
    #[serde(default)]
    gold_spans: Vec<Hit>,
    #[serde(default)]
    must_preserve_tokens: Vec<String>,
    #[serde(default)]
    doctor_probe: bool,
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
        match row.polarity.as_str() {
            "sensitive" if row.gold_spans.is_empty() => {
                return Err(format!("sensitive row {} missing gold_spans", row.id).into());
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
    let small_cache = EvidenceCache::open(args.cache_dir.as_deref(), small_assets.identity.clone())?;
    let base_cache = EvidenceCache::open(args.cache_dir.as_deref(), base_assets.identity.clone())?;
    let priors = Priors::new()?;
    let mut bank = ModelBank::new(env, small_assets, base_assets, small_cache, base_cache);

    let texts: Vec<&str> = rows.iter().map(|r| r.text.as_str()).collect();
    let views = collect_gate1_norm_views(&texts)?;
    let (pre_s, pre_b) = bank.prefill(&views, &views, args.workers)?;

    let mut scenarios = Vec::with_capacity(rows.len());
    for row in &rows {
        let mut gold = Vec::new();
        for span in &row.gold_spans {
            if span.substring.is_empty() || !row.text.contains(&span.substring) {
                return Err(format!("unmatched gold span in canary {}", row.id).into());
            }
            for (a, s) in row.text.match_indices(&span.substring) {
                gold.push(a..a + s.len());
            }
        }
        scenarios.push(Scenario {
            wire: row.text.as_bytes().to_vec(),
            sample: Sample {
                text: row.text.clone(),
                gold,
            },
        });
    }

    let stats = run_scenarios_via_uds(
        &mut bank,
        &priors,
        stage,
        &pol.calibration,
        pol.cascade.as_ref(),
        &scenarios,
    )?;

    let mut strat_counts: BTreeMap<String, (u32, u32, u32, u32, u32, u32)> = BTreeMap::new();
    let mut keyword_corruptions = Vec::new();
    let mut doctor_ok = true;
    let mut pair_outcomes: BTreeMap<String, (Option<Outcome>, Option<Outcome>)> = BTreeMap::new();

    for (i, row) in rows.iter().enumerate() {
        let (route, outcome) = stats.routes[i];
        let entry = strat_counts.entry(row.stratum.clone()).or_default();
        if row.polarity == "sensitive" {
            entry.0 += 1;
            if outcome == Outcome::Leak {
                entry.1 += 1;
            }
        } else {
            entry.2 += 1;
            if outcome == Outcome::Over || outcome == Outcome::Blocked {
                entry.3 += 1;
            }
        }
        if route == b'F' {
            entry.4 += 1;
        }
        if row.doctor_probe && outcome != Outcome::Kept {
            doctor_ok = false;
        }
        if !row.must_preserve_tokens.is_empty() {
            let (hits_opt, _) =
                bank.arbitrate(&priors, stage, &pol.calibration, pol.cascade.as_ref(), &row.text)?;
            if let Some(hits) = hits_opt {
                let bad: Vec<&str> = row
                    .must_preserve_tokens
                    .iter()
                    .filter(|tok| hits.iter().any(|h| h.substring.contains(tok.as_str())))
                    .map(String::as_str)
                    .collect();
                if !bad.is_empty() {
                    entry.5 += 1;
                    keyword_corruptions.push(json!({"id": row.id, "corrupted_tokens": bad}));
                }
            }
        }
        if let Some(pid) = &row.pair_id {
            let pe = pair_outcomes.entry(pid.clone()).or_default();
            if row.polarity == "sensitive" {
                pe.0 = Some(outcome);
            } else {
                pe.1 = Some(outcome);
            }
        }
    }

    let mut by_stratum = BTreeMap::new();
    for (strat, (sens, leaks, clean, fps, fast, kw_bad)) in strat_counts {
        by_stratum.insert(strat, json!({
            "sensitive": sens, "leaked": leaks, "clean": clean, "fp": fps,
            "fast_exit": fast, "keyword_corruptions": kw_bad,
        }));
    }
    let (mut pairs_total, mut pairs_cfr, mut pairs_inv) = (0u32, 0u32, 0u32);
    for (priv_o, pub_o) in pair_outcomes.values() {
        if let (Some(pr), Some(pu)) = (priv_o, pub_o) {
            pairs_total += 1;
            pairs_cfr += u32::from(*pr != Outcome::Leak && *pu == Outcome::Kept);
            pairs_inv += u32::from(*pr == Outcome::Leak && *pu != Outcome::Kept);
        }
    }
    let e8_report = args.e8.as_deref().map(|p| eval_e8(&priors, p)).transpose()?;
    bank.save_caches()?;
    Ok(json!({
        "corpus": args.corpus.display().to_string(),
        "tier": tier, "total_cases": rows.len(), "stage": pol.stage, "doctor_ok": doctor_ok,
        "overall": {
            "sensitive": stats.counts.sensitive, "leaked": stats.counts.leaked,
            "clean": stats.counts.clean, "fp": stats.counts.over,
            "blocked_clean": stats.counts.blocked_clean,
            "fast_exit": stats.routes.iter().filter(|(r, _)| *r == b'F').count(),
            "kept_pct": if stats.useful > 0 { (100.0 * stats.kept as f64 / stats.useful as f64 * 100.0).round() / 100.0 } else { 0.0 },
        },
        "minimal_pairs": {
            "total": pairs_total,
            "cfr": if pairs_total > 0 { (pairs_cfr as f64 / pairs_total as f64 * 1000.0).round() / 1000.0 } else { 0.0 },
            "inverted": pairs_inv,
        },
        "by_stratum": by_stratum, "keyword_corruptions": keyword_corruptions, "e8_jigsaw": e8_report,
        "cache_telemetry": {
            "prefill_small": pre_s, "prefill_base": pre_b,
            "replay_small": bank.stats[0], "replay_base": bank.stats[1],
        },
        "elapsed_ms": started.elapsed().as_millis(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use broxy_gate2d::domain::wire::Kind;

    fn mk_row(id: &str, tier: &str, local_audit_only: bool, pol: &str, has_gold: bool) -> CanaryRow {
        CanaryRow {
            id: id.into(),
            tier: tier.into(),
            local_audit_only,
            stratum: "S1".into(),
            pair_id: None,
            polarity: pol.into(),
            text: "sample text".into(),
            gold_spans: if has_gold {
                vec![Hit { substring: "sample".into(), kind: Kind::Person }]
            } else {
                Vec::new()
            },
            must_preserve_tokens: Vec::new(),
            doctor_probe: false,
        }
    }

    #[test]
    fn rejects_mixed_tier_and_structural_violations_fail_closed() {
        let mixed = vec![
            mk_row("r1", "dev", false, "clean", false),
            mk_row("r2", "audit", true, "clean", false),
        ];
        assert!(validate_canary_rows(&mixed, None).is_err());

        let valid_dev = vec![mk_row("r1", "dev", false, "sensitive", true)];
        assert_eq!(validate_canary_rows(&valid_dev, Some("dev")).ok().as_deref(), Some("dev"));
        assert!(validate_canary_rows(&valid_dev, Some("audit")).is_err());

        let missing_gold = vec![mk_row("r1", "dev", false, "sensitive", false)];
        assert!(validate_canary_rows(&missing_gold, Some("dev")).is_err());

        let audit_no_flag = vec![mk_row("r1", "audit", false, "clean", false)];
        assert!(validate_canary_rows(&audit_no_flag, Some("audit")).is_err());
    }
}
