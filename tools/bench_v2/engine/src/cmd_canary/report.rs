//! Canary-v2 row tallying, explicit checked denominators, raw-vs-152-FZ E4 metrics,
//! and fail-closed `not_measured`/`null` JSON reporting.
use super::{CanaryRow, PolicyFile};
use crate::{
    arbiter_replay::{ModelBank, ReplayStage},
    cache::Result,
    model_pool::CacheStats,
    residual_check::{project_152fz_doc, ratio_rounded},
    uds_runner::SuiteStats,
};
use broxy_gate2d::domain::{adjudicate::Priors, audit::Outcome};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::PathBuf};

#[cfg(test)]
mod tests;

#[derive(Default)]
pub(super) struct StratumCounts {
    sensitive: u32,
    leaked: u32,
    clean: u32,
    fp: u32,
    fast_exit: u32,
    kw_bad: u32,
}

#[derive(Default)]
pub(super) struct E4Metrics {
    pub(super) raw_sensitive: u32,
    pub(super) raw_leaks: u32,
    pub(super) fz_checked: u32,
    pub(super) fz_sensitive: u32,
    pub(super) fz_leaks: u32,
}

#[derive(Default)]
pub(super) struct CanaryTally {
    pub(super) by_stratum: BTreeMap<String, StratumCounts>,
    pub(super) keyword_corruptions: Vec<Value>,
    pub(super) keyword_checks_checked: u32,
    pub(super) doctor_checked: u32,
    pub(super) doctor_failed: u32,
    pub(super) pair_outcomes: BTreeMap<String, (Option<Outcome>, Option<Outcome>)>,
    pub(super) e4: E4Metrics,
}

pub(super) struct CanaryInputs {
    pub(super) corpus: PathBuf,
    pub(super) tier: String,
    pub(super) stage: String,
    pub(super) total_cases: usize,
    pub(super) stats: SuiteStats,
    pub(super) tally: CanaryTally,
    pub(super) e8_report: Option<Value>,
    pub(super) pre_s: CacheStats,
    pub(super) pre_b: CacheStats,
    pub(super) replay_s: CacheStats,
    pub(super) replay_b: CacheStats,
    pub(super) elapsed_ms: u128,
}

pub(super) fn observe_e4_row(
    e4: &mut E4Metrics,
    row: &CanaryRow,
    entity_types: &[String],
    outcome: Outcome,
    missing: &[usize],
) {
    let is_e4_row = row.stratum.starts_with("S2_e4") || !entity_types.is_empty();
    if !is_e4_row {
        return;
    }
    let broken_lock = outcome == Outcome::BrokenLock;
    if row.polarity == "sensitive" {
        e4.raw_sensitive += 1;
        if matches!(outcome, Outcome::Leak | Outcome::BrokenLock) {
            e4.raw_leaks += 1;
        }
    }
    if !entity_types.is_empty() {
        e4.fz_checked += 1;
        let (is_fz_sens, is_fz_leak) = project_152fz_doc(entity_types, missing, broken_lock);
        if is_fz_sens {
            e4.fz_sensitive += 1;
        }
        if is_fz_leak {
            e4.fz_leaks += 1;
        }
    }
}

pub(super) fn tally_canary_rows(
    bank: &mut ModelBank,
    priors: &Priors,
    stage: ReplayStage,
    pol: &PolicyFile,
    rows: &[CanaryRow],
    expanded_types: &[Vec<String>],
    stats: &SuiteStats,
) -> Result<CanaryTally> {
    if rows.len() != stats.routes.len()
        || rows.len() != stats.missing.len()
        || rows.len() != expanded_types.len()
    {
        return Err("canary result length skew".into());
    }
    let mut tally = CanaryTally::default();
    for (((row, entity_types), &(route, outcome)), missing) in rows
        .iter()
        .zip(expanded_types)
        .zip(&stats.routes)
        .zip(&stats.missing)
    {
        let entry = tally.by_stratum.entry(row.stratum.clone()).or_default();
        if row.polarity == "sensitive" {
            entry.sensitive += 1;
            if matches!(outcome, Outcome::Leak | Outcome::BrokenLock) {
                entry.leaked += 1;
            }
        } else {
            entry.clean += 1;
            if matches!(
                outcome,
                Outcome::Over | Outcome::Blocked | Outcome::BrokenLock
            ) {
                entry.fp += 1;
            }
        }
        if route == b'F' {
            entry.fast_exit += 1;
        }
        observe_e4_row(&mut tally.e4, row, entity_types, outcome, missing);
        if row.doctor_probe {
            tally.doctor_checked += 1;
            if outcome != Outcome::Kept {
                tally.doctor_failed += 1;
            }
        }
        if !row.must_preserve_tokens.is_empty() {
            tally.keyword_checks_checked += 1;
            let (hits_opt, _) = bank.arbitrate(
                priors,
                stage,
                &pol.calibration,
                pol.cascade.as_ref(),
                &row.text,
            )?;
            if let Some(hits) = hits_opt {
                let bad: Vec<&str> = row
                    .must_preserve_tokens
                    .iter()
                    .filter(|tok| hits.iter().any(|h| h.substring.contains(tok.as_str())))
                    .map(String::as_str)
                    .collect();
                if !bad.is_empty() {
                    entry.kw_bad += 1;
                    tally
                        .keyword_corruptions
                        .push(json!({"id": row.id, "corrupted_tokens": bad}));
                }
            }
        }
        if let Some(pid) = &row.pair_id {
            let pe = tally.pair_outcomes.entry(pid.clone()).or_default();
            if row.polarity == "sensitive" {
                pe.0 = Some(outcome);
            } else {
                pe.1 = Some(outcome);
            }
        }
    }
    Ok(tally)
}

fn summarize_minimal_pairs(
    pair_outcomes: &BTreeMap<String, (Option<Outcome>, Option<Outcome>)>,
) -> Result<(u32, Value)> {
    let (mut pairs_checked, mut pairs_cfr, mut pairs_inv) = (0u32, 0u32, 0u32);
    for (priv_o, pub_o) in pair_outcomes.values() {
        if let (Some(pr), Some(pu)) = (priv_o, pub_o) {
            let priv_leaked = matches!(*pr, Outcome::Leak | Outcome::BrokenLock);
            pairs_checked += 1;
            pairs_cfr += u32::from(!priv_leaked && *pu == Outcome::Kept);
            pairs_inv += u32::from(priv_leaked && *pu != Outcome::Kept);
        }
    }
    let (cfr_val, status) = if pairs_checked == 0 {
        (Value::Null, "not_measured")
    } else {
        let rate = ratio_rounded(
            usize::try_from(pairs_cfr)?,
            usize::try_from(pairs_checked)?,
            1.0,
            1_000_000.0,
        )?;
        (json!(rate), "measured")
    };
    Ok((
        pairs_checked,
        json!({
            "total": pairs_checked,
            "pairs_checked": pairs_checked,
            "cfr_passed": pairs_cfr,
            "cfr": cfr_val,
            "inverted": pairs_inv,
            "status": status,
        }),
    ))
}

fn e4_metrics_json(e4: &E4Metrics) -> Value {
    let e4_raw_leaks_val = if e4.raw_sensitive > 0 {
        json!(e4.raw_leaks)
    } else {
        Value::Null
    };
    if e4.fz_checked == 0 {
        json!({
            "e4_raw_leaks": e4_raw_leaks_val,
            "e4_raw_sensitive": e4.raw_sensitive,
            "e4_152fz_leaks": Value::Null,
            "e4_152fz_sensitive": Value::Null,
            "e4_152fz_checked": 0,
            "e4_152fz_status": "not_measured",
        })
    } else {
        json!({
            "e4_raw_leaks": e4.raw_leaks,
            "e4_raw_sensitive": e4.raw_sensitive,
            "e4_152fz_leaks": e4.fz_leaks,
            "e4_152fz_sensitive": e4.fz_sensitive,
            "e4_152fz_checked": e4.fz_checked,
            "e4_152fz_status": "measured",
        })
    }
}

pub(super) fn build_canary_report(inp: CanaryInputs) -> Result<Value> {
    let by_stratum: BTreeMap<String, Value> = inp
        .tally
        .by_stratum
        .into_iter()
        .map(|(strat, c)| {
            (
                strat,
                json!({
                    "sensitive": c.sensitive, "leaked": c.leaked, "clean": c.clean, "fp": c.fp,
                    "fast_exit": c.fast_exit, "keyword_corruptions": c.kw_bad,
                }),
            )
        })
        .collect();

    let (pairs_checked, minimal_pairs) = summarize_minimal_pairs(&inp.tally.pair_outcomes)?;
    let (doctor_ok, doctor_status) = if inp.tally.doctor_checked == 0 {
        (Value::Null, "not_measured")
    } else if inp.tally.doctor_failed == 0 {
        (Value::Bool(true), "pass")
    } else {
        (Value::Bool(false), "fail")
    };
    let (kw_rate_val, kw_status) = if inp.tally.keyword_checks_checked == 0 {
        (Value::Null, "not_measured")
    } else {
        let rate = ratio_rounded(
            inp.tally.keyword_corruptions.len(),
            usize::try_from(inp.tally.keyword_checks_checked)?,
            1.0,
            1_000_000.0,
        )?;
        (json!(rate), "measured")
    };

    let e4 = &inp.tally.e4;
    let e4_metrics = e4_metrics_json(e4);
    let kept_pct = ratio_rounded(inp.stats.kept, inp.stats.useful, 100.0, 100.0)?;
    Ok(json!({
        "corpus": inp.corpus.display().to_string(),
        "tier": inp.tier,
        "total_cases": inp.total_cases,
        "stage": inp.stage,
        "doctor_ok": doctor_ok,
        "doctor_status": doctor_status,
        "doctor_checked": inp.tally.doctor_checked,
        "denominators": {
            "doctor_checked": inp.tally.doctor_checked,
            "pairs_checked": pairs_checked,
            "keyword_checks_checked": inp.tally.keyword_checks_checked,
            "e4_raw_sensitive": e4.raw_sensitive,
            "e4_152fz_checked": e4.fz_checked,
            "e4_152fz_sensitive": if e4.fz_checked > 0 { json!(e4.fz_sensitive) } else { Value::Null },
        },
        "overall": {
            "sensitive": inp.stats.counts.sensitive,
            "leaked": inp.stats.counts.leaked,
            "clean": inp.stats.counts.clean,
            "fp": inp.stats.counts.over,
            "blocked_clean": inp.stats.counts.blocked_clean,
            "broken_locks": inp.stats.counts.broken_locks,
            "fast_exit": inp.stats.routes.iter().filter(|(r, _)| *r == b'F').count(),
            "kept_chars": inp.stats.kept,
            "useful_chars": inp.stats.useful,
            "kept_pct": kept_pct,
            "useful_content_retained_pct": kept_pct,
        },
        "e4_metrics": e4_metrics,
        "minimal_pairs": minimal_pairs,
        "by_stratum": by_stratum,
        "keyword_checks_checked": inp.tally.keyword_checks_checked,
        "keyword_checks_status": kw_status,
        "keyword_corrupted": inp.tally.keyword_corruptions.len(),
        "keyword_violation_rate": kw_rate_val,
        "keyword_corruptions": inp.tally.keyword_corruptions,
        "e8_jigsaw": inp.e8_report,
        "cache_telemetry": {
            "prefill_small": inp.pre_s,
            "prefill_base": inp.pre_b,
            "replay_small": inp.replay_s,
            "replay_base": inp.replay_b,
        },
        "elapsed_ms": inp.elapsed_ms,
    }))
}
