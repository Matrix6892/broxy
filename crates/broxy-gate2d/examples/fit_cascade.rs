//! Strict no-leakage CRC calibration for `Stage::Cascade` on historical R3 `val.jsonl`
//! + `calibration-clean-r4.tsv` (NEVER touches E2..E7, public4, 88, or Diagonal).

use broxy_gate2d::{
    domain::{
        adjudicate::Priors,
        cascade::{
            CascadeCalRow, CascadeConfig, CascadeDecision, SmallSummary, evaluate_fast_exit,
            fit_cascade, structural_guard_clear,
        },
        corpus::decode,
    },
    shell::{
        Result,
        deadline::Deadline,
        model::{Model, Variant},
    },
};
use serde::Deserialize;
use serde_json::json;
use std::{collections::BTreeSet, fs, path::PathBuf, time::Instant};

#[derive(Deserialize)]
struct Asset {
    folder: PathBuf,
    weights: String,
    tokenizer: String,
}

#[derive(Deserialize)]
struct PolicyRef {
    runtime: PathBuf,
    models: Vec<Asset>,
}

fn load_rows(val_jsonl: &PathBuf, clean_tsv: &PathBuf) -> Result<Vec<(bool, String)>> {
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    for line in fs::read_to_string(val_jsonl)?.lines() {
        let case = decode(line)?;
        let positive = !case.gold_spans.is_empty();
        if seen.insert(case.text.to_lowercase()) {
            rows.push((positive, case.text));
        }
    }
    for line in fs::read_to_string(clean_tsv)?.lines() {
        let (_, text) = line.split_once('\t').ok_or("bad clean calibration row")?;
        if !text.is_empty() && seen.insert(text.to_lowercase()) {
            rows.push((false, text.to_owned()));
        }
    }
    Ok(rows)
}

fn load_audit_tsv(path: &PathBuf) -> Result<Vec<(bool, String)>> {
    let mut rows = Vec::new();
    for line in fs::read_to_string(path)?.lines() {
        let (lab, text) = line.split_once('\t').ok_or("bad audit tsv row")?;
        let positive = match lab {
            "1" => true,
            "0" => false,
            _ => return Err("unknown audit class".into()),
        };
        if !text.is_empty() {
            rows.push((positive, text.to_owned()));
        }
    }
    Ok(rows)
}

fn score_rows(
    small: &mut Model,
    priors: &Priors,
    rows: &[(bool, String)],
) -> Result<(Vec<CascadeCalRow>, Vec<u128>)> {
    let mut out = Vec::with_capacity(rows.len());
    let mut times_us = Vec::with_capacity(rows.len());
    for (positive, text) in rows {
        let started = Instant::now();
        let ctx = priors.assess(text);
        let limit = Deadline::new(Instant::now())?;
        let hits = small
            .timed(text, None, Variant::Structured, &limit)?
            .ok_or("missing small reply")?;
        let peak = small.peak();
        limit.check()?;
        times_us.push(started.elapsed().as_micros());
        out.push(CascadeCalRow {
            positive: *positive,
            peak_small: peak,
            small_hits_empty: hits.is_empty(),
            structural_clear: structural_guard_clear(text, ctx),
        });
    }
    Ok((out, times_us))
}

fn audit_extra(
    small: &mut Model,
    priors: &Priors,
    cfg: &CascadeConfig,
    rows: &[(bool, String)],
) -> Result<serde_json::Value> {
    let mut pos_total = 0u32;
    let mut pos_fast_leaks = 0u32;
    let mut clean_total = 0u32;
    let mut clean_fast = 0u32;
    for (positive, text) in rows {
        let ctx = priors.assess(text);
        let limit = Deadline::new(Instant::now())?;
        let hits = small
            .timed(text, None, Variant::Structured, &limit)?
            .ok_or("missing small reply")?;
        let peak = small.peak();
        limit.check()?;
        let ev = SmallSummary {
            ctx,
            peak_small: peak,
            small_hits_empty: hits.is_empty(),
            session_escalate: false,
        };
        let fast = evaluate_fast_exit(text, ev, cfg) == CascadeDecision::FastSafe;
        if *positive {
            pos_total += 1;
            if fast {
                pos_fast_leaks += 1;
            }
        } else {
            clean_total += 1;
            if fast {
                clean_fast += 1;
            }
        }
    }
    let alpha95 = if pos_total > 0 {
        Some(broxy_gate2d::domain::audit::upper95(
            pos_fast_leaks,
            pos_total,
        )?)
    } else {
        None
    };
    Ok(json!({
        "pos_total": pos_total,
        "pos_fast_leaks": pos_fast_leaks,
        "pos_clopper_pearson_95": alpha95,
        "clean_total": clean_total,
        "clean_fast_exit": clean_fast,
        "clean_fast_exit_rate": if clean_total > 0 { f64::from(clean_fast) / f64::from(clean_total) } else { 0.0 },
    }))
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let (policy_path, val_path, clean_path, cap, audit_path) = match args.as_slice() {
        [p, v, c] => (p, v, c, 0.05_f32, None),
        [p, v, c, cap_arg] => (p, v, c, cap_arg.to_string_lossy().parse::<f32>()?, None),
        [p, v, c, cap_arg, audit] => (
            p,
            v,
            c,
            cap_arg.to_string_lossy().parse::<f32>()?,
            Some(audit),
        ),
        _ => {
            return Err(
                "usage: fit_cascade <policy.json> <r3_val.jsonl> <calibration-clean-r4.tsv> [cap] [optional_r3_cal.tsv]"
                    .into(),
            );
        }
    };
    let policy: PolicyRef = serde_json::from_slice(&fs::read(policy_path)?)?;
    let small_asset = policy.models.first().ok_or("missing small model asset")?;
    let mut small = Model::open(
        &policy.runtime,
        &small_asset.folder,
        &small_asset.weights,
        &small_asset.tokenizer,
    )?;
    let priors = Priors::new()?;
    let rows = load_rows(val_path, clean_path)?;
    let (cal_rows, mut times_us) = score_rows(&mut small, &priors, &rows)?;
    let report = fit_cascade(&cal_rows, 0.95, cap)?;

    let mut clean_guard_clear = 0u32;
    let mut pos_guard_clear = 0u32;
    let mut clean_peaks: Vec<f32> = Vec::new();
    let mut pos_peaks: Vec<f32> = Vec::new();
    for r in &cal_rows {
        if r.positive {
            pos_peaks.push(r.peak_small);
            if r.small_hits_empty && r.structural_clear {
                pos_guard_clear += 1;
            }
        } else {
            clean_peaks.push(r.peak_small);
            if r.small_hits_empty && r.structural_clear {
                clean_guard_clear += 1;
            }
        }
    }
    clean_peaks.sort_by(f32::total_cmp);
    pos_peaks.sort_by(f32::total_cmp);
    times_us.sort_unstable();
    let p50_us = times_us
        .get((times_us.len() * 50).div_ceil(100).saturating_sub(1))
        .copied()
        .unwrap_or(0);
    let p95_us = times_us
        .get((times_us.len() * 95).div_ceil(100).saturating_sub(1))
        .copied()
        .unwrap_or(0);

    let extra_audit = match audit_path {
        Some(path) => {
            let extra = load_audit_tsv(path)?;
            Some(audit_extra(&mut small, &priors, &report.config, &extra)?)
        }
        None => None,
    };

    let clean_q50 = clean_peaks
        .get(clean_peaks.len() / 2)
        .copied()
        .unwrap_or(0.0);
    let clean_q95 = clean_peaks
        .get((clean_peaks.len() * 95).div_ceil(100).saturating_sub(1))
        .copied()
        .unwrap_or(0.0);
    let pos_q05 = pos_peaks
        .get((pos_peaks.len() * 5).div_ceil(100).saturating_sub(1))
        .copied()
        .unwrap_or(0.0);

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "report": report,
            "diagnostics": {
                "clean_guard_clear": clean_guard_clear,
                "pos_guard_clear": pos_guard_clear,
                "clean_peak_p50": clean_q50,
                "clean_peak_p95": clean_q95,
                "pos_peak_p05": pos_q05,
                "small_p50_ms": f64::from(u32::try_from(p50_us).unwrap_or(u32::MAX)) / 1000.0,
                "small_p95_ms": f64::from(u32::try_from(p95_us).unwrap_or(u32::MAX)) / 1000.0,
            },
            "r3_cal_audit": extra_audit,
        }))?
    );
    Ok(())
}
