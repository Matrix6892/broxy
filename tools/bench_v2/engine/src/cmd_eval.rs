//! Full 11-set `fit-and-eval` subcommand (Precision + Cascade, parallel ONNX extraction + UDS replay).
use crate::{
    arbiter_replay::{ModelBank, ReplayStage},
    cache::{EvidenceCache, Result},
    datasets::{
        DOCTOR_PROBE, DiagonalSet, LIVE8_SCENARIOS, collect_gate1_norm_views, load_cal_tsv,
        load_cascade_cal_rows, load_diagonal, load_e2_sealed, load_jsonl_scenarios,
        samples_to_scenarios,
    },
    model_pool::{CacheStats, ModelAssets, load_ort_env},
    residual_check::{micros_to_ms_rounded, ratio_rounded},
    uds_runner::{SuiteStats, diagonal_by_risk_json, run_live8_and_doctor, run_scenarios_via_uds},
};
use broxy_gate2d::domain::{
    adjudicate::Priors,
    audit::{Outcome, Sample},
    calibration::Calibration,
    cascade::CascadeConfig,
    stress::Scenario,
};
use broxy_proxy::domain::gate2_proto::armored_ranges;
use broxy_ru_pii::domain::orthography::normalize;
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    time::Instant,
};

pub struct EvalArgs {
    pub repo: PathBuf,
    pub small_dir: PathBuf,
    pub base_dir: PathBuf,
    pub runtime: PathBuf,
    pub cache_dir: Option<PathBuf>,
    pub workers: usize,
    pub cap: f32,
}

pub fn open_bank(args: &EvalArgs) -> Result<ModelBank> {
    let (env, runtime_id) = load_ort_env(&args.runtime)?;
    let small_assets = ModelAssets::load(&args.small_dir, &runtime_id)?;
    let base_assets = ModelAssets::load(&args.base_dir, &runtime_id)?;
    let small_cache = EvidenceCache::open(args.cache_dir.as_deref(), small_assets.identity.clone())?;
    let base_cache = EvidenceCache::open(args.cache_dir.as_deref(), base_assets.identity.clone())?;
    Ok(ModelBank::new(
        env,
        small_assets,
        base_assets,
        small_cache,
        base_cache,
    ))
}

struct EvalCorpora {
    cal_rows: Vec<(bool, String)>,
    cas_rows: Vec<(bool, String)>,
    e2_nerel: Vec<Scenario>,
    e2_bsl: Vec<Scenario>,
    e2_sql: Vec<Scenario>,
    e3: Vec<Scenario>,
    med: Vec<Scenario>,
    off: Vec<Scenario>,
    loc: Vec<Scenario>,
    e4: Vec<Scenario>,
    e5: Vec<Scenario>,
    e6: Vec<Scenario>,
    e7: Vec<Scenario>,
    diag: DiagonalSet,
    diag_sc: Vec<Scenario>,
}

impl EvalCorpora {
    fn load(repo: &Path) -> Result<Self> {
        let cal_rows = load_cal_tsv(&repo.join(".broxy/gate2-round45/cal/rows.tsv"))?;
        let cas_rows = load_cascade_cal_rows(
            &repo.join(".broxy/gate2-round3/data1/val.jsonl"),
            &repo.join("tools/gate2_lab/calibration-clean-r4.tsv"),
        )?;
        let e2 = load_e2_sealed(repo)?;
        let diag = load_diagonal(&repo.join("tools/gate2_lab/attack.toml"))?;
        let diag_sc = diag
            .items
            .iter()
            .map(|(_, _, sc)| Scenario {
                wire: sc.wire.clone(),
                sample: Sample {
                    text: sc.sample.text.clone(),
                    gold: sc.sample.gold.clone(),
                },
            })
            .collect();
        Ok(Self {
            cal_rows,
            cas_rows,
            e2_nerel: samples_to_scenarios(&e2.nerel_samples),
            e2_bsl: samples_to_scenarios(&e2.strings_os),
            e2_sql: samples_to_scenarios(&e2.select_sql),
            e3: load_jsonl_scenarios(&repo.join(".broxy/gate2-round3/names/e3.jsonl"))?,
            med: load_jsonl_scenarios(&repo.join(".broxy/gate2-round3/public/medical.jsonl"))?,
            off: load_jsonl_scenarios(&repo.join(".broxy/gate2-round3/public/offers.jsonl"))?,
            loc: load_jsonl_scenarios(&repo.join(".broxy/gate2-round4/local4/local.jsonl"))?,
            e4: load_jsonl_scenarios(&repo.join(".broxy/gate2-round4/e4/e4.jsonl"))?,
            e5: load_jsonl_scenarios(&repo.join(".broxy/gate2-round45/e5/holdout.jsonl"))?,
            e6: load_jsonl_scenarios(&repo.join(".broxy/gate2-round5/e6/holdout.jsonl"))?,
            e7: load_jsonl_scenarios(&repo.join(".broxy/gate2-round5/e7/holdout.jsonl"))?,
            diag,
            diag_sc,
        })
    }

    fn prefill(&self, bank: &mut ModelBank, workers: usize) -> Result<(CacheStats, CacheStats)> {
        let mut raw_eval_texts: Vec<&str> = Vec::new();
        for list in [
            &self.e2_nerel, &self.e2_bsl, &self.e2_sql, &self.e3, &self.med, &self.off, &self.loc,
            &self.e4, &self.e5, &self.e6, &self.e7, &self.diag_sc,
        ] {
            for sc in list {
                raw_eval_texts.push(&sc.sample.text);
            }
        }
        raw_eval_texts.push(DOCTOR_PROBE);
        for (_, text) in LIVE8_SCENARIOS {
            raw_eval_texts.push(text);
        }
        let mut base_views = collect_gate1_norm_views(&raw_eval_texts)?;
        for (_, text) in &self.cal_rows {
            let locked = armored_ranges(text);
            if let Ok(v) = normalize(text, &locked) {
                base_views.push(v.text().to_owned());
            }
        }
        let mut small_views = base_views.clone();
        for (_, text) in &self.cas_rows {
            let locked = armored_ranges(text);
            if let Ok(v) = normalize(text, &locked) {
                small_views.push(v.text().to_owned());
            }
        }
        bank.prefill(&small_views, &base_views, workers)
    }
}

fn slice_e7(e7_sc: &[Scenario], e7: &SuiteStats) -> (Value, Value) {
    let (mut c_over, mut c_n, mut c_fast) = (0u32, 0u32, 0u32);
    let (mut s_leak, mut s_n, mut s_fast) = (0u32, 0u32, 0u32);
    for (sc, &(route, outcome)) in e7_sc.iter().zip(&e7.routes) {
        if sc.sample.gold.is_empty() {
            c_n += 1;
            if matches!(
                outcome,
                Outcome::Over | Outcome::Blocked | Outcome::BrokenLock
            ) {
                c_over += 1;
            }
            if route == b'F' {
                c_fast += 1;
            }
        } else {
            s_n += 1;
            if matches!(outcome, Outcome::Leak | Outcome::BrokenLock) {
                s_leak += 1;
            }
            if route == b'F' {
                s_fast += 1;
            }
        }
    }
    (
        json!({"over": c_over, "clean": c_n, "fast_exit": c_fast, "total": c_n}),
        json!({"leaked": s_leak, "sensitive": s_n, "fast_exit": s_fast, "total": s_n}),
    )
}

fn eval_stage(
    bank: &mut ModelBank,
    priors: &Priors,
    corpora: &EvalCorpora,
    stage_name: &'static str,
    stage: ReplayStage,
    cal: &Calibration,
    cas_opt: Option<&CascadeConfig>,
) -> Result<(Value, u128)> {
    let st = Instant::now();
    let (doctor_ok, live8) = run_live8_and_doctor(bank, priors, stage, cal, cas_opt)?;
    let e2_nerel = run_scenarios_via_uds(bank, priors, stage, cal, cas_opt, &corpora.e2_nerel)?;
    let e2_bsl = run_scenarios_via_uds(bank, priors, stage, cal, cas_opt, &corpora.e2_bsl)?;
    let e2_sql = run_scenarios_via_uds(bank, priors, stage, cal, cas_opt, &corpora.e2_sql)?;
    let e3 = run_scenarios_via_uds(bank, priors, stage, cal, cas_opt, &corpora.e3)?;
    let med = run_scenarios_via_uds(bank, priors, stage, cal, cas_opt, &corpora.med)?;
    let off = run_scenarios_via_uds(bank, priors, stage, cal, cas_opt, &corpora.off)?;
    let loc = run_scenarios_via_uds(bank, priors, stage, cal, cas_opt, &corpora.loc)?;
    let e4 = run_scenarios_via_uds(bank, priors, stage, cal, cas_opt, &corpora.e4)?;
    let e5 = run_scenarios_via_uds(bank, priors, stage, cal, cas_opt, &corpora.e5)?;
    let e6 = run_scenarios_via_uds(bank, priors, stage, cal, cas_opt, &corpora.e6)?;
    let e7 = run_scenarios_via_uds(bank, priors, stage, cal, cas_opt, &corpora.e7)?;
    let dg = run_scenarios_via_uds(bank, priors, stage, cal, cas_opt, &corpora.diag_sc)?;

    let (e7_clean, e7_sens) = slice_e7(&corpora.e7, &e7);
    let bsl_sql_over = e2_bsl.counts.over + e2_sql.counts.over;
    let bsl_sql_clean = e2_bsl.counts.clean + e2_sql.counts.clean;
    let bsl_sql_fast = e2_bsl.routes.iter().filter(|(r, _)| *r == b'F').count()
        + e2_sql.routes.iter().filter(|(r, _)| *r == b'F').count();
    let e2_fast = e2_nerel.routes.iter().filter(|(r, _)| *r == b'F').count() + bsl_sql_fast;
    let e2_total = e2_nerel.routes.len() + e2_bsl.routes.len() + e2_sql.routes.len();
    let med_off_fast = med.routes.iter().filter(|(r, _)| *r == b'F').count()
        + off.routes.iter().filter(|(r, _)| *r == b'F').count();
    let med_off_n = med.routes.len() + off.routes.len();
    let bsl_sql_clean_usize = usize::try_from(bsl_sql_clean)?;

    let summary = json!({
        "stage": stage_name,
        "doctor_ok": doctor_ok,
        "e2": {
            "leaked": e2_nerel.counts.leaked,
            "sensitive": e2_nerel.counts.sensitive,
            "blocked": e2_nerel.counts.blocked_sensitive,
            "bsl_fp": e2_bsl.counts.over,
            "sql_fp": e2_sql.counts.over,
            "fast_exit": e2_fast,
            "routes_total": e2_total,
            "fast_exit_pct": ratio_rounded(e2_fast, e2_total, 100.0, 100.0)?,
        },
        "bsl_sql": {
            "over": bsl_sql_over,
            "clean": bsl_sql_clean,
            "fast_exit": bsl_sql_fast,
            "total": bsl_sql_clean,
            "fast_exit_pct": ratio_rounded(bsl_sql_fast, bsl_sql_clean_usize, 100.0, 100.0)?,
        },
        "e3": {
            "leaked": e3.counts.leaked,
            "sensitive": e3.counts.sensitive,
            "kept_chars": e3.kept,
            "useful_chars": e3.useful,
            "kept_pct": ratio_rounded(e3.kept, e3.useful, 100.0, 100.0)?,
            "a": e3.protected_a,
            "b": e3.protected_b,
            "c": e3.blocked,
            "fast_exit": e3.routes.iter().filter(|(r, _)| *r == b'F').count(),
            "total": e3.routes.len(),
        },
        "public88": {
            "over": med.counts.over + off.counts.over,
            "clean": med.counts.clean + off.counts.clean,
            "med_over": med.counts.over,
            "off_over": off.counts.over,
            "blocked": med.counts.blocked_clean + off.counts.blocked_clean,
            "fast_exit": med_off_fast,
            "total": med_off_n,
            "fast_exit_pct": ratio_rounded(med_off_fast, med_off_n, 100.0, 100.0)?,
        },
        "public4": {
            "over": loc.counts.over,
            "clean": loc.counts.clean,
            "blocked": loc.counts.blocked_clean,
            "fast_exit": loc.routes.iter().filter(|(r, _)| *r == b'F').count(),
            "total": loc.routes.len(),
        },
        "e4_raw": e4.to_json()?,
        "e5": e5.to_json()?,
        "e6": e6.to_json()?,
        "e7": e7.to_json()?,
        "e7_clean": e7_clean,
        "e7_sens": e7_sens,
        "diagonal": diagonal_by_risk_json(&corpora.diag, &dg)?,
        "live8": live8,
    });
    Ok((summary, st.elapsed().as_millis()))
}

pub fn cmd_fit_and_eval(args: &EvalArgs) -> Result<Value> {
    let total_start = Instant::now();
    let mut bank = open_bank(args)?;
    let priors = Priors::new()?;

    let load_start = Instant::now();
    let corpora = EvalCorpora::load(&args.repo)?;
    let load_ms = load_start.elapsed().as_millis();

    let prefill_start = Instant::now();
    let (prefill_small, prefill_base) = corpora.prefill(&mut bank, args.workers)?;
    let prefill_ms = prefill_start.elapsed().as_millis();

    let fit_start = Instant::now();
    let (cal, _) = bank.fit_r4_from_rows(&priors, &corpora.cal_rows)?;
    let cascade_report = bank.fit_cascade_from_rows(&priors, &corpora.cas_rows, args.cap)?;
    let fit_ms = fit_start.elapsed().as_millis();

    let (prec_val, prec_ms) = eval_stage(
        &mut bank,
        &priors,
        &corpora,
        "precision",
        ReplayStage::Precision,
        &cal,
        None,
    )?;
    let (cas_val, cas_ms) = eval_stage(
        &mut bank,
        &priors,
        &corpora,
        "cascade",
        ReplayStage::Cascade,
        &cal,
        Some(&cascade_report.config),
    )?;

    let save_start = Instant::now();
    bank.save_caches()?;
    let save_ms = save_start.elapsed().as_millis();

    Ok(json!({
        "engine_version": "bench-v2-engine-1",
        "model_identities": {
            "small": bank.small.assets.identity,
            "base": bank.base.assets.identity,
        },
        "coefficients": serde_json::to_value(&cal)?,
        "cascade_fit": serde_json::to_value(cascade_report)?,
        "precision": prec_val,
        "cascade": cas_val,
        "cache_telemetry": {
            "small_records": bank.small.cache.len(),
            "base_records": bank.base.cache.len(),
            "prefill_small": prefill_small,
            "prefill_base": prefill_base,
            "replay_small": bank.small.stats,
            "replay_base": bank.base.stats,
            "residual_lazy_misses": bank.residual_misses,
            "residual_lazy_onnx_ms": micros_to_ms_rounded(u128::from(bank.residual_onnx_us))?,
        },
        "timings_ms": {
            "load_corpora_ms": load_ms,
            "prefill_onnx_ms": prefill_ms,
            "fit_policies_ms": fit_ms,
            "replay_precision_ms": prec_ms,
            "replay_cascade_ms": cas_ms,
            "cache_save_ms": save_ms,
            "total_wall_ms": total_start.elapsed().as_millis(),
        },
    }))
}
