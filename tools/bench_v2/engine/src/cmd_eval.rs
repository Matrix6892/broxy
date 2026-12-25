//! Full 11-set `fit-and-eval` subcommand (Precision + Cascade, parallel ONNX extraction + UDS replay).
use crate::{
    arbiter_replay::{ModelBank, ReplayStage},
    cache::{EvidenceCache, Result},
    datasets::{
        DOCTOR_PROBE, LIVE8_SCENARIOS, collect_gate1_norm_views, load_cal_tsv,
        load_cascade_cal_rows, load_diagonal, load_e2_sealed, load_jsonl_scenarios,
        samples_to_scenarios,
    },
    model_pool::{ModelAssets, load_ort_env},
    uds_runner::{SuiteStats, diagonal_by_risk_json, run_live8_and_doctor, run_scenarios_via_uds},
};
use broxy_gate2d::domain::{
    adjudicate::Priors,
    audit::{Outcome, Sample},
    stress::Scenario,
};
use broxy_proxy::domain::gate2_proto::armored_ranges;
use broxy_ru_pii::domain::orthography::normalize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::PathBuf, time::Instant};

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

fn slice_e7(e7_sc: &[Scenario], e7: &SuiteStats) -> (Value, Value) {
    let (mut c_over, mut c_n, mut c_fast) = (0u32, 0u32, 0u32);
    let (mut s_leak, mut s_n, mut s_fast) = (0u32, 0u32, 0u32);
    for (sc, &(route, outcome)) in e7_sc.iter().zip(&e7.routes) {
        if sc.sample.gold.is_empty() {
            c_n += 1;
            if outcome == Outcome::Over || outcome == Outcome::Blocked {
                c_over += 1;
            }
            if route == b'F' {
                c_fast += 1;
            }
        } else {
            s_n += 1;
            if outcome == Outcome::Leak {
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

pub fn cmd_fit_and_eval(args: &EvalArgs) -> Result<Value> {
    let total_start = Instant::now();
    let mut bank = open_bank(args)?;
    let priors = Priors::new()?;

    let load_start = Instant::now();
    let cal_rows = load_cal_tsv(&args.repo.join(".broxy/gate2-round45/cal/rows.tsv"))?;
    let cas_rows = load_cascade_cal_rows(
        &args.repo.join(".broxy/gate2-round3/data1/val.jsonl"),
        &args.repo.join("tools/gate2_lab/calibration-clean-r4.tsv"),
    )?;
    let e2 = load_e2_sealed(&args.repo)?;
    let e2_nerel_sc = samples_to_scenarios(&e2.nerel_samples);
    let e2_bsl_sc = samples_to_scenarios(&e2.strings_os);
    let e2_sql_sc = samples_to_scenarios(&e2.select_sql);
    let e3_sc = load_jsonl_scenarios(&args.repo.join(".broxy/gate2-round3/names/e3.jsonl"))?;
    let med_sc = load_jsonl_scenarios(&args.repo.join(".broxy/gate2-round3/public/medical.jsonl"))?;
    let off_sc = load_jsonl_scenarios(&args.repo.join(".broxy/gate2-round3/public/offers.jsonl"))?;
    let loc_sc = load_jsonl_scenarios(&args.repo.join(".broxy/gate2-round4/local4/local.jsonl"))?;
    let e4_sc = load_jsonl_scenarios(&args.repo.join(".broxy/gate2-round4/e4/e4.jsonl"))?;
    let e5_sc = load_jsonl_scenarios(&args.repo.join(".broxy/gate2-round45/e5/holdout.jsonl"))?;
    let e6_sc = load_jsonl_scenarios(&args.repo.join(".broxy/gate2-round5/e6/holdout.jsonl"))?;
    let e7_sc = load_jsonl_scenarios(&args.repo.join(".broxy/gate2-round5/e7/holdout.jsonl"))?;
    let diag = load_diagonal(&args.repo.join("tools/gate2_lab/attack.toml"))?;
    let diag_sc: Vec<Scenario> = diag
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
    let load_ms = load_start.elapsed().as_millis();

    let prefill_start = Instant::now();
    let mut raw_eval_texts: Vec<&str> = Vec::new();
    for list in [
        &e2_nerel_sc, &e2_bsl_sc, &e2_sql_sc, &e3_sc, &med_sc, &off_sc, &loc_sc, &e4_sc, &e5_sc,
        &e6_sc, &e7_sc, &diag_sc,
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
    for (_, text) in &cal_rows {
        let locked = armored_ranges(text);
        if let Ok(v) = normalize(text, &locked) {
            base_views.push(v.text().to_owned());
        }
    }
    let mut small_views = base_views.clone();
    for (_, text) in &cas_rows {
        let locked = armored_ranges(text);
        if let Ok(v) = normalize(text, &locked) {
            small_views.push(v.text().to_owned());
        }
    }
    let (prefill_small, prefill_base) = bank.prefill(&small_views, &base_views, args.workers)?;
    let prefill_ms = prefill_start.elapsed().as_millis();

    let fit_start = Instant::now();
    let (cal, _) = bank.fit_r4_from_rows(&priors, &cal_rows)?;
    let cascade_report = bank.fit_cascade_from_rows(&priors, &cas_rows, args.cap)?;
    let fit_ms = fit_start.elapsed().as_millis();

    let mut stage_results = BTreeMap::new();
    let mut stage_times_ms = BTreeMap::new();
    for (stage_name, stage) in [
        ("precision", ReplayStage::Precision),
        ("cascade", ReplayStage::Cascade),
    ] {
        let st = Instant::now();
        let cas_opt = (stage == ReplayStage::Cascade).then_some(&cascade_report.config);
        let (doctor_ok, live8) = run_live8_and_doctor(&mut bank, &priors, stage, &cal, cas_opt)?;
        let e2_nerel = run_scenarios_via_uds(&mut bank, &priors, stage, &cal, cas_opt, &e2_nerel_sc)?;
        let e2_bsl = run_scenarios_via_uds(&mut bank, &priors, stage, &cal, cas_opt, &e2_bsl_sc)?;
        let e2_sql = run_scenarios_via_uds(&mut bank, &priors, stage, &cal, cas_opt, &e2_sql_sc)?;
        let e3 = run_scenarios_via_uds(&mut bank, &priors, stage, &cal, cas_opt, &e3_sc)?;
        let med = run_scenarios_via_uds(&mut bank, &priors, stage, &cal, cas_opt, &med_sc)?;
        let off = run_scenarios_via_uds(&mut bank, &priors, stage, &cal, cas_opt, &off_sc)?;
        let loc = run_scenarios_via_uds(&mut bank, &priors, stage, &cal, cas_opt, &loc_sc)?;
        let e4 = run_scenarios_via_uds(&mut bank, &priors, stage, &cal, cas_opt, &e4_sc)?;
        let e5 = run_scenarios_via_uds(&mut bank, &priors, stage, &cal, cas_opt, &e5_sc)?;
        let e6 = run_scenarios_via_uds(&mut bank, &priors, stage, &cal, cas_opt, &e6_sc)?;
        let e7 = run_scenarios_via_uds(&mut bank, &priors, stage, &cal, cas_opt, &e7_sc)?;
        let dg = run_scenarios_via_uds(&mut bank, &priors, stage, &cal, cas_opt, &diag_sc)?;

        let (e7_clean, e7_sens) = slice_e7(&e7_sc, &e7);
        let bsl_sql_over = e2_bsl.counts.over + e2_sql.counts.over;
        let bsl_sql_clean = e2_bsl.counts.clean + e2_sql.counts.clean;
        let bsl_sql_fast = e2_bsl.routes.iter().filter(|(r, _)| *r == b'F').count()
            + e2_sql.routes.iter().filter(|(r, _)| *r == b'F').count();
        let e2_fast = e2_nerel.routes.iter().filter(|(r, _)| *r == b'F').count() + bsl_sql_fast;
        let e2_total = e2_nerel.routes.len() + e2_bsl.routes.len() + e2_sql.routes.len();
        let med_off_fast = med.routes.iter().filter(|(r, _)| *r == b'F').count()
            + off.routes.iter().filter(|(r, _)| *r == b'F').count();
        let med_off_n = med.routes.len() + off.routes.len();

        stage_times_ms.insert(stage_name, st.elapsed().as_millis());
        stage_results.insert(
            stage_name,
            json!({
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
                    "fast_exit_pct": if e2_total > 0 { (100.0 * e2_fast as f64 / e2_total as f64 * 100.0).round() / 100.0 } else { 0.0 },
                },
                "bsl_sql": {
                    "over": bsl_sql_over,
                    "clean": bsl_sql_clean,
                    "fast_exit": bsl_sql_fast,
                    "total": bsl_sql_clean,
                    "fast_exit_pct": if bsl_sql_clean > 0 { (100.0 * bsl_sql_fast as f64 / bsl_sql_clean as f64 * 100.0).round() / 100.0 } else { 0.0 },
                },
                "e3": {
                    "leaked": e3.counts.leaked,
                    "sensitive": e3.counts.sensitive,
                    "kept_pct": if e3.useful > 0 { (100.0 * e3.kept as f64 / e3.useful as f64 * 100.0).round() / 100.0 } else { 0.0 },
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
                    "fast_exit_pct": if med_off_n > 0 { (100.0 * med_off_fast as f64 / med_off_n as f64 * 100.0).round() / 100.0 } else { 0.0 },
                },
                "public4": {
                    "over": loc.counts.over,
                    "clean": loc.counts.clean,
                    "blocked": loc.counts.blocked_clean,
                    "fast_exit": loc.routes.iter().filter(|(r, _)| *r == b'F').count(),
                    "total": loc.routes.len(),
                },
                "e4_raw": e4.to_json(),
                "e5": e5.to_json(),
                "e6": e6.to_json(),
                "e7": e7.to_json(),
                "e7_clean": e7_clean,
                "e7_sens": e7_sens,
                "diagonal": diagonal_by_risk_json(&diag, &dg),
                "live8": live8,
            }),
        );
    }

    let save_start = Instant::now();
    bank.save_caches()?;
    let save_ms = save_start.elapsed().as_millis();

    Ok(json!({
        "engine_version": "bench-v2-engine-1",
        "model_identities": {
            "small": bank.assets[0].identity,
            "base": bank.assets[1].identity,
        },
        "coefficients": serde_json::to_value(&cal)?,
        "cascade_fit": serde_json::to_value(cascade_report)?,
        "precision": stage_results["precision"],
        "cascade": stage_results["cascade"],
        "cache_telemetry": {
            "small_records": bank.caches[0].len(),
            "base_records": bank.caches[1].len(),
            "prefill_small": prefill_small,
            "prefill_base": prefill_base,
            "replay_small": bank.stats[0],
            "replay_base": bank.stats[1],
            "residual_lazy_misses": bank.residual_misses,
            "residual_lazy_onnx_ms": (bank.residual_onnx_us as f64 / 1000.0 * 100.0).round() / 100.0,
        },
        "timings_ms": {
            "load_corpora_ms": load_ms,
            "prefill_onnx_ms": prefill_ms,
            "fit_policies_ms": fit_ms,
            "replay_precision_ms": stage_times_ms["precision"],
            "replay_cascade_ms": stage_times_ms["cascade"],
            "cache_save_ms": save_ms,
            "total_wall_ms": total_start.elapsed().as_millis(),
        },
    }))
}
