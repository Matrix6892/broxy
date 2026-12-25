//! Fast 25-point temperature Pareto sweep on cached model evidence with lazy residual ONNX fill,
//! unified with `eval_v2` / `diag_v2` exact Gate 1+2 UDS `inspect_coverage` scoring.
use crate::{
    arbiter_replay::{ModelBank, ReplayStage},
    cache::Result,
    calibration_ops::{RawCalibration, fit_calibration_fixed_temp},
    cmd_eval::{EvalArgs, open_bank},
    datasets::{
        DOCTOR_PROBE, load_cal_tsv, load_cascade_cal_rows, load_diagonal, load_jsonl_scenarios,
    },
    uds_runner::run_scenarios_via_uds,
};
use broxy_gate2d::{
    domain::{
        adjudicate::Priors,
        audit::{Outcome, Sample, classify},
        calibration::Calibration,
        cascade::CascadeConfig,
        stress::Scenario,
        wire::response,
    },
    shell::audit::{actor, inspect_coverage},
};
use broxy_proxy::{
    Gate2Decision, Gate2Request, domain::gate2_proto::armored_ranges, verify_gate2_v1_response,
};
use broxy_ru_pii::domain::orthography::normalize;
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    ops::Range,
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::{Path, PathBuf},
    time::Instant,
};

struct UnchangedDoc {
    orig_idx: usize,
    sample: Sample,
    useful: usize,
}

struct PreparedSuite {
    total: usize,
    unchanged: Vec<UnchangedDoc>,
    modified_idx: Vec<usize>,
    modified_scenarios: Vec<Scenario>,
    g1_views: Vec<String>,
}

pub fn validate_sweep_params(t_min: f32, t_max: f32, step: f32) -> Result<usize> {
    if !t_min.is_finite() || !t_max.is_finite() || !step.is_finite() {
        return Err("sweep parameters must be finite numbers".into());
    }
    if t_min <= 0.0 || t_max <= 0.0 {
        return Err("sweep temperatures must be strictly positive".into());
    }
    if step <= 0.0 {
        return Err(format!("sweep step must be strictly positive (got {step})").into());
    }
    if t_min > t_max {
        return Err(format!("sweep start ({t_min}) must be <= end ({t_max})").into());
    }
    let steps = ((t_max - t_min) / step).floor();
    if !steps.is_finite() || steps > 1000.0 {
        return Err("sweep grid exceeds 1001 points".into());
    }
    let n = usize::try_from(steps as i64).map_err(|_| "invalid sweep point count")? + 1;
    Ok(n)
}

fn prepare_suite(scenarios: Vec<Scenario>) -> Result<PreparedSuite> {
    let total = scenarios.len();
    if total == 0 {
        return Ok(PreparedSuite { total: 0, unchanged: Vec::new(), modified_idx: Vec::new(), modified_scenarios: Vec::new(), g1_views: Vec::new() });
    }
    let dir = PathBuf::from(format!("/dev/shm/bench-v2-prep-{}", std::process::id()));
    if dir.exists() { fs::remove_dir_all(&dir)?; }
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    let sock_path = dir.join("g.sock");
    let listener = UnixListener::bind(&sock_path)?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;

    let sock_client = sock_path.clone();
    let sc_ref = &scenarios;
    let (client_res, server_res) = std::thread::scope(|s| {
        let client_handle = s.spawn(move || -> Result<Vec<bool>> {
            let guard = actor(Some(&sock_client))?;
            let client = guard.client();
            let mut blocked = Vec::with_capacity(sc_ref.len());
            for sc in sc_ref {
                blocked.push(inspect_coverage(&client, &sc.sample, sc.wire.clone()).is_err());
                client.burn_and_reseed()?;
            }
            Ok(blocked)
        });
        let server_res = (|| -> Result<Vec<String>> {
            let mut texts = Vec::with_capacity(total);
            for _ in 0..total {
                let (mut stream, _) = listener.accept()?;
                let mut bytes = Vec::new();
                stream.read_to_end(&mut bytes)?;
                let req: Gate2Request = serde_json::from_slice(&bytes)?;
                let wire = response(&req, &[])?;
                texts.push(req.text);
                stream.write_all(wire.as_bytes())?;
            }
            Ok(texts)
        })();
        let client_res = client_handle.join().unwrap_or_else(|_| Err("prepare_suite client panicked".into()));
        (client_res, server_res)
    });
    if dir.exists() { fs::remove_dir_all(&dir)?; }
    let (mut unchanged, mut modified_idx, mut modified_scenarios, mut g1_views) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for (orig_idx, ((sc, is_blk), g1_text)) in scenarios.into_iter().zip(client_res?).zip(server_res?).enumerate() {
        if !is_blk { push_norm(&mut g1_views, &g1_text); }
        if !is_blk && g1_text == sc.sample.text {
            let useful = sc.sample.text.char_indices().filter(|(p, _)| !sc.sample.gold.iter().any(|r| r.contains(p))).count();
            unchanged.push(UnchangedDoc { orig_idx, sample: sc.sample, useful });
        } else {
            modified_idx.push(orig_idx);
            modified_scenarios.push(sc);
        }
    }
    Ok(PreparedSuite { total, unchanged, modified_idx, modified_scenarios, g1_views })
}

struct SweepSuiteResult {
    leaked: u32,
    over: u32,
    kept: usize,
    useful: usize,
    missing_by_doc: Vec<Vec<usize>>,
}

fn push_norm(out: &mut Vec<String>, text: &str) {
    let locked = armored_ranges(text);
    if let Ok(v) = normalize(text, &locked) {
        out.push(v.text().to_owned());
    }
}

fn prep_jsonl(repo: &Path, rel: &str) -> Result<PreparedSuite> {
    prepare_suite(load_jsonl_scenarios(&repo.join(rel))?)
}

fn eval_unchanged_doc(
    bank: &mut ModelBank,
    priors: &Priors,
    cal: &Calibration,
    cas: Option<&CascadeConfig>,
    doc: &UnchangedDoc,
) -> (Outcome, usize, Vec<usize>) {
    let req = Gate2Request::new(format!("sw-{}", doc.orig_idx), doc.sample.text.clone());
    let decision = match bank.arbitrate(priors, ReplayStage::Cascade, cal, cas, &doc.sample.text) {
        Ok((Some(hits), _)) => match response(&req, &hits) {
            Ok(wire) => verify_gate2_v1_response(&req.request_id, &req.text, &wire),
            Err(_) => Gate2Decision::FailClosed("wire"),
        },
        _ => Gate2Decision::FailClosed("arbiter"),
    };
    match decision {
        Gate2Decision::Safe => (classify(&doc.sample, &[]), doc.useful, (0..doc.sample.gold.len()).collect()),
        Gate2Decision::RedactSpans(spans) => {
            let masked: Vec<Range<usize>> = spans.iter().map(|s| s.start_byte..s.end_byte).collect();
            let ret = doc.sample.text.char_indices().filter(|(p, _)| !doc.sample.gold.iter().chain(&masked).any(|r| r.contains(p))).count();
            let miss = doc.sample.gold.iter().enumerate().filter_map(|(j, r)| r.clone().any(|p| !masked.iter().any(|m| m.contains(&p))).then_some(j)).collect();
            (classify(&doc.sample, &masked), ret, miss)
        }
        Gate2Decision::FailClosed(_) => (Outcome::Blocked, 0, Vec::new()),
    }
}

fn eval_sweep_suite(
    bank: &mut ModelBank,
    priors: &Priors,
    cal: &Calibration,
    cas: Option<&CascadeConfig>,
    suite: &PreparedSuite,
) -> Result<SweepSuiteResult> {
    let mut res = SweepSuiteResult {
        leaked: 0,
        over: 0,
        kept: 0,
        useful: 0,
        missing_by_doc: vec![Vec::new(); suite.total],
    };
    // Exact Gate 1 + Gate 2 UDS `inspect_coverage` scorer for every Gate-1-modified doc.
    if !suite.modified_scenarios.is_empty() {
        let mod_stats = run_scenarios_via_uds(
            bank,
            priors,
            ReplayStage::Cascade,
            cal,
            cas,
            &suite.modified_scenarios,
        )?;
        res.leaked += mod_stats.counts.leaked;
        res.over += mod_stats.counts.over;
        res.kept += mod_stats.kept;
        res.useful += mod_stats.useful;
        for (slot, &orig_idx) in suite.modified_idx.iter().enumerate() {
            if let (Some(dest), Some(miss)) =
                (res.missing_by_doc.get_mut(orig_idx), mod_stats.missing.get(slot))
            {
                *dest = miss.clone();
            }
        }
    }
    for doc in &suite.unchanged {
        res.useful += doc.useful;
        let (outcome, retained, missing) = eval_unchanged_doc(bank, priors, cal, cas, doc);
        res.kept += retained;
        if !doc.sample.gold.is_empty() && outcome == Outcome::Leak {
            res.leaked += 1;
        } else if doc.sample.gold.is_empty() && (outcome == Outcome::Over || outcome == Outcome::Blocked) {
            res.over += 1;
        }
        if let Some(dest) = res.missing_by_doc.get_mut(doc.orig_idx) {
            *dest = missing;
        }
    }
    Ok(res)
}

pub fn cmd_sweep_temp(args: &EvalArgs, t_min: f32, t_max: f32, step: f32) -> Result<Value> {
    let n_points = validate_sweep_params(t_min, t_max, step)?;
    let started = Instant::now();
    let mut bank = open_bank(args)?;
    let priors = Priors::new()?;

    let cal_rows = load_cal_tsv(&args.repo.join(".broxy/gate2-round45/cal/rows.tsv"))?;
    let cas_rows = load_cascade_cal_rows(
        &args.repo.join(".broxy/gate2-round3/data1/val.jsonl"),
        &args.repo.join("tools/gate2_lab/calibration-clean-r4.tsv"),
    )?;
    let e3_s = prep_jsonl(&args.repo, ".broxy/gate2-round3/names/e3.jsonl")?;
    let loc_s = prep_jsonl(&args.repo, ".broxy/gate2-round4/local4/local.jsonl")?;
    let e4_s = prep_jsonl(&args.repo, ".broxy/gate2-round4/e4/e4.jsonl")?;
    let e7_s = prep_jsonl(&args.repo, ".broxy/gate2-round5/e7/holdout.jsonl")?;
    let diag = load_diagonal(&args.repo.join("tools/gate2_lab/attack.toml"))?;
    let dg_s = prepare_suite(diag.items.into_iter().map(|(_, _, sc)| sc).collect())?;
    let e4_labels: Vec<Vec<String>> = serde_json::from_slice(&fs::read(
        args.repo.join(".broxy/gate2-round45/evidence/e4-labels.json"),
    )?)?;

    let mut views = Vec::new();
    for s in [&e3_s, &loc_s, &e4_s, &e7_s, &dg_s] {
        views.extend(s.g1_views.iter().cloned());
    }
    for (_, text) in &cal_rows {
        push_norm(&mut views, text);
    }
    let mut small_views = views.clone();
    for (_, text) in &cas_rows {
        push_norm(&mut small_views, text);
    }
    let _ = bank.prefill(&small_views, &views, args.workers)?;

    let (base_cal, cal_obs) = bank.fit_r4_from_rows(&priors, &cal_rows)?;
    let base_raw = RawCalibration::from_calibration(&base_cal)?;
    let cascade_report = bank.fit_cascade_from_rows(&priors, &cas_rows, args.cap)?;
    let t_small_fixed = base_raw.temperature[0];

    let sweep_start = Instant::now();
    bank.reset_counters();
    let bare_types = ["CITY", "COUNTRY", "REGION", "DISTRICT", "URL"];
    let mut points = Vec::with_capacity(n_points);
    for step_idx in 0..n_points {
        let t_raw = t_min + (step_idx as f32) * step;
        if t_raw > t_max + 1e-5 {
            break;
        }
        let t_round = (t_raw * 1000.0).round() / 1000.0;
        let (cal_t, raw_t) = fit_calibration_fixed_temp(&cal_obs, [t_small_fixed, t_round])?;
        let cas = Some(&cascade_report.config);
        let doctor_ok = matches!(
            bank.arbitrate(&priors, ReplayStage::Cascade, &cal_t, cas, DOCTOR_PROBE)?,
            (Some(hits), _) if hits.is_empty()
        );
        let e4 = eval_sweep_suite(&mut bank, &priors, &cal_t, cas, &e4_s)?;
        let e7 = eval_sweep_suite(&mut bank, &priors, &cal_t, cas, &e7_s)?;
        let loc = eval_sweep_suite(&mut bank, &priors, &cal_t, cas, &loc_s)?;
        let e3 = eval_sweep_suite(&mut bank, &priors, &cal_t, cas, &e3_s)?;
        let dg = eval_sweep_suite(&mut bank, &priors, &cal_t, cas, &dg_s)?;

        let e4_fz_leaks = e4_labels.iter().enumerate().filter(|(i, doc_types)| {
            e4.missing_by_doc.get(*i).is_some_and(|miss| {
                miss.iter().any(|&idx| doc_types.get(idx).is_some_and(|t| !bare_types.contains(&t.as_str())))
            })
        }).count();
        let e3_kept_pct = if e3.useful > 0 { (100.0 * e3.kept as f64 / e3.useful as f64 * 100.0).round() / 100.0 } else { 0.0 };
        points.push(json!({
            "t_small": t_small_fixed, "t_base": t_round, "doctor_ok": doctor_ok,
            "cut_business_0": raw_t.cuts[0][0], "cut_business_5": raw_t.cuts[0][5], "cut_medical_0": raw_t.cuts[3][0],
            "e4_152fz_leaks": e4_fz_leaks, "e4_raw_leaks": e4.leaked, "diagonal_leaks": dg.leaked,
            "e7_leaks": e7.leaked, "e7_fp": e7.over, "public4_fp": loc.over,
            "e3_leaks": e3.leaked, "e3_kept_pct": e3_kept_pct,
        }));
    }

    let sweep_ms = sweep_start.elapsed().as_millis();
    let stats_json = json!({
        "small": bank.stats[0], "base": bank.stats[1],
        "residual_lazy_misses": bank.residual_misses,
        "residual_lazy_onnx_ms": (bank.residual_onnx_us as f64 / 1000.0 * 100.0).round() / 100.0,
    });
    bank.save_caches()?;
    Ok(json!({
        "fitted_temperature": base_raw.temperature, "point_count": points.len(),
        "sweep_only_ms": sweep_ms, "total_wall_ms": started.elapsed().as_millis(),
        "cache_telemetry": stats_json, "points": points,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_invalid_sweep_params_fail_closed() {
        assert!(validate_sweep_params(1.5, 4.5, 0.0).is_err());
        assert!(validate_sweep_params(1.5, 4.5, -0.125).is_err());
        assert!(validate_sweep_params(1.5, 4.5, f32::NAN).is_err());
        assert!(validate_sweep_params(1.5, 4.5, f32::INFINITY).is_err());
        assert!(validate_sweep_params(4.5, 1.5, 0.125).is_err());
        assert!(validate_sweep_params(0.0, 4.5, 0.125).is_err());
        assert_eq!(validate_sweep_params(1.5, 4.5, 0.125).ok(), Some(25));
    }
}
