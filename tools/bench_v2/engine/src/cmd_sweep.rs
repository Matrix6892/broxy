//! Fast 25-point temperature Pareto sweep on cached model evidence with lazy residual ONNX fill,
//! unified with `eval_v2` / `diag_v2` exact Gate 1+2 UDS `inspect_coverage` scoring.
mod prepare;

use crate::{
    arbiter_replay::ReplayStage,
    cache::Result,
    calibration_ops::{RawCalibration, fit_calibration_fixed_temp},
    cmd_eval::{EvalArgs, open_bank},
    datasets::{DOCTOR_PROBE, load_cal_tsv, load_cascade_cal_rows, load_diagonal},
    residual_check::{micros_to_ms_rounded, project_152fz_doc, ratio_rounded},
};
use broxy_gate2d::domain::{adjudicate::Priors, audit::Outcome};
use prepare::{eval_sweep_suite, prep_jsonl, prepare_suite, push_norm};
use serde_json::{Value, json};
use std::{fs, time::Instant};

fn count_e4_152fz_leaks(
    e4_labels: &[Vec<String>],
    missing_by_doc: &[Vec<usize>],
    outcomes_by_doc: &[Outcome],
) -> Result<usize> {
    if e4_labels.len() != missing_by_doc.len() || e4_labels.len() != outcomes_by_doc.len() {
        return Err(format!(
            "e4 row length mismatch (fail-closed): labels={}, missing={}, outcomes={}",
            e4_labels.len(),
            missing_by_doc.len(),
            outcomes_by_doc.len()
        )
        .into());
    }
    let mut leaks = 0usize;
    for ((doc_types, miss), outcome) in e4_labels
        .iter()
        .zip(missing_by_doc)
        .zip(outcomes_by_doc)
    {
        if project_152fz_doc(doc_types, miss, *outcome == Outcome::BrokenLock).1 {
            leaks += 1;
        }
    }
    Ok(leaks)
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
    if !steps.is_finite() || steps < 0.0 || steps > 1000.0 {
        return Err("sweep grid exceeds 1001 points".into());
    }
    let mut count = 0usize;
    while count <= 1001 && f32::from(u16::try_from(count)?) <= steps {
        count += 1;
    }
    if count == 0 || count > 1001 {
        return Err("invalid sweep point count".into());
    }
    Ok(count)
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
        args.repo
            .join(".broxy/gate2-round45/evidence/e4-labels.json"),
    )?)?;
    if e4_labels.len() != e4_s.total {
        return Err(format!(
            "e4 labels count ({}) != e4 suite row count ({}) (fail-closed)",
            e4_labels.len(),
            e4_s.total
        )
        .into());
    }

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
    let mut points = Vec::with_capacity(n_points);
    for step_idx in 0..n_points {
        let t_raw = t_min + f32::from(u16::try_from(step_idx)?) * step;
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

        let e4_fz_leaks =
            count_e4_152fz_leaks(&e4_labels, &e4.missing_by_doc, &e4.outcomes_by_doc)?;
        let e3_kept_pct = ratio_rounded(e3.kept, e3.useful, 100.0, 100.0)?;
        points.push(json!({
            "t_small": t_small_fixed, "t_base": t_round, "doctor_ok": doctor_ok,
            "cut_business_0": raw_t.cuts[0][0], "cut_business_5": raw_t.cuts[0][5], "cut_medical_0": raw_t.cuts[3][0],
            "e4_152fz_leaks": e4_fz_leaks, "e4_raw_leaks": e4.leaked, "e4_broken_locks": e4.broken_locks, "diagonal_leaks": dg.leaked,
            "e7_leaks": e7.leaked, "e7_fp": e7.over, "public4_fp": loc.over,
            "e3_leaks": e3.leaked, "e3_kept_pct": e3_kept_pct,
        }));
    }

    let sweep_ms = sweep_start.elapsed().as_millis();
    let stats_json = json!({
        "small": bank.small.stats, "base": bank.base.stats,
        "residual_lazy_misses": bank.residual_misses,
        "residual_lazy_onnx_ms": micros_to_ms_rounded(u128::from(bank.residual_onnx_us))?,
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

    #[test]
    fn sweep_e4_projection_counts_broken_lock_and_oob_missing_fail_closed() {
        let labels = vec![
            vec!["STREET".into()],
            vec!["CITY".into()],
            vec!["URL".into()],
            Vec::new(),
        ];
        let missing = vec![vec![], vec![1], vec![0], vec![]];
        let outcomes = vec![
            Outcome::BrokenLock,
            Outcome::Leak,
            Outcome::Leak,
            Outcome::BrokenLock,
        ];
        // Doc 0 (sensitive STREET + BrokenLock): 1 leak.
        // Doc 1 (sensitive CITY + OOB missing=[1]): 1 leak.
        // Doc 2 (sensitive URL + missing=[0]): 0 leaks.
        // Doc 3 (clean labels=[] + missing=[] + BrokenLock): 0 E4 leaks (tracked in broken_locks/over).
        assert_eq!(count_e4_152fz_leaks(&labels, &missing, &outcomes).ok(), Some(2));
    }

    #[test]
    fn sweep_e4_projection_rejects_row_length_mismatch_fail_closed() {
        // Dropping a label row MUST fail closed instead of silently truncating a trailing BrokenLock.
        let short_labels = vec![vec!["STREET".into()], vec!["CITY".into()]];
        let missing = vec![vec![], vec![], vec![]];
        let outcomes = vec![Outcome::Protected, Outcome::Protected, Outcome::BrokenLock];
        assert!(count_e4_152fz_leaks(&short_labels, &missing, &outcomes).is_err());

        // Dropping an outcome row MUST also fail closed (cannot silently default BrokenLock -> false).
        let full_labels = vec![vec!["STREET".into()], vec!["CITY".into()], vec!["STREET".into()]];
        let short_outcomes = vec![Outcome::Protected, Outcome::Protected];
        assert!(count_e4_152fz_leaks(&full_labels, &missing, &short_outcomes).is_err());

        // Dropping a missing row MUST also fail closed.
        let short_missing = vec![vec![], vec![]];
        assert!(count_e4_152fz_leaks(&full_labels, &short_missing, &outcomes).is_err());
    }
}
