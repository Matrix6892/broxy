//! 100% bit-exact model-evidence arbiter replay (Precision & Cascade) with lazy residual ONNX fill.
use crate::{
    cache::{EvidenceCache, Result, sha256_bytes},
    model_pool::{CacheStats, ModelAssets, OnnxWorker, prefill_parallel},
    residual_check::{harmless_residual, project_spans_with_prefer},
};
use broxy_gate2d::domain::{
    adjudicate::{Anchor, Genre, Priors, multiple_clauses, strictest},
    calibration::{Calibration, Decision, Observation, decide_guarded_or_precision},
    cascade::{
        CascadeCalRow, CascadeConfig, CascadeDecision, CascadeFitReport, SmallSummary,
        evaluate_fast_exit, fit_cascade, structural_guard_clear,
    },
    prose::{self, Review},
    reverify,
    surface,
    wire::{Hit, Kind},
};
use broxy_proxy::domain::gate2_proto::armored_ranges;
use broxy_ru_pii::domain::orthography::normalize;
use ort::environment::Environment;
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayStage {
    Precision,
    Cascade,
}

/// Owned model bank (no struct lifetimes) holding ORT env, verified model assets, caches, and lazy workers.
pub struct ModelBank {
    pub env: Arc<Environment>,
    pub assets: [ModelAssets; 2],
    pub caches: [EvidenceCache; 2],
    pub workers: [Option<OnnxWorker>; 2],
    pub stats: [CacheStats; 2],
    pub residual_misses: u64,
    pub residual_onnx_us: u64,
}

impl ModelBank {
    pub fn new(
        env: Arc<Environment>,
        small_assets: ModelAssets,
        base_assets: ModelAssets,
        small_cache: EvidenceCache,
        base_cache: EvidenceCache,
    ) -> Self {
        Self {
            env,
            assets: [small_assets, base_assets],
            caches: [small_cache, base_cache],
            workers: [None, None],
            stats: [CacheStats::default(), CacheStats::default()],
            residual_misses: 0,
            residual_onnx_us: 0,
        }
    }

    pub fn prefill(
        &mut self,
        small_views: &[String],
        base_views: &[String],
        workers: usize,
    ) -> Result<(CacheStats, CacheStats)> {
        let s0 = prefill_parallel(&self.env, &self.assets[0], &mut self.caches[0], small_views, workers)?;
        let s1 = prefill_parallel(&self.env, &self.assets[1], &mut self.caches[1], base_views, workers)?;
        Ok((s0, s1))
    }

    pub fn save_caches(&mut self) -> Result<()> {
        self.caches[0].save()?;
        self.caches[1].save()?;
        Ok(())
    }

    pub fn reset_counters(&mut self) {
        self.stats = [CacheStats::default(), CacheStats::default()];
        self.residual_misses = 0;
        self.residual_onnx_us = 0;
    }

    pub fn eval_model(
        &mut self,
        idx: usize,
        text: &str,
        is_residual: bool,
    ) -> Result<(f32, Vec<Hit>)> {
        if text.len() > 65536 {
            return Err("oversized frame".into());
        }
        let locked = armored_ranges(text);
        let view = normalize(text, &locked)?;
        let norm_sha = sha256_bytes(view.text().as_bytes());
        let (peak, spans) = if let Some(rec) = self.caches[idx].get(&norm_sha) {
            self.stats[idx].hits += 1;
            (rec.peak_risk, rec.viterbi_spans.clone())
        } else {
            let started = Instant::now();
            if self.workers[idx].is_none() {
                self.workers[idx] = Some(OnnxWorker::open(&self.env, &self.assets[idx], 4)?);
            }
            let worker = self.workers[idx].as_mut().ok_or("worker init")?;
            let rec = worker.extract_norm_view(view.text())?;
            let dt = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            self.stats[idx].misses += 1;
            self.stats[idx].onnx_us += dt;
            if is_residual {
                self.residual_misses += 1;
                self.residual_onnx_us += dt;
            }
            let peak = rec.peak_risk;
            let spans = rec.viterbi_spans.clone();
            self.caches[idx].insert(rec);
            (peak, spans)
        };
        let hits = project_spans_with_prefer(text, &view, &spans)?;
        Ok((peak, hits))
    }

    pub fn collect_votes(
        &mut self,
        priors: &Priors,
        text: &str,
        is_residual: bool,
    ) -> Result<(Observation, Vec<Hit>)> {
        let ctx = priors.assess(text);
        let (p0, h0) = self.eval_model(0, text, is_residual)?;
        let (p1, h1) = self.eval_model(1, text, is_residual)?;
        let k0 = h0.iter().map(|x| x.kind).reduce(strictest);
        let k1 = h1.iter().map(|x| x.kind).reduce(strictest);
        let mut hits = h0;
        hits.extend(h1);
        Ok((
            Observation {
                ctx,
                peaks: [p0, p1],
                kinds: [k0, k1],
            },
            hits,
        ))
    }

    pub fn collect_cascade(
        &mut self,
        priors: &Priors,
        cascade_cfg: &CascadeConfig,
        text: &str,
    ) -> Result<Option<(Observation, Vec<Hit>)>> {
        let ctx = priors.assess(text);
        let (peak_small, small_hits) = self.eval_model(0, text, false)?;
        let probe = SmallSummary {
            ctx,
            peak_small,
            small_hits_empty: small_hits.is_empty(),
            session_escalate: false,
        };
        if evaluate_fast_exit(text, probe, cascade_cfg) == CascadeDecision::FastSafe {
            return Ok(None);
        }
        let (peak_base, base_hits) = self.eval_model(1, text, false)?;
        let k0 = small_hits.iter().map(|x| x.kind).reduce(strictest);
        let k1 = base_hits.iter().map(|x| x.kind).reduce(strictest);
        let mut hits = small_hits;
        hits.extend(base_hits);
        Ok(Some((
            Observation {
                ctx,
                peaks: [peak_small, peak_base],
                kinds: [k0, k1],
            },
            hits,
        )))
    }

    fn inspect_residual(
        &mut self,
        priors: &Priors,
        cal: &Calibration,
        text: &str,
        local_name: bool,
    ) -> bool {
        if !text.contains(char::is_alphanumeric) {
            return true;
        }
        let Ok((row, residual_hits)) = self.collect_votes(priors, text, true) else {
            return false;
        };
        if decide_guarded_or_precision(text, row, &residual_hits, cal) == Decision::Safe {
            return true;
        }
        local_name
            && row.ctx.anchor == Anchor::Absent
            && harmless_residual(text)
            && !(row.kinds.iter().all(Option::is_some)
                && row.kinds[0] == row.kinds[1]
                && row.peaks.iter().all(|x| *x >= 0.9))
    }

    /// 100% bit-exact mirror of `broxy_gate2d::shell::defense::arbiter::Chain::arbitrate`.
    pub fn arbitrate(
        &mut self,
        priors: &Priors,
        stage: ReplayStage,
        cal: &Calibration,
        cascade_cfg: Option<&CascadeConfig>,
        text: &str,
    ) -> Result<(Option<Vec<Hit>>, u8)> {
        let (observed, mut hits) = if stage == ReplayStage::Cascade {
            let cfg = cascade_cfg.ok_or("missing cascade config")?;
            match self.collect_cascade(priors, cfg, text)? {
                None => return Ok((Some(Vec::new()), b'F')),
                Some(pair) => pair,
            }
        } else {
            self.collect_votes(priors, text, false)?
        };

        if observed.ctx.genre == Genre::Code
            && !matches!(observed.ctx.anchor, Anchor::Quasi | Anchor::Confidential)
            && hits.is_empty()
            && surface::declaration(text)
        {
            return Ok((Some(Vec::new()), b'S'));
        }
        let vote = decide_guarded_or_precision(text, observed, &hits, cal);
        if vote != Decision::Safe
            && observed.ctx.refs > 0
            && multiple_clauses(text)
            && (observed.kinds.iter().any(Option::is_none)
                || observed.kinds[0] != observed.kinds[1]
                || !matches!(observed.kinds[0], Some(Kind::Person | Kind::Address)))
        {
            return Ok((None, b'C'));
        }
        if vote != Decision::Safe {
            match prose::assess(text, observed.ctx, &hits)? {
                Review::Clear => return Ok((Some(Vec::new()), b'S')),
                Review::Names(names) if vote == Decision::Exact => {
                    let (out, n) =
                        reverify::structured(text, names, reverify::Markers::Blank, |rest| {
                            self.inspect_residual(priors, cal, rest, true)
                        })?;
                    return Ok((Some(out), if n == 0 { b'A' } else { b'B' }));
                }
                Review::Names(_) | Review::Continue => {}
            }
        }
        match vote {
            Decision::Safe => Ok((Some(Vec::new()), b'S')),
            Decision::Block => Ok((None, b'C')),
            Decision::Exact | Decision::Clause => {
                let names = if vote == Decision::Exact {
                    surface::reinforce(text, &mut hits)?
                } else {
                    0
                };
                let (out, n) = reverify::structured_local(
                    text,
                    hits,
                    reverify::Markers::Blank,
                    |residual, local_name| {
                        if vote == Decision::Clause {
                            return false;
                        }
                        self.inspect_residual(priors, cal, residual, names > 0 && local_name)
                    },
                )?;
                Ok((Some(out), if n == 0 { b'A' } else { b'B' }))
            }
        }
    }

    pub fn fit_r4_from_rows(
        &mut self,
        priors: &Priors,
        rows: &[(bool, String)],
    ) -> Result<(Calibration, Vec<(Observation, bool)>)> {
        let mut obs = Vec::with_capacity(rows.len());
        for (y, text) in rows {
            let (row, _) = self.collect_votes(priors, text, false)?;
            obs.push((row, *y));
        }
        let cal = Calibration::fit(&obs)?;
        Ok((cal, obs))
    }

    pub fn fit_cascade_from_rows(
        &mut self,
        priors: &Priors,
        rows: &[(bool, String)],
        cap: f32,
    ) -> Result<CascadeFitReport> {
        let mut cal_rows = Vec::with_capacity(rows.len());
        for (positive, text) in rows {
            let ctx = priors.assess(text);
            let (peak, hits) = self.eval_model(0, text, false)?;
            cal_rows.push(CascadeCalRow {
                positive: *positive,
                peak_small: peak,
                small_hits_empty: hits.is_empty(),
                structural_clear: structural_guard_clear(text, ctx),
            });
        }
        Ok(fit_cascade(&cal_rows, 0.95, cap)?)
    }
}
