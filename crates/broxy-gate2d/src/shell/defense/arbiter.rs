//! Opt-in policy. All inference shares one UDS deadline and the two frozen
//! encoders. No corpus text, dataset name or source metadata enters a decision.
use super::{Chain, Deadline, Hit, Result, Variant, reverify};
use crate::domain::{
    adjudicate::{Anchor, Genre, strictest},
    calibration::{Calibration, Decision, Observation},
    cascade::{
        CascadeCalRow, CascadeConfig, CascadeDecision, CascadeFitReport, SmallSummary,
        evaluate_fast_exit, fit_cascade as domain_fit_cascade, structural_guard_clear,
    },
};
#[derive(Default, serde::Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Stage {
    #[default]
    Legacy,
    Union,
    Context,
    Calibrated,
    Guarded,
    Precision,
    Cascade,
}
impl Chain {
    fn collect_votes(&mut self, text: &str, limit: &Deadline) -> Result<(Observation, Vec<Hit>)> {
        let variant = if self.stage == Stage::Union {
            Variant::Union
        } else {
            Variant::Structured
        };
        let mut evidence = Observation {
            ctx: self.priors.assess(text),
            peaks: [0.; 2],
            kinds: [None; 2],
        };
        let mut hits = Vec::new();
        for (i, m) in self.members.iter_mut().enumerate() {
            let h = m
                .model
                .timed(text, None, variant, limit)?
                .ok_or("missing model reply")?;
            *evidence.peaks.get_mut(i).ok_or("extra member")? = m.model.peak;
            *evidence.kinds.get_mut(i).ok_or("extra kind")? =
                h.iter().map(|x| x.kind).reduce(strictest);
            hits.extend(h);
        }
        limit.check()?;
        Ok((evidence, hits))
    }
    fn collect_cascade(
        &mut self,
        text: &str,
        limit: &Deadline,
    ) -> Result<Option<(Observation, Vec<Hit>)>> {
        let ctx = self.priors.assess(text);
        let cascade_cfg = self.cascade.ok_or("unfitted cascade")?;
        let small = self.members.first_mut().ok_or("missing small model")?;
        let small_hits = small
            .model
            .timed(text, None, Variant::Structured, limit)?
            .ok_or("missing model reply")?;
        let peak_small = small.model.peak;
        limit.check()?;
        let fast_probe = SmallSummary {
            ctx,
            peak_small,
            small_hits_empty: small_hits.is_empty(),
            session_escalate: false,
        };
        if check_fast_safe_deadline(text, fast_probe, &cascade_cfg, || limit.check())? {
            return Ok(None);
        }
        let base = self.members.get_mut(1).ok_or("missing base model")?;
        let base_hits = base
            .model
            .timed(text, None, Variant::Structured, limit)?
            .ok_or("missing model reply")?;
        let peak_base = base.model.peak;
        limit.check()?;
        let small_kind = small_hits.iter().map(|x| x.kind).reduce(strictest);
        let base_kind = base_hits.iter().map(|x| x.kind).reduce(strictest);
        let mut hits = small_hits;
        hits.extend(base_hits);
        Ok(Some((
            Observation {
                ctx,
                peaks: [peak_small, peak_base],
                kinds: [small_kind, base_kind],
            },
            hits,
        )))
    }
    fn decision(&self, text: &str, row: Observation, hits: &[Hit]) -> Result<Decision> {
        if matches!(
            self.stage,
            Stage::Guarded | Stage::Precision | Stage::Cascade
        ) {
            let cal = self.calibration.as_ref().ok_or("unfitted calibration")?;
            return Ok(crate::domain::calibration::decide_guarded_or_precision(
                text, row, hits, cal,
            ));
        }
        if self.stage == Stage::Calibrated {
            return Ok(self
                .calibration
                .as_ref()
                .ok_or("unfitted calibration")?
                .predict(row));
        }
        let public = !row.ctx.explicit_anchor
            && !row.ctx.has_person_name
            && row.ctx.evidence > 0
            && matches!(row.ctx.genre, Genre::Medical | Genre::Public | Genre::Code);
        if self.stage == Stage::Context && public {
            return Ok(Decision::Safe);
        }
        if row.kinds.iter().any(Option::is_some) {
            return Ok(Decision::Exact);
        }
        if row.ctx.anchor == Anchor::Absent && row.peaks.iter().all(|p| *p < 0.5) {
            return Ok(Decision::Safe);
        }
        Ok(Decision::Block)
    }
    pub(super) fn arbitrate(
        &mut self,
        text: &str,
        limit: &Deadline,
    ) -> Result<(Option<Vec<Hit>>, u8)> {
        let (observed, mut hits) = if self.stage == Stage::Cascade {
            match self.collect_cascade(text, limit)? {
                None => return Ok((Some(Vec::new()), b'F')),
                Some(pair) => pair,
            }
        } else {
            self.collect_votes(text, limit)?
        };
        let guarded_or_precision = matches!(
            self.stage,
            Stage::Guarded | Stage::Precision | Stage::Cascade
        );
        if guarded_or_precision
            && observed.ctx.genre == Genre::Code
            && !matches!(observed.ctx.anchor, Anchor::Quasi | Anchor::Confidential)
            && hits.is_empty()
            && crate::domain::surface::declaration(text)
        {
            return Ok((Some(Vec::new()), b'S'));
        }
        let vote = self.decision(text, observed, &hits)?;
        if guarded_or_precision
            && vote != Decision::Safe
            && observed.ctx.refs > 0
            && crate::domain::adjudicate::multiple_clauses(text)
            && (observed.kinds.iter().any(Option::is_none)
                || observed.kinds[0] != observed.kinds[1]
                || !matches!(
                    observed.kinds[0],
                    Some(crate::domain::wire::Kind::Person | crate::domain::wire::Kind::Address)
                ))
        {
            // A role or condition can be located outside the clause containing the direct identifier.
            return Ok((None, b'C'));
        }
        if matches!(self.stage, Stage::Precision | Stage::Cascade) && vote != Decision::Safe {
            use crate::domain::prose::{self, Review};
            match prose::assess(text, observed.ctx, &hits)? {
                Review::Clear => return Ok((Some(Vec::new()), b'S')),
                Review::Names(names) if vote == Decision::Exact => {
                    let (out, n) =
                        reverify::structured(text, names, reverify::Markers::Blank, |rest| {
                            self.inspect_residual(rest, limit, true)
                        })?;
                    limit.check()?;
                    return Ok((Some(out), if n == 0 { b'A' } else { b'B' }));
                }
                Review::Names(_) | Review::Continue => {}
            }
        }
        match vote {
            Decision::Safe => Ok((Some(Vec::new()), b'S')),
            Decision::Block => Ok((None, b'C')),
            Decision::Exact | Decision::Clause => {
                let names = if guarded_or_precision && vote == Decision::Exact {
                    crate::domain::surface::reinforce(text, &mut hits)?
                } else {
                    0
                };
                let (out, n) = reverify::structured_local(
                    text,
                    hits,
                    if self.stage == Stage::Union {
                        self.markers
                    } else {
                        reverify::Markers::Blank
                    },
                    |residual, local_name| {
                        if vote == Decision::Clause {
                            return false;
                        }
                        if self.stage == Stage::Union {
                            return self.clear(residual, limit);
                        }
                        self.inspect_residual(residual, limit, names > 0 && local_name)
                    },
                )?;
                limit.check()?;
                Ok((Some(out), if n == 0 { b'A' } else { b'B' }))
            }
        }
    }
    fn inspect_residual(&mut self, text: &str, limit: &Deadline, local_name: bool) -> bool {
        if !text.contains(char::is_alphanumeric) {
            return true;
        }
        if limit
            .until
            .saturating_duration_since(std::time::Instant::now())
            < std::time::Duration::from_millis(200)
        {
            return false;
        }
        let Ok((row, residual_hits)) = self.collect_votes(text, limit) else {
            return false;
        };
        if matches!(self.decision(text, row, &residual_hits), Ok(Decision::Safe)) {
            return true;
        }
        local_name
            && row.ctx.anchor == Anchor::Absent
            && crate::domain::adjudicate::harmless_residual(text)
            && !(row.kinds.iter().all(Option::is_some)
                && row.kinds[0] == row.kinds[1]
                && row.peaks.iter().all(|x| *x >= 0.9))
    }
}
pub(super) fn fit(mut chain: Chain, data: &std::path::Path) -> Result<Calibration> {
    if chain.members.len() != 2 || chain.stage != Stage::Context {
        return Err("two context members required".into());
    }
    let mut rows = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for line in std::fs::read_to_string(data)?.lines() {
        let (label, text) = line.split_once('\t').ok_or("missing class")?;
        if text.is_empty() || !seen.insert(text.to_lowercase()) {
            return Err("empty or duplicate control".into());
        }
        let y = match label {
            "1" => true,
            "0" => false,
            _ => return Err("unknown class".into()),
        };
        let deadline = Deadline::new(std::time::Instant::now())?;
        let (row, _) = chain.collect_votes(text, &deadline)?;
        rows.push((row, y));
    }
    Ok(Calibration::fit(&rows)?)
}

pub(super) fn fit_cascade(
    mut chain: Chain,
    rows: &[(bool, String)],
    confidence: f64,
    cap: f32,
) -> Result<CascadeFitReport> {
    if chain.members.len() != 2 || chain.stage != Stage::Context {
        return Err("two context members required".into());
    }
    let mut cal_rows = Vec::with_capacity(rows.len());
    let mut seen = std::collections::BTreeSet::new();
    for (positive, text) in rows {
        if text.is_empty() || !seen.insert(text.to_lowercase()) {
            return Err("empty or duplicate cascade calibration row".into());
        }
        let ctx = chain.priors.assess(text);
        let deadline = Deadline::new(std::time::Instant::now())?;
        let small = chain.members.first_mut().ok_or("missing small model")?;
        let small_hits = small
            .model
            .timed(text, None, Variant::Structured, &deadline)?
            .ok_or("missing small reply")?;
        let peak_small = small.model.peak;
        deadline.check()?;
        cal_rows.push(CascadeCalRow {
            positive: *positive,
            peak_small,
            small_hits_empty: small_hits.is_empty(),
            structural_clear: structural_guard_clear(text, ctx),
        });
    }
    Ok(domain_fit_cascade(&cal_rows, confidence, cap)?)
}

fn check_fast_safe_deadline(
    text: &str,
    probe: SmallSummary,
    cfg: &CascadeConfig,
    check_deadline: impl FnOnce() -> Result<()>,
) -> Result<bool> {
    if evaluate_fast_exit(text, probe, cfg) == CascadeDecision::FastSafe {
        check_deadline()?;
        Ok(true)
    } else {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::adjudicate::Priors;

    #[test]
    fn expired_deadline_after_cascade_guards_fails_closed_never_fast_safe()
    -> std::result::Result<(), &'static str> {
        let priors = Priors::new()?;
        let text = "По условиям публичной оферты возврат товара допускается в течение 14 дней.";
        let probe = SmallSummary {
            ctx: priors.assess(text),
            peak_small: 0.0005,
            small_hits_empty: true,
            session_escalate: false,
        };
        let cfg = CascadeConfig {
            t_safe_low: 0.002,
            confidence: 0.95,
            crc_alpha_upper: 0.0408,
            crc_expected_risk: 0.0137,
            cal_positives: 72,
            cal_clean: 356,
        };
        let live = check_fast_safe_deadline(text, probe, &cfg, || Ok(()));
        assert!(matches!(live, Ok(true)));
        let expired =
            check_fast_safe_deadline(text, probe, &cfg, || Err("request deadline".into()));
        assert!(
            expired.is_err(),
            "expired deadline must fail closed, never FastSafe"
        );
        Ok(())
    }
}
