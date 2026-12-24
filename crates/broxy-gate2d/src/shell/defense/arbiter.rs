//! Opt-in policy. All inference shares one UDS deadline and the two frozen
//! encoders. No corpus text, dataset name or source metadata enters a decision.
use super::{Chain, Deadline, Hit, Result, Variant, reverify};
use crate::domain::{
    adjudicate::{Anchor, Genre, strictest},
    calibration::{Calibration, Decision, Observation},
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
    fn decision(&self, text: &str, row: Observation, hits: &[Hit]) -> Result<Decision> {
        if matches!(self.stage, Stage::Guarded | Stage::Precision) {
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
        let (observed, mut hits) = self.collect_votes(text, limit)?;
        if matches!(self.stage, Stage::Guarded | Stage::Precision)
            && observed.ctx.genre == Genre::Code
            && !matches!(observed.ctx.anchor, Anchor::Quasi | Anchor::Confidential)
            && hits.is_empty()
            && crate::domain::surface::declaration(text)
        {
            return Ok((Some(Vec::new()), b'S'));
        }
        let vote = self.decision(text, observed, &hits)?;
        if matches!(self.stage, Stage::Guarded | Stage::Precision)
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
        if self.stage == Stage::Precision && vote != Decision::Safe {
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
                let names = if matches!(self.stage, Stage::Guarded | Stage::Precision)
                    && vote == Decision::Exact
                {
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
