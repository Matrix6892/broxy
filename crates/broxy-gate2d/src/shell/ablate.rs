//! Dev-only comparison with one fixed checkpoint. Never reads the sealed test set.
use super::{
    Result,
    model::{Model, Variant},
};
use crate::domain::{
    audit::upper_bound,
    corpus::{decode, validate},
    score::Score,
    wire::response,
};
use broxy_proxy::{Gate2Decision, Gate2Request, verify_gate2_v1_response};
use std::{collections::BTreeSet, path::Path};

pub fn compare(model: &mut Model, path: &Path) -> Result<()> {
    let mut reports = Vec::new();
    for variant in [
        Variant::Bio,
        Variant::Deployed,
        Variant::Fixed(0.05),
        Variant::Fixed(0.25),
        Variant::Fixed(0.50),
        Variant::Fixed(0.75),
        Variant::Fixed(0.95),
    ] {
        let mut score = Score::default();
        let mut groups = BTreeSet::new();
        let mut leaked = BTreeSet::new();
        let mut pairs = Vec::new();
        let mut uncertain = 0;
        for line in std::fs::read_to_string(path)?.lines() {
            let case = decode(line)?;
            validate(&case)?;
            let group = case.id.rsplit_once('-').ok_or("expected dev split")?.0;
            let val = case.id.starts_with("val-");
            if !val && !case.id.starts_with("holdout-") && !case.id.starts_with("challenge-") {
                return Err("non-dev ID".into());
            }
            let req = Gate2Request::new(case.id.to_owned(), case.text.to_owned());
            let decision = match model.predict_variant(&case.text, None, variant) {
                Ok(Some(hits)) => match response(&req, &hits) {
                    Ok(wire) => verify_gate2_v1_response(&case.id, &case.text, &wire),
                    Err(reason) => Gate2Decision::FailClosed(reason),
                },
                Err(e) if e.to_string() == "armored lock violation in gate2 span" => {
                    score.rejected("armored lock violation in gate2 span");
                    Gate2Decision::FailClosed("armored lock violation in gate2 span")
                }
                Err(e) => return Err(e),
                Ok(None) => {
                    uncertain += 1;
                    Gate2Decision::FailClosed("uncertain")
                }
            };
            let before = score.failed_ids.len();
            let leaks = score.leaks;
            score.add(&case, &decision);
            if val && !case.gold_spans.is_empty() {
                groups.insert(group.to_owned());
                if score.leaks > leaks {
                    leaked.insert(group.to_owned());
                }
            }
            if !val {
                pairs.push(score.failed_ids.len() == before);
            }
        }
        let upper = if groups.is_empty() || !matches!(variant, Variant::Fixed(_)) {
            None
        } else {
            Some(upper_bound(
                u32::try_from(leaked.len())?,
                u32::try_from(groups.len())?,
                0.05 / 5.,
            )?)
        };
        let (complete, tail) = pairs.as_chunks::<2>();
        if !tail.is_empty() {
            return Err("incomplete pair".into());
        }
        reports.push(serde_json::json!({"variant":variant,"uncertain":uncertain,"sensitive":score.sensitive,"leaks":score.leaks,
            "blocks":score.blocks,"over":score.over_redactions,"preserved":score.preserved,
            "families":groups.len(),"leaking_families":leaked.len(),"simultaneous_upper95":upper,
            "pairs":complete.len(),"joint_ok":complete.iter().filter(|p|p[0]&&p[1]).count()}));
    }
    println!("{}", serde_json::to_string(&reports)?);
    Ok(())
}
