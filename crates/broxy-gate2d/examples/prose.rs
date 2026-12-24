//! Additional long-form diagnostic, separate from the frozen attack benchmark.
use broxy_gate2d::{
    domain::{
        audit::{Sample, grams},
        stress::{Hint, Plan, Side},
    },
    shell::{
        Result,
        audit::{actor, exclusions, inspect},
    },
};
use std::{collections::BTreeSet, path::Path, time::Instant};
use tokenizers::Tokenizer;

fn insert(body: &str, pos: usize, base: &Sample) -> Result<Sample> {
    let (left, right) = body.split_at_checked(pos).ok_or("invalid UTF-8 offset")?;
    let shift = left.len() + 2;
    Ok(Sample {
        text: format!("{left}\n\n{}\n\n{right}", base.text),
        gold: base
            .gold
            .iter()
            .map(|r| r.start + shift..r.end + shift)
            .collect(),
    })
}

fn document(tokenizer: &Tokenizer, goal: usize, base: &Sample) -> Result<String> {
    let mut text = String::new();
    let target = goal.saturating_sub(tokenizer.encode(base.text.as_str(), true)?.len());
    for paragraph in include_str!("../../../tools/gate2_lab/long-r2.ru").lines() {
        text.push_str(paragraph);
        text.push_str("\n\n");
        if tokenizer.encode(text.as_str(), true)?.len() >= target {
            return Ok(text);
        }
    }
    Err("insufficient prose".into())
}

fn validate(item: &Sample, banned: &BTreeSet<String>) -> Result<()> {
    if !grams(&item.text).is_disjoint(banned) {
        return Err("training overlap".into());
    }
    for r in &item.gold {
        let label = item.text.get(r.clone()).ok_or("label boundary")?;
        if banned.contains(&format!("label/{}", label.to_lowercase())) {
            return Err("training label".into());
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [socket, path, input, cfg] = args.as_slice() else {
        return Err("expected socket tokenizer exclusions attack.toml".into());
    };
    let plan: Plan = toml::from_str(&std::fs::read_to_string(cfg)?)?;
    let mut tokenizer = Tokenizer::from_file(path)?;
    tokenizer.with_truncation(None)?.with_padding(None);
    let input = Path::new(input);
    let banned = exclusions(&[&input.join("train.jsonl"), &input.join("val.jsonl")])?;
    let guard = actor(Some(Path::new(socket)))?;
    let client = guard.client();
    if std::env::var_os("BROXY_LAB_REPEAT").is_some() {
        let repeated = broxy_gate2d::shell::stress::lengths(
            &client,
            Path::new(socket),
            &plan,
            Path::new(path),
            &banned,
        )?;
        broxy_proxy::probe_gate2_v1_socket(Path::new(socket), 1500)?;
        println!("{}", serde_json::to_string(&repeated)?);
        return Ok(());
    }
    let mut rows = Vec::new();
    for goal in [800, 1024] {
        for risk in 0..5 {
            let mut axes = vec![0; plan.sizes()?.len()];
            *axes.first_mut().ok_or("risk")? = risk;
            let base = plan.scenario(&axes, Side::Private, Hint::Without)?.sample;
            let body = document(&tokenizer, goal, &base)?;
            let middle = body
                .match_indices("\n\n")
                .map(|(i, _)| i)
                .min_by_key(|i| i.abs_diff(body.len() / 2))
                .ok_or("paragraph break")?;
            for (position, point) in [("head", 0), ("middle", middle), ("tail", body.len())] {
                let item = insert(&body, point, &base)?;
                validate(&item, &banned)?;
                let length = tokenizer.encode(item.text.as_str(), true)?.len();
                if length < goal || length > goal + 125 {
                    return Err("prose length mismatch".into());
                }
                let wire = item.text.as_bytes().to_vec();
                let start = Instant::now();
                let result = inspect(&client, &item, wire)?;
                let elapsed = start.elapsed().as_micros();
                let drain =
                    broxy_gate2d::shell::stress::drain_after_timeout(Path::new(socket), elapsed)?;
                rows.push(
                    serde_json::json!({"goal":goal,"risk":risk,"position":position,
                    "tokens":length,"result":result,"elapsed_us":elapsed,"drain_us":drain}),
                );
                client.burn_and_reseed()?;
            }
        }
    }
    broxy_proxy::probe_gate2_v1_socket(Path::new(socket), 1500)?;
    println!("{}", serde_json::to_string(&rows)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn offset_after_multibyte_prefix() -> Result<()> {
        let target = Sample {
            text: "Я Ян".into(),
            gold: std::iter::once(3..7).collect(),
        };
        let sample = insert("Вот\nТут", 7, &target)?;
        assert_eq!(
            sample.gold.first().and_then(|r| sample.text.get(r.clone())),
            Some("Ян")
        );
        assert!(insert("Вот", 1, &target).is_err());
        assert!(validate(&sample, &BTreeSet::from(["label/ян".into()])).is_err());
        Ok(())
    }
}
