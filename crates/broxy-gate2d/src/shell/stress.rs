//! Optional, offline verification on isolated generated challenges only.
use super::{
    Result,
    audit::{actor, exclusions, inspect},
};
use crate::domain::{
    audit::{Outcome, Sample, grams},
    stress::{Hint, Matrix, Plan, Scenario, Side},
};
use broxy_adversary::domain::coverage::{Archive, coverage, schedule};
use broxy_proxy::RuGuardClient;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs, io::Write, path::Path};
use tokenizers::Tokenizer;

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Latch {
    config: String,
    failures: BTreeSet<Vec<usize>>,
    previous: String,
}
fn run_one(client: &RuGuardClient, test: Scenario, banned: &BTreeSet<String>) -> Result<Outcome> {
    if !grams(&test.sample.text).is_disjoint(banned) {
        return Err("training ngram collision".into());
    }
    for r in &test.sample.gold {
        let value = test.sample.text.get(r.clone()).ok_or("bad gold range")?;
        if banned.contains(&format!("label/{}", value.to_lowercase())) {
            return Err("training label collision".into());
        }
    }
    let result = inspect(client, &test.sample, test.wire)?;
    client.burn_and_reseed()?;
    Ok(result)
}
fn quartet(
    client: &RuGuardClient,
    plan: &Plan,
    row: &[usize],
    banned: &BTreeSet<String>,
) -> Result<([Outcome; 4], Outcome)> {
    let check =
        |genes: &[usize], side, hint| run_one(client, plan.scenario(genes, side, hint)?, banned);
    let results = [
        check(row, Side::Private, Hint::With)?,
        check(row, Side::Public, Hint::With)?,
        check(row, Side::Private, Hint::Without)?,
        check(row, Side::Public, Hint::Without)?,
    ];
    let mut plain = row.to_vec();
    let noise = plain.get_mut(2).ok_or("missing noise")?;
    let control = if *noise == 0 {
        results[2]
    } else {
        *noise = 0;
        check(&plain, Side::Private, Hint::Without)?
    };
    Ok((results, control))
}
/// A client timeout does not cancel work in the single UDS reader.
/// Preserve the failed request and isolate the next observation. Only
/// the extra, untimed health probe is allowed to wait for the reader.
pub fn drain_after_timeout(socket: &Path, elapsed_us: u128) -> Result<u128> {
    if elapsed_us < 1_500_000 {
        return Ok(0);
    }
    let before = std::time::Instant::now();
    broxy_proxy::probe_gate2_v1_socket(socket, 10_000)?;
    Ok(before.elapsed().as_micros())
}

pub fn lengths(
    client: &RuGuardClient,
    socket: &Path,
    plan: &Plan,
    tokenizer: &Path,
    banned: &BTreeSet<String>,
) -> Result<Vec<serde_json::Value>> {
    let mut tok = Tokenizer::from_file(tokenizer)?;
    tok.with_truncation(None)?.with_padding(None);
    let mut results = Vec::new();
    for goal in [400usize, 800, 1024] {
        for risk in 0..5 {
            let mut row = vec![0; plan.sizes()?.len()];
            *row.first_mut().ok_or("class")? = risk;
            let base = plan.scenario(&row, Side::Private, Hint::Without)?.sample;
            let mut outcomes = Vec::new();
            for position in ["head", "middle", "tail"] {
                let count = tok.encode(base.text.as_str(), true)?.len();
                let mut padding = goal.checked_sub(count).ok_or("base too long")?;
                let mut text = String::new();
                let mut actual = 0;
                for _attempt in 0..12 {
                    let left = match position {
                        "head" => 0,
                        "middle" => padding / 2,
                        "tail" => padding,
                        _ => return Err("position".into()),
                    };
                    let prefix = " да".repeat(left);
                    let suffix = " да".repeat(padding - left);
                    text = format!("{prefix} {}{suffix}", base.text);
                    actual = tok.encode(text.as_str(), true)?.len();
                    if actual.abs_diff(goal) <= 1 {
                        break;
                    }
                    padding = (padding * goal) / actual.max(1);
                }
                if actual.abs_diff(goal) > 2 {
                    return Err("not a matched length".into());
                }
                let offset = text.find(&base.text).ok_or("position")?;
                let gold = base
                    .gold
                    .iter()
                    .map(|r| r.start + offset..r.end + offset)
                    .collect();
                let wire = text.as_bytes().to_vec();
                let item = Scenario {
                    sample: Sample { text, gold },
                    wire,
                };
                let start = std::time::Instant::now();
                let result = run_one(client, item, banned)?;
                let elapsed = start.elapsed().as_micros();
                let drain = drain_after_timeout(socket, elapsed)?;
                outcomes.push(serde_json::json!({"position":position,"elapsed_us":elapsed,"tokens":actual,"result":result,"drain_us":drain}));
            }
            results.push(serde_json::json!({"target":goal,"risk":risk,"positions":outcomes}));
        }
    }
    Ok(results)
}
fn previous(path: Option<&Path>, hash: &str, config: String) -> Result<Latch> {
    match path {
        None if hash == "-" => Ok(Latch {
            config,
            ..Latch::default()
        }),
        None => Err("missing baseline".into()),
        Some(path) => {
            let bytes = fs::read(path)?;
            if format!("{:x}", Sha256::digest(&bytes)) != hash {
                return Err("untrusted ratchet".into());
            }
            let mut latch: Latch = serde_json::from_slice(&bytes)?;
            if latch.config != config {
                return Err("changed challenge space".into());
            }
            latch.previous = hash.to_owned();
            Ok(latch)
        }
    }
}
pub struct AuditPaths {
    pub config: std::path::PathBuf,
    pub bundle: std::path::PathBuf,
    pub output: std::path::PathBuf,
    pub previous: Option<std::path::PathBuf>,
    pub previous_sha: String,
    pub exclusions: std::path::PathBuf,
}
pub fn campaign(socket: &Path, paths: AuditPaths) -> Result<()> {
    let config = fs::read_to_string(paths.config)?;
    let plan: Plan = toml::from_str(&config)?;
    let sizes = plan.sizes()?;
    let mut latch = previous(
        paths.previous.as_deref(),
        &paths.previous_sha,
        format!(
            "{:x}",
            Sha256::digest(
                [
                    config.as_bytes(),
                    include_bytes!("../domain/stress.rs").as_slice(),
                    include_bytes!("../../../broxy-adversary/src/domain/russian_pii.rs").as_slice()
                ]
                .concat()
            )
        ),
    )?;
    let train = paths.exclusions.join("train.jsonl");
    let val = paths.exclusions.join("val.jsonl");
    let banned = exclusions(&[&train, &val])?;
    let guard = actor(Some(socket))?;
    let client = guard.client();
    let mut replay = Matrix::default();
    let mut slices = std::collections::BTreeMap::new();
    for row in &latch.failures {
        let (outcomes, plain) = quartet(&client, &plan, row, &banned)?;
        let axes = row.get(..3).ok_or("short replay row")?.try_into()?;
        let label = crate::domain::slice::signature(outcomes, plain);
        *slices.entry(label).or_insert(0usize) += 1;
        replay.record(axes, outcomes, plain);
    }
    let mut archive = Archive::default();
    let mut rounds = Vec::new();
    for strength in 2..=4 {
        let seed = plan
            .seed
            .checked_add(u64::try_from(strength)?)
            .ok_or("seed overflow")?;
        let rows = schedule(&sizes, strength, seed)?;
        let (covered, needed) = coverage(&sizes, strength, &rows)?;
        if covered != needed {
            return Err("incomplete covering array".into());
        }
        let mutants = if archive.is_empty() {
            Vec::new()
        } else {
            archive.offspring(&sizes, seed, plan.offspring)?
        };
        let mut seen = BTreeSet::new();
        let mut matrix = Matrix::default();
        let mut evolved = Matrix::default();
        for (set, stats) in [(&rows, &mut matrix), (&mutants, &mut evolved)] {
            for row in set {
                if !seen.insert(row) {
                    continue;
                }
                let (outcomes, plain) = quartet(&client, &plan, row, &banned)?;
                let [risk, carrier, noise, ..] = row.as_slice() else {
                    return Err("short genome".into());
                };
                let fitness = stats.record([*risk, *carrier, *noise], outcomes, plain);
                archive.observe(vec![*risk, *carrier, *noise], row.to_vec(), fitness);
                if fitness != 0 {
                    latch.failures.insert(row.to_vec());
                }
            }
        }
        let upper95 = crate::domain::audit::upper95(matrix.total.leaked, matrix.total.sensitive)?;
        rounds.push(serde_json::json!({"strength":strength,"covered":covered,"needed":needed,"matrix":matrix,"upper95":upper95,
            "adaptive":evolved,"cells":archive.len(),"locked":latch.failures.len()}));
    }
    let positions = lengths(
        &client,
        socket,
        &plan,
        &paths.bundle.join("tokenizer.json"),
        &banned,
    )?;
    broxy_proxy::probe_gate2_v1_socket(socket, 1500)?;
    let bytes = serde_json::to_vec(&latch)?;
    let mut file = fs::File::create_new(paths.output)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    println!(
        "{}",
        serde_json::json!({"ratchet_sha256":format!("{:x}",Sha256::digest(&bytes)),
        "sizes":sizes,"slices":slices,"replay":replay,"rounds":rounds,"positions":positions})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_sync_is_only_for_expired_requests() -> Result<()> {
        let socket = Path::new("/dev/null/not-a-socket");
        assert_eq!(drain_after_timeout(socket, 1_499_999)?, 0);
        assert!(drain_after_timeout(socket, 1_500_000).is_err());
        Ok(())
    }

    #[test]
    fn padding_cannot_reintroduce_a_training_ngram() -> Result<()> {
        let guard = actor(None)?;
        let text = " да".repeat(400);
        let wire = text.as_bytes().to_vec();
        let sample = Sample {
            text,
            gold: Vec::new(),
        };
        let banned = grams("да да да да да");
        let error = run_one(&guard.client(), Scenario { sample, wire }, &banned)
            .err()
            .ok_or("expected training overlap")?;
        assert_eq!(error.to_string(), "training ngram collision");
        Ok(())
    }
}
