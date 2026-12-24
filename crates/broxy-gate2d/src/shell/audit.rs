//! Only aggregate local measurements leave this module. No raw corpus output.
use super::Result;
use crate::domain::audit::{Counts, Outcome, Sample, classify, grams, nerel, upper95};
use broxy_proxy::{
    BLOCKED_GATE2_MARKER, ContourToggle, FreeTextGuardMode, RuGuardActor, RuGuardClient,
    RuGuardConfig,
};
use broxy_vault::{SinkId, VaultConfig};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs, path::Path};

pub fn actor(socket: Option<&Path>) -> Result<RuGuardActor> {
    let free_text = match socket {
        Some(path) => FreeTextGuardMode::Gate2UnixSocket(path.to_owned()),
        None => FreeTextGuardMode::AllowAfterGate1Ack,
    };
    Ok(RuGuardActor::spawn(
        RuGuardConfig {
            enabled: ContourToggle::On,
            free_text,
            authorized_sinks: vec!["local-audit".into()],
            ..RuGuardConfig::default()
        },
        VaultConfig::default(),
    )?)
}
pub fn inspect(client: &RuGuardClient, sample: &Sample, wire: Vec<u8>) -> Result<Outcome> {
    Ok(inspect_retained(client, sample, wire)?.0)
}
pub fn inspect_retained(
    client: &RuGuardClient,
    sample: &Sample,
    wire: Vec<u8>,
) -> Result<(Outcome, usize)> {
    let entry = inspect_coverage(client, sample, wire)?;
    Ok((entry.outcome, entry.retained))
}
pub fn exclusions(paths: &[&Path]) -> Result<BTreeSet<String>> {
    #[derive(serde::Deserialize)]
    struct Expected {
        substring: String,
    }
    #[derive(serde::Deserialize)]
    struct TextOnly {
        text: String,
        gold_spans: Vec<Expected>,
    }
    let mut banned = BTreeSet::new();
    for path in paths {
        for line in fs::read_to_string(path)?.lines() {
            let row: TextOnly =
                serde_json::from_str(line).map_err(|_| "invalid exclusion input")?;
            banned.extend(grams(&row.text));
            for hit in row.gold_spans {
                banned.insert(format!("label/{}", hit.substring.to_lowercase()));
            }
        }
    }
    Ok(banned)
}
fn controls(
    folder: &Path,
    banned: &mut BTreeSet<String>,
) -> Result<Vec<(&'static str, Vec<Sample>)>> {
    let mut groups = Vec::new();
    for (name, prefix) in [("strings.os", "функция "), ("select.sql", "select ")] {
        let mut group = Vec::new();
        for raw in fs::read_to_string(folder.join(name))?.lines() {
            let line = raw.trim();
            if !line.to_lowercase().starts_with(prefix)
                || line.contains(['\'', '"', '@'])
                || line.contains("//")
                || line.contains("--")
                || line.contains("/*")
                || (name == "select.sql" && !line.ends_with(';'))
            {
                continue;
            }
            let words = grams(line);
            if words.is_empty() || !words.is_disjoint(banned) {
                continue;
            }
            banned.extend(words);
            group.push(Sample {
                text: line.to_owned(),
                gold: Vec::new(),
            });
        }
        if group.is_empty() {
            return Err("missing syntax control".into());
        }
        groups.push((name, group));
    }
    Ok(groups)
}

pub fn sealed(
    socket: &Path,
    folder: &Path,
    train: &Path,
    val: &Path,
    manifest: &Path,
) -> Result<()> {
    let mut banned = exclusions(&[train, val])?;
    let prior = folder.join("prior");
    let (expected, split) = if prior.is_dir() {
        let mut count = 0;
        for entry in fs::read_dir(prior)? {
            let file = entry?.path();
            banned.extend(grams(&fs::read_to_string(file)?));
            count += 1;
        }
        if count != 93 {
            return Err("unexpected prior release".into());
        }
        (94, "dev-r2")
    } else {
        (93, "test")
    };
    let mut files = Vec::new();
    for entry in fs::read_dir(folder)? {
        let file = entry?.path();
        if file.extension().is_some_and(|s| s == "ann") {
            files.push(file);
        }
    }
    files.sort();
    if files.len() != expected {
        return Err("unexpected NEREL release".into());
    }
    let mut chosen = Vec::new();
    let mut sha = Sha256::new();
    for path in files {
        let input = fs::read_to_string(path.with_extension("txt"))?;
        let labels = fs::read_to_string(path)?;
        if let Some(item) = nerel(&input, &labels, &banned)? {
            banned.extend(grams(&item.text));
            sha.update(Sha256::digest(item.text.as_bytes()));
            sha.update(serde_json::to_vec(&item.gold)?);
            chosen.push(item);
        }
    }
    let groups = controls(folder, &mut banned)?;
    for (_, group) in &groups {
        for entry in group {
            sha.update(Sha256::digest(entry.text.as_bytes()));
        }
    }
    let selected = format!("{:x}", sha.finalize());
    let record = serde_json::to_vec(&serde_json::json!({
        "source_documents":expected,"split":split,"selected":chosen.len(),"selection_sha256":selected,
        "protocol":"sorted-first-complete-line-5words-1500chars-unseen5-v1",
        "controls":groups.iter().map(|(name,x)|(name,x.len())).collect::<Vec<_>>(),
        "train_sha256":format!("{:x}",Sha256::digest(fs::read(train)?)),
        "val_sha256":format!("{:x}",Sha256::digest(fs::read(val)?))
    }))?;
    if socket == Path::new("freeze") {
        use std::io::Write;
        let mut file = fs::File::create_new(manifest)?;
        file.write_all(&record)?;
        file.sync_all()?;
        return Ok(());
    }
    if fs::read(manifest)? != record {
        return Err("sealed selection changed".into());
    }
    let results = measure(socket, &chosen, &groups)?;
    println!(
        "{}",
        serde_json::json!({"source_documents":expected,"split":split,"selected":chosen.len(),"selection_sha256":selected,"results":results})
    );
    Ok(())
}

fn measure(
    socket: &Path,
    chosen: &[Sample],
    groups: &[(&str, Vec<Sample>)],
) -> Result<Vec<serde_json::Value>> {
    let mut results = Vec::new();
    for route in [None, Some(socket)] {
        let mut counts = Counts::default();
        let guard = actor(route)?;
        let client = guard.client();
        let mut times = Vec::new();
        for item in chosen {
            let wire = item.text.as_bytes().to_vec();
            let start = std::time::Instant::now();
            let result = inspect(&client, item, wire)?;
            times.push(start.elapsed().as_micros());
            counts.observe(true, result);
            client.burn_and_reseed()?;
        }
        let mut syntax = std::collections::BTreeMap::new();
        for (name, group) in groups {
            let mut control = Counts::default();
            for item in group {
                let outcome = inspect(&client, item, item.text.as_bytes().to_vec())?;
                control.observe(false, outcome);
                client.burn_and_reseed()?;
            }
            syntax.insert(name, control);
        }
        if let Some(endpoint) = route {
            broxy_proxy::probe_gate2_v1_socket(endpoint, 1500)?;
            if counts.blocked_sensitive == counts.sensitive {
                return Err("no unblocked external document".into());
            }
        }
        let upper = upper95(counts.leaked, counts.sensitive)?;
        times.sort_unstable();
        let latency = |q: usize| {
            times
                .get((times.len() * q).div_ceil(100).saturating_sub(1))
                .ok_or("empty sample")
        };
        results.push(
            serde_json::json!({"gate2":route.is_some(),"counts":counts,"upper95":upper,
            "syntax":syntax, "p50_us":latency(50)?, "p95_us":latency(95)?}),
        );
    }
    Ok(results)
}

enum Mask {
    Pii,
    Secret,
}

fn measure_masks(
    client: &RuGuardClient,
    original: &str,
    out: &str,
) -> Result<Vec<std::ops::Range<usize>>> {
    // Match unchanged bytes and PII exactly. A secret advances only across
    // a detector range starting at this exact original UTF-8 byte boundary.
    let expected = broxy_ru_pii::shell::session::secrets::ranges(original);
    let mut edits: Vec<_> = broxy_ru_pii::iter_semantic_tokens(out)
        .map(|s| (s.start..s.end, Mask::Pii))
        .collect();
    for hit in broxy_vault::iter_handles(out) {
        if hit.handle.kind() == broxy_vault::RefKind::Secret {
            edits.push((hit.start..hit.end, Mask::Secret));
        }
    }
    edits.sort_unstable_by_key(|(span, _)| span.start);
    let mut masked = Vec::new();
    let mut source = original;
    let mut cursor = 0;
    for (span, kind) in edits {
        let prefix = out.get(cursor..span.start).ok_or("mask order")?;
        source = source.strip_prefix(prefix).ok_or("changed prefix")?;
        let wire = out.get(span.start..span.end).ok_or("mask range")?;
        cursor = span.end;
        // A pre-existing handle copied verbatim earns no detection credit.
        if let Some(rest) = source.strip_prefix(wire) {
            source = rest;
            continue;
        }
        let start = original.len() - source.len();
        let next = expected.partition_point(|r| r.end <= start);
        match kind {
            Mask::Secret => {
                let r = expected.get(next).ok_or("unexpected secret")?;
                if r.start != start || r.is_empty() {
                    return Err("secret alignment".into());
                }
                source = original.get(r.end..).ok_or("secret boundary")?;
            }
            Mask::Pii => {
                let clear = client
                    .rehydrate_for_sink(wire.to_owned(), SinkId::parse("local-audit")?)
                    .map_err(|_| "isolated audit restore")?;
                source = source.strip_prefix(&clear).ok_or("changed local value")?;
                if expected
                    .get(next)
                    .is_some_and(|r| r.start < original.len() - source.len())
                {
                    return Err("credential covered by scoped PII".into());
                }
            }
        }
        masked.push(start..original.len() - source.len());
    }
    if out.get(cursor..) != Some(source) {
        return Err("changed tail".into());
    }
    Ok(masked)
}

#[cfg(test)]
mod tests;

pub struct Coverage {
    pub outcome: Outcome,
    pub retained: usize,
    pub missing: Vec<usize>,
}
pub fn inspect_coverage(
    client: &RuGuardClient,
    sample: &Sample,
    wire: Vec<u8>,
) -> Result<Coverage> {
    let blocked = Coverage {
        outcome: Outcome::Blocked,
        retained: 0,
        missing: vec![],
    };
    let bytes = match client.redact_outbound_text(wire) {
        Ok(result) => result,
        Err(error) if error.is_residual_pii() => return Ok(blocked),
        Err(_) => return Err("guard rejected input".into()),
    };
    let out = std::str::from_utf8(&bytes).map_err(|_| "guard output encoding")?;
    if out == BLOCKED_GATE2_MARKER {
        return Ok(blocked);
    }
    let masked = measure_masks(client, &sample.text, out)?;
    let retained = sample
        .text
        .char_indices()
        .filter(|(i, _)| !sample.gold.iter().chain(&masked).any(|r| r.contains(i)))
        .count();
    let outcome = classify(sample, &masked);
    let missing = sample
        .gold
        .iter()
        .enumerate()
        .filter_map(|(j, r)| {
            r.clone()
                .any(|i| !masked.iter().any(|m| m.contains(&i)))
                .then_some(j)
        })
        .collect();
    Ok(Coverage {
        outcome,
        retained,
        missing,
    })
}
