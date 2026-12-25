pub mod ablate;
pub mod audit;
pub mod deadline;
pub mod defense;
pub mod documents;
pub mod eval;
pub mod model;
pub mod rotation;
pub mod stress;
pub mod uds;
use crate::domain::corpus::{synth, validate};
use serde::Deserialize;
use std::io::Write;
use std::path::Path;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
#[derive(Deserialize)]
struct Config {
    seed: usize,
    variants: usize,
    sources: Vec<String>,
    paired_from: Option<usize>,
}
pub fn generate(root: &Path, out: &Path, tokenizer: Option<&Path>) -> Result<()> {
    let cfg: Config = toml::from_str(&std::fs::read_to_string(root.join("experiment.toml"))?)?;
    if cfg.variants == 0 || cfg.variants > 1000 || cfg.seed > 1_000_000 {
        return Err("unbounded experiment".into());
    }
    let prose = tokenizer
        .map(|p| documents::Prose::load(root, p))
        .transpose()?;
    if cfg.paired_from.is_some() != prose.is_some() {
        return Err("select matching generator and tokenizer".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut texts = std::collections::BTreeSet::new();
    std::fs::create_dir(out)?;
    for (split, count) in [("holdout", 1), ("val", 8), ("train", cfg.variants)] {
        let mut writer = std::io::BufWriter::new(std::fs::File::create_new(
            out.join(format!("{split}.jsonl")),
        )?);
        let mut patterns = String::new();
        if split == "train" {
            for source in &cfg.sources {
                if !matches!(
                    source.as_str(),
                    "train" | "astra" | "neon" | "mined" | "pairs-r2" | "pairs-r3"
                ) {
                    return Err("unknown synthetic source".into());
                }
                patterns.push_str(&std::fs::read_to_string(
                    root.join(format!("{source}.txt")),
                )?);
                if !patterns.ends_with('\n') {
                    patterns.push('\n');
                }
            }
        } else {
            patterns = std::fs::read_to_string(root.join(format!("{split}.txt")))?;
        }
        if patterns.is_empty() {
            return Err("empty split".into());
        }
        for (i, line) in patterns.lines().enumerate() {
            if !seen.insert(line.to_lowercase()) || line.trim().is_empty() {
                return Err("duplicate or empty template".into());
            }
            for j in 0..count {
                let id = format!("{split}-{i}-{j}");
                let base = match cfg.paired_from {
                    Some(k) if split == "train" && i >= k => i - (i - k) % 2,
                    Some(_) | None => i,
                };
                let variant =
                    cfg.seed + base * 101 + j * 157 + if split == "val" { 50_000_000 } else { 0 };
                let paired = split == "train" && cfg.paired_from.is_some_and(|k| i >= k);
                let mut case = if paired {
                    let mut row = synth(line, format!("pair-{id}"), variant)?;
                    row.id = id;
                    row
                } else {
                    synth(line, id, variant)?
                };
                if let Some(doc) = &prose
                    && split == "train"
                    && !paired
                    && (base + 3 * j).is_multiple_of(17)
                {
                    doc.decorate(&mut case, variant)
                        .map_err(|e| format!("{}: {e}", case.id))?;
                }
                validate(&case).map_err(|e| format!("{}: {e}", case.id))?;
                if !texts.insert(case.text.to_owned()) {
                    return Err(format!("duplicate row {}", case.id).into());
                }
                serde_json::to_writer(&mut writer, &case)?;
                writeln!(writer)?;
            }
        }
        writer.flush()?;
    }
    Ok(())
}
