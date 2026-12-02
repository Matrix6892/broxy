use super::process::{Result, git};
use crate::domain::ratchet::{Metrics, Table, add};
use serde_json::{Value, json};
use std::{collections::BTreeSet, fs, path::Path};

fn inventory(repo: &Path, revision: Option<&str>) -> Result<Table> {
    let paths = match revision {
        Some(commit) => git(
            repo,
            &["ls-tree", "-rz", "--name-only", commit, "--", "crates"],
        )?,
        None => git(
            repo,
            &[
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
                "--deduplicate",
                "--",
                "crates",
            ],
        )?,
    };
    let mut totals = Table::new();
    for path in paths.split_terminator('\0').filter(|p| p.ends_with(".rs")) {
        let content = match revision {
            Some(commit) => git(repo, &["show", &format!("{commit}:{path}")])?,
            None if repo.join(path).try_exists()? => fs::read_to_string(repo.join(path))?,
            None => continue,
        };
        add(&mut totals, path, &content)?;
    }
    Ok(totals)
}
pub fn measure(repo: &Path, baseline: Option<&str>) -> Result<Value> {
    let table = inventory(repo, None)?;
    let report = json!({"crates":table});
    if let Some(name) = baseline {
        let commit = git(
            repo,
            &[
                "rev-parse",
                "--verify",
                "--end-of-options",
                &format!("{name}^{{commit}}"),
            ],
        )?;
        let old = inventory(repo, Some(commit.trim()))?;
        let zero = Metrics::default();
        let mut changes = Table::new();
        for key in table.keys().chain(old.keys()).collect::<BTreeSet<_>>() {
            changes.insert(
                key.clone(),
                table
                    .get(key)
                    .unwrap_or(&zero)
                    .delta(old.get(key).unwrap_or(&zero)),
            );
        }
        return Ok(json!({"crates": table, "baseline":commit.trim(),"delta":changes}));
    }
    Ok(report)
}

pub(super) fn source_files(dir: &Path, files: &mut Vec<std::path::PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let path = entry.path();
        if kind.is_dir() {
            source_files(&path, files)?;
        } else if kind.is_file() && path.extension().is_some_and(|e| e == "rs") {
            files.push(path);
        }
    }
    Ok(())
}
pub fn scratch(root: &Path) -> Result<Value> {
    let mut files = Vec::new();
    source_files(&root.join("crates"), &mut files)?;
    let mut table = Table::new();
    for path in files {
        let name = path
            .strip_prefix(root)?
            .to_str()
            .ok_or("non-UTF8 source path")?;
        add(&mut table, name, &fs::read_to_string(&path)?)?;
    }
    Ok(json!({"crates":table}))
}
