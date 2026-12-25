//! Compile each negative example in isolation against the libraries Cargo selected.
use super::{
    metrics::source_files,
    process::{Result, run_parallel},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

#[derive(Default)]
struct Libraries {
    workspace: BTreeMap<String, PathBuf>,
    search: BTreeSet<PathBuf>,
}

struct ProbeTask {
    idx: usize,
    location: String,
    expected: String,
    body: String,
}

fn artifacts(members: &BTreeSet<String>, cargo_stdout: &[u8]) -> Result<Libraries> {
    let mut libs = Libraries::default();
    for line in std::str::from_utf8(cargo_stdout)?
        .lines()
        .filter(|line| line.starts_with('{'))
    {
        let row: Value = serde_json::from_str(line)?;
        let Some(name) = row.pointer("/target/name").and_then(Value::as_str) else {
            continue;
        };
        let Some(files) = row.get("filenames").and_then(Value::as_array) else {
            continue;
        };
        let is_member = row
            .get("package_id")
            .and_then(Value::as_str)
            .is_some_and(|id| members.contains(id));
        let is_lib = row
            .pointer("/target/kind")
            .and_then(Value::as_array)
            .is_some_and(|kinds| {
                kinds
                    .iter()
                    .any(|k| matches!(k.as_str(), Some("lib" | "rlib")))
            });
        for file in files.iter().filter_map(Value::as_str).map(Path::new) {
            libs.search
                .insert(file.parent().ok_or("missing artifact parent")?.into());
            if is_member && is_lib && file.extension().is_some_and(|ext| ext == "rlib") {
                libs.workspace.insert(name.replace('-', "_"), file.into());
            }
        }
    }
    Ok(libs)
}

fn compile_at(
    root: &Path,
    probe_name: &str,
    libs: &Libraries,
    code: &str,
    expected: &str,
) -> Result<()> {
    let source = root.join(probe_name);
    fs::write(&source, format!("fn main() {{\n{code}\n}}\n"))?;
    let mut cmd = Command::new("rustc");
    cmd.current_dir(root)
        .args(["--edition=2024", "--error-format=json", "--emit=metadata"]);
    for dir in &libs.search {
        cmd.arg("-L").arg(format!("dependency={}", dir.display()));
    }
    for (name, path) in &libs.workspace {
        cmd.arg("--extern")
            .arg(format!("{name}={}", path.display()));
    }
    let out = cmd.arg(&source).output();
    if let Err(err) = fs::remove_file(&source)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        return Err(err.into());
    }
    let out = out?;
    let mut codes = Vec::new();
    for line in std::str::from_utf8(&out.stderr)?.lines() {
        let message: Value = serde_json::from_str(line)?;
        if message.get("level").and_then(Value::as_str) == Some("error") {
            if let Some(code) = message.pointer("/code/code").and_then(Value::as_str) {
                codes.push(code.to_owned());
            } else if !message
                .get("message")
                .and_then(Value::as_str)
                .is_some_and(|s| s.starts_with("aborting due to"))
            {
                return Err(line.into());
            }
        }
    }
    if out.status.code() != Some(1) || codes.is_empty() || codes.iter().any(|c| c != expected) {
        return Err(format!("expected {expected}, observed {codes:?} ({})", out.status).into());
    }
    Ok(())
}

fn doc_line(line: &str) -> Option<&str> {
    let line = line.trim_start();
    let body = line
        .strip_prefix("///")
        .or_else(|| line.strip_prefix("//!"))?;
    Some(body.strip_prefix(' ').unwrap_or(body))
}

fn collect_tasks(
    root: &Path,
    canon_root: &Path,
    path: &Path,
    tasks: &mut Vec<ProbeTask>,
) -> Result<()> {
    let text = fs::read_to_string(path)?;
    let mut lines = text.lines().enumerate();
    while let Some((index, line)) = lines.next() {
        let Some(expected) = doc_line(line).and_then(|s| s.trim().strip_prefix("```compile_fail,"))
        else {
            continue;
        };
        let mut body = String::new();
        loop {
            let (_, next) = lines.next().ok_or("unterminated diagnostic probe")?;
            let code = doc_line(next).ok_or("invalid diagnostic probe")?;
            if code.trim() == "```" {
                break;
            }
            body.push_str(code.strip_prefix("# ").unwrap_or(code));
            body.push('\n');
        }
        let rel = path
            .strip_prefix(root)
            .or_else(|_| path.strip_prefix(canon_root))
            .unwrap_or(path);
        let location = format!("{}:{}", rel.display(), index + 1);
        let idx = tasks.len();
        tasks.push(ProbeTask {
            idx,
            location,
            expected: expected.to_owned(),
            body,
        });
    }
    Ok(())
}

fn member_source_files(member_srcs: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for src in member_srcs {
        if src.is_dir() {
            source_files(src, &mut files)?;
        }
    }
    files.sort();
    files.dedup();
    Ok(files)
}

pub fn verify(
    root: &Path,
    members: &BTreeSet<String>,
    member_srcs: &[PathBuf],
    cargo_stdout: &[u8],
    require_full_minimum: bool,
    jobs: usize,
) -> Result<Value> {
    let start = Instant::now();
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let libs = artifacts(members, cargo_stdout)?;
    let files = member_source_files(member_srcs)?;
    let mut tasks = Vec::new();
    for path in files {
        collect_tasks(root, &canon_root, &path, &mut tasks)?;
    }
    if require_full_minimum && tasks.len() < 40 {
        return Err(format!(
            "expected at least 40 diagnostic probes; found {}",
            tasks.len()
        )
        .into());
    }

    let worker_total = jobs.clamp(1, 8);
    let results = run_parallel(tasks, worker_total, |task| -> Result<(usize, Value)> {
        let probe_file = format!("gate_probe_{}.rs", task.idx);
        compile_at(root, &probe_file, &libs, &task.body, &task.expected)
            .map(|()| {
                (
                    task.idx,
                    json!({"location": task.location.clone(), "code": task.expected.clone()}),
                )
            })
            .map_err(|e| format!("{}: {e}", task.location).into())
    })?;

    let mut ordered = Vec::with_capacity(results.len());
    for item in results {
        ordered.push(item?);
    }
    ordered.sort_by_key(|(idx, _)| *idx);
    let rows: Vec<Value> = ordered.into_iter().map(|(_, v)| v).collect();

    Ok(json!({
        "passed": rows.len(),
        "probes": rows,
        "workers": worker_total,
        "elapsed_ms": start.elapsed().as_millis(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wrong_or_additional_diagnostic_fails() -> Result<()> {
        let root =
            std::env::temp_dir().join(format!("broxy-diagnostic-test-{}", std::process::id()));
        fs::create_dir(&root)?;
        let libs = Libraries::default();
        let probe = |code, expected| compile_at(&root, "gate_probe_test.rs", &libs, code, expected);
        let correct = probe("let _:u32 = false;", "E0308");
        let wrong = probe("let _:u32 = false;", "E0423");
        let extra = probe("let _:u32 = false; missing();", "E0308");
        fs::remove_dir_all(root)?;
        correct?;
        assert!(wrong.is_err() && extra.is_err());
        Ok(())
    }

    #[test]
    fn discovers_non_broxy_workspace_library_artifacts() -> Result<()> {
        let members = BTreeSet::from(["path+file:///tmp/ws-root/crates/broxy-custom#0.1.0".into()]);
        let cargo_json = [
            json!({
                "package_id": "path+file:///tmp/ws-root/crates/broxy-custom#0.1.0",
                "manifest_path": "/tmp/ws-root/crates/broxy-custom/Cargo.toml",
                "target": {"name": "review-coordinates", "kind": ["lib"]},
                "filenames": ["/tmp/ws-root/target/debug/libreview_coordinates.rlib"]
            }),
            json!({
                "package_id": "path+file:///tmp/ws-root/vendor/excluded-dep#0.1.0",
                "manifest_path": "/tmp/ws-root/vendor/excluded-dep/Cargo.toml",
                "target": {"name": "excluded_dep", "kind": ["lib"]},
                "filenames": ["/tmp/ws-root/target/debug/deps/libexcluded_dep.rlib"]
            }),
            json!({
                "package_id": "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.0",
                "manifest_path": "/home/user/.cargo/registry/src/serde/Cargo.toml",
                "target": {"name": "serde", "kind": ["lib"]},
                "filenames": ["/tmp/ws-root/target/debug/deps/libserde.rlib"]
            }),
        ]
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
        let libs = artifacts(&members, cargo_json.as_bytes())?;
        assert!(libs.workspace.contains_key("review_coordinates"));
        assert!(!libs.workspace.contains_key("excluded_dep"));
        assert!(!libs.workspace.contains_key("serde"));
        Ok(())
    }

    #[test]
    fn member_source_discovery_excludes_non_member_crates() -> Result<()> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "broxy-probe-src-test-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&root)?;
        let member = root.join("crates/member/src");
        let excluded = root.join("crates/excluded/src");
        let found = (|| -> Result<Vec<PathBuf>> {
            fs::create_dir_all(&member)?;
            fs::create_dir_all(&excluded)?;
            fs::write(member.join("lib.rs"), "")?;
            fs::write(excluded.join("lib.rs"), "")?;
            member_source_files(std::slice::from_ref(&member))
        })();
        fs::remove_dir_all(&root)?;
        assert_eq!(found?, vec![member.join("lib.rs")]);
        Ok(())
    }
}
