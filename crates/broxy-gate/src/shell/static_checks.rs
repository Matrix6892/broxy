use super::{
    metrics, oracles,
    process::{Result, cargo, checked},
};
use crate::domain::report::Status;
use serde_json::{Value, json};
use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
};

fn lint(root: &Path) -> Result<()> {
    let invoke = |tool: PathBuf| {
        checked(
            Command::new(tool)
                .current_dir(root)
                .env("CARGO_TARGET_DIR", root.join("target"))
                .env("CARGO_NET_OFFLINE", "true")
                .args(["--", "--workspace"]),
        )
    };
    if let Some(home) = env::var_os("HOME") {
        let fallback = PathBuf::from(home).join(".cargo/bin/fplint");
        if fallback.is_file() {
            invoke(fallback)?;
            return Ok(());
        }
    }
    invoke("fplint".into())?;
    Ok(())
}
fn record(result: Result<()>) -> Value {
    match result {
        Ok(()) => json!({"status":"pass"}),
        Err(e) => json!({"status":"fail","error":e.to_string()}),
    }
}
pub fn run(root: &Path) -> Result<(Status, Value)> {
    let mut data = std::collections::BTreeMap::new();
    data.insert("fplint", record(lint(root)));
    data.insert(
        "clippy",
        record(
            checked(cargo(root, "clippy").args([
                "--workspace",
                "--all-targets",
                "--all-features",
                "--",
                "-D",
                "warnings",
            ]))
            .map(|_| ()),
        ),
    );
    let build = checked(cargo(root, "build").args(["-p", "broxy-cli", "--bin", "broxy"]));
    data.insert("cli_build", record(build.map(|_| ())));
    let oracle_dir = oracles::OracleDir::new(root)?;
    for tool in ["sqlite3", "json", "tomllib", "diff", "sha256sum"] {
        data.insert(
            tool,
            match oracles::available(tool, oracle_dir.path()) {
                Ok(true) => record(oracles::compare(root, oracle_dir.path(), tool)),
                Ok(false) => json!({"status":"unavailable"}),
                Err(e) => record(Err(e)),
            },
        );
    }
    oracle_dir.clean()?;
    let failed = data
        .values()
        .any(|v| v.get("status").is_some_and(|s| s == "fail"));
    let ratchet = metrics::scratch(root)?;
    let crates = ratchet
        .get("crates")
        .and_then(Value::as_object)
        .ok_or("missing crate metrics")?;
    let valid = !crates.is_empty()
        && crates.values().all(|entry| {
            entry
                .get("max_src_file_loc")
                .and_then(Value::as_u64)
                .is_some_and(|n| n <= 350)
                && entry.get("fplint_allow_count").and_then(Value::as_u64) == Some(0)
                && entry.get("unsafe_in_domain_count").and_then(Value::as_u64) == Some(0)
        });
    data.insert("ratchet", ratchet);
    Ok((
        if failed || !valid {
            Status::Fail
        } else {
            Status::Pass
        },
        json!(data),
    ))
}
