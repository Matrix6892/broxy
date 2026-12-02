mod inventory;
mod metrics;
mod mutation;
mod oracles;
mod probes;
mod process;
mod scratch;
mod static_checks;
mod suites;

use crate::domain::{
    cli::{Action, Options, Scope, parse},
    report::{Layer, Report, Status},
};
use process::{Result, git, output_file};
use scratch::Scratch;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{self, Write},
    path::{Path, PathBuf},
    time::Instant,
};

fn run_layer(id: char, root: &Path, opts: &Options) -> Result<(Status, Value)> {
    if (id == 'F' && opts.scope == Scope::WithoutMutants)
        || (id != 'F' && opts.scope == Scope::OnlyMutants)
    {
        return Ok((
            Status::Skipped,
            json!({"reason":"excluded by command line"}),
        ));
    }
    match id {
        'A'..='E' => suites::run(id, root, opts),
        'F' => mutation::run(root),
        'G' => static_checks::run(root),
        other => Err(format!("unknown layer {other}").into()),
    }
}
fn run(repo: &Path, opts: Options) -> Result<Report<Value>> {
    let git_head = git(repo, &["rev-parse", "HEAD"])?.trim().into();
    let scratch = Scratch::new(repo);
    let mut layers = BTreeMap::new();
    let mut poisoned = false;
    for id in ['F', 'A', 'B', 'C', 'D', 'E', 'G'] {
        let start = Instant::now();
        let result = match &scratch {
            Ok(_) if poisoned => Err("scratch poisoned by mutation run".into()),
            Ok(copy) => run_layer(id, copy.root(), &opts),
            Err(e) => Err(format!("scratch setup: {e}").into()),
        };
        let (status, details) =
            result.unwrap_or_else(|e| (Status::Fail, json!({"error":e.to_string()})));
        poisoned |= details.get("scratch_poisoned") == Some(&Value::Bool(true));
        layers.insert(
            id,
            Layer {
                status,
                elapsed_ms: start.elapsed().as_millis(),
                details,
            },
        );
    }
    let cleanup_error = scratch
        .ok()
        .and_then(|copy| copy.clean().err())
        .map(|e| e.to_string());
    let mut report = Report {
        cleanup_error,
        schema_version: 1,
        verdict: "FAIL",
        git_head,
        profile: opts.profile,
        seed: opts.seed,
        cases: opts.cases,
        layers,
    };
    if report.passed() {
        report.verdict = "PASS";
    }
    Ok(report)
}
pub fn execute() -> Result<bool> {
    let cli = parse(std::env::args().skip(1).collect())?;
    let toplevel = git(Path::new("."), &["rev-parse", "--show-toplevel"])?;
    let repo = PathBuf::from(toplevel.strip_suffix('\n').unwrap_or(&toplevel));
    let (value, passed) = match cli.action {
        Action::Run(opts) => {
            let report = run(&repo, opts)?;
            let passed = report.passed();
            (serde_json::to_value(report)?, passed)
        }
        Action::Ratchet(baseline) => (metrics::measure(&repo, baseline.as_deref())?, true),
    };
    let bytes = if cli.json {
        serde_json::to_vec(&value)?
    } else {
        serde_json::to_vec_pretty(&value)?
    };
    if let Some(path) = cli.output {
        output_file(&repo, &path, &bytes)?;
    }
    let mut stdout = io::stdout().lock();
    stdout.write_all(&bytes)?;
    writeln!(stdout)?;
    Ok(passed)
}
