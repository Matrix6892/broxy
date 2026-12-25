#![forbid(unsafe_code)]
mod arbiter_replay;
mod cache;
mod calibration_ops;
mod cmd_canary;
mod cmd_diag;
mod cmd_eval;
mod cmd_parity;
mod cmd_sweep;
mod datasets;
mod model_pool;
mod residual_check;
mod residual_lexicon;
mod uds_runner;

use cache::Result;
use cmd_canary::{CanaryArgs, cmd_canary_run};
use cmd_diag::cmd_diag_dump;
use cmd_eval::{EvalArgs, cmd_fit_and_eval};
use cmd_parity::{ParityArgs, cmd_parity};
use cmd_sweep::cmd_sweep_temp;
use datasets::cmd_dump_protected;
use std::{collections::BTreeMap, env, fs, path::PathBuf};

fn parse_flags(args: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    let mut i = 0usize;
    while i < args.len() {
        let key = &args[i];
        if !key.starts_with("--") {
            return Err(format!("unexpected arg {key}").into());
        }
        let val = args
            .get(i + 1)
            .ok_or_else(|| format!("missing value for {key}"))?;
        map.insert(key.clone(), val.clone());
        i += 2;
    }
    Ok(map)
}

fn req<'a>(map: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str> {
    map.get(key)
        .map(String::as_str)
        .ok_or_else(|| format!("missing required flag {key}").into())
}

fn parse_eval_args(flags: &BTreeMap<String, String>) -> Result<EvalArgs> {
    Ok(EvalArgs {
        repo: PathBuf::from(req(flags, "--repo")?),
        small_dir: PathBuf::from(req(flags, "--small-dir")?),
        base_dir: PathBuf::from(req(flags, "--base-dir")?),
        runtime: PathBuf::from(req(flags, "--runtime")?),
        cache_dir: flags.get("--cache-dir").map(PathBuf::from),
        workers: flags
            .get("--workers")
            .map(|s| s.parse::<usize>())
            .transpose()?
            .unwrap_or(6),
        cap: flags
            .get("--cap")
            .map(|s| s.parse::<f32>())
            .transpose()?
            .unwrap_or(0.002),
    })
}

fn write_output(out_path: Option<&str>, val: &serde_json::Value) -> Result<()> {
    let text = serde_json::to_string_pretty(val)? + "\n";
    if let Some(p) = out_path {
        fs::write(p, &text)?;
    } else {
        print!("{text}");
    }
    Ok(())
}

fn main() -> Result<()> {
    let raw: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = raw.split_first() else {
        return Err("usage: bench-v2-engine <fit-and-eval|parity|sweep-temp|diag-dump|canary-run|dump-protected> --flag val ...".into());
    };
    let flags = parse_flags(rest)?;
    let out_path = flags.get("--out").map(String::as_str);

    let result = match cmd.as_str() {
        "fit-and-eval" => cmd_fit_and_eval(&parse_eval_args(&flags)?)?,
        "parity" => {
            let par_args = ParityArgs {
                small_dir: PathBuf::from(req(&flags, "--small-dir")?),
                base_dir: PathBuf::from(req(&flags, "--base-dir")?),
                runtime: PathBuf::from(req(&flags, "--runtime")?),
                policy: PathBuf::from(req(&flags, "--policy")?),
                live_socket: PathBuf::from(req(&flags, "--live-socket")?),
                live_trace: PathBuf::from(req(&flags, "--live-trace")?),
                cases: PathBuf::from(req(&flags, "--cases")?),
                r4_coeff: flags.get("--r4-coeff").map(PathBuf::from),
            };
            let val = cmd_parity(&par_args)?;
            write_output(out_path, &val)?;
            if val.get("passed").and_then(serde_json::Value::as_bool) != Some(true) {
                return Err("parity check failed".into());
            }
            return Ok(());
        }
        "sweep-temp" => {
            let eval_args = parse_eval_args(&flags)?;
            let t_min: f32 = flags.get("--t-min").map_or("1.5", String::as_str).parse()?;
            let t_max: f32 = flags.get("--t-max").map_or("4.5", String::as_str).parse()?;
            let step: f32 = flags.get("--step").map_or("0.125", String::as_str).parse()?;
            cmd_sweep_temp(&eval_args, t_min, t_max, step)?
        }
        "diag-dump" => cmd_diag_dump(&parse_eval_args(&flags)?)?,
        "canary-run" => {
            let c_args = CanaryArgs {
                small_dir: PathBuf::from(req(&flags, "--small-dir")?),
                base_dir: PathBuf::from(req(&flags, "--base-dir")?),
                runtime: PathBuf::from(req(&flags, "--runtime")?),
                policy: PathBuf::from(req(&flags, "--policy")?),
                cache_dir: flags.get("--cache-dir").map(PathBuf::from),
                corpus: PathBuf::from(req(&flags, "--corpus")?),
                expected_tier: flags.get("--expected-tier").cloned(),
                e8: flags.get("--e8").map(PathBuf::from),
                workers: flags
                    .get("--workers")
                    .map(|s| s.parse::<usize>())
                    .transpose()?
                    .unwrap_or(6),
            };
            cmd_canary_run(&c_args)?
        }
        "dump-protected" => cmd_dump_protected(
            PathBuf::from(req(&flags, "--repo")?).as_path(),
            PathBuf::from(req(&flags, "--out-dir")?).as_path(),
        )?,
        other => return Err(format!("unknown subcommand {other}").into()),
    };

    write_output(out_path, &result)?;
    Ok(())
}
