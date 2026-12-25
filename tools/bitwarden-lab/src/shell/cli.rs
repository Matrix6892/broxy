//! Offline CLI driver for `bitwarden-lab`. Never accesses real user vaults or live networks.

use crate::shell::bench::run_full_benchmark;
use serde_json::Value;
use std::path::PathBuf;

/// Parsed CLI options (`--wal-dir <path>` optional; defaults to `/tmp/bitwarden-lab-wal-<pid>`).
pub struct CliArgs {
    pub wal_dir: PathBuf,
}

/// Parses CLI arguments strictly (`bitwarden-lab [--wal-dir <dir>]`).
pub fn parse_args() -> Result<CliArgs, String> {
    let mut args = std::env::args_os().skip(1);
    let mut wal_dir = None;
    while let Some(flag) = args.next() {
        if flag == "--wal-dir" {
            let raw = args
                .next()
                .ok_or_else(|| "missing path after --wal-dir".to_owned())?;
            wal_dir = Some(PathBuf::from(raw));
        } else if flag == "bench" {
            // Optional explicit subcommand accepted.
        } else {
            return Err("usage: bitwarden-lab [bench] [--wal-dir <dir>]".to_owned());
        }
    }
    let dir = wal_dir.unwrap_or_else(|| {
        std::env::temp_dir().join(format!("bitwarden-lab-wal-{}", std::process::id()))
    });
    Ok(CliArgs { wal_dir: dir })
}

/// Runs the offline Wave 4 benchmark and returns JSON telemetry.
pub fn run_cli() -> Result<Value, String> {
    let args = parse_args()?;
    let report = run_full_benchmark(&args.wal_dir)?;
    serde_json::to_value(report).map_err(|e| e.to_string())
}
