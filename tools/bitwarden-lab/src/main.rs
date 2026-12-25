//! Offline synthetic Bitwarden Wave 4 CLI (`bitwarden-lab`).
//! Never touches real Bitwarden vaults, browser profiles, or live HIBP endpoints.

use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    let (code, body) = match bitwarden_lab::shell::cli::run_cli() {
        Ok(report) => (ExitCode::SUCCESS, report),
        Err(err) => (ExitCode::FAILURE, serde_json::json!({ "error": err })),
    };
    let mut stdout = std::io::stdout().lock();
    match serde_json::to_string_pretty(&body) {
        Ok(text) if writeln!(stdout, "{text}").is_ok() => code,
        Ok(_) | Err(_) => ExitCode::FAILURE,
    }
}
