//! Offline, generated pages and local `broxy.visual.v1` sidecar CLI.

fn main() -> std::process::ExitCode {
    use std::{io::Write, process::ExitCode};
    let (code, body) = match visual_lab::shell::run() {
        Ok(report) => (ExitCode::SUCCESS, report),
        Err(failure) => (
            ExitCode::FAILURE,
            serde_json::json!({"error": format!("{failure:?}")}),
        ),
    };
    let mut output = std::io::stdout().lock();
    if writeln!(output, "{body}").is_err() {
        return ExitCode::FAILURE;
    }
    code
}
