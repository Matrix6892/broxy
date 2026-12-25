//! Broxy CLI entrypoint: local proxy gateway, deterministic precision coprocessor, and AST guard.

#![forbid(clippy::print_stdout, clippy::print_stderr, clippy::dbg_macro)]

mod domain;
mod shell;

use shell::io::{ShellIo, Terminal};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut terminal = ShellIo::stdio();
    let result = domain::args::parse(std::env::args_os().skip(1)).and_then(|cmd| {
        terminal.pending = shell::efficiency::begin(&cmd);
        let business = shell::runner::execute(&mut terminal, cmd)?;
        if let Some(call) = terminal.observation() {
            call.dispatched();
        }
        Ok(business)
    });
    let business = match result {
        Ok(code) => code,
        Err(err) => {
            terminal.err_line(format_args!("broxy: {err}"));
            ExitCode::from(2)
        }
    };
    terminal.finish(business)
}
