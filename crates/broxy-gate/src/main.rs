#![forbid(unsafe_code)]
use broxy_gate::domain;
mod shell;
use std::{
    io::{self, Write},
    process::ExitCode,
};

fn main() -> ExitCode {
    match shell::execute() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            if writeln!(io::stderr(), "broxy-gate: {error}").is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::from(2)
        }
    }
}
