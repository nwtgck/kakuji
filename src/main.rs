#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    match kakuji::run_cli() {
        Ok(status) => ExitCode::from(status),
        Err(error) => {
            eprintln!("kakuji: {error:#}");
            ExitCode::from(125)
        }
    }
}
