#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    match kakuji::run_cli() {
        Ok(status) => ExitCode::from(status),
        Err(error) => {
            let _ = error.write_report(std::io::stderr().lock());
            ExitCode::from(125)
        }
    }
}
