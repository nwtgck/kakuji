use std::io::{self, Write as _};

use clap::Args;

use super::sessions;
use crate::cli::CliResult;

#[derive(Args)]
pub(super) struct StopArgs {
    /// Seconds to wait after SIGTERM before sending SIGKILL.
    #[arg(short = 't', long, default_value_t = 10, value_name = "SECONDS")]
    timeout: u32,
    /// Container names or IDs.
    #[arg(required = true, value_name = "CONTAINER")]
    containers: Vec<String>,
}

pub(super) fn stop(args: StopArgs) -> CliResult<u8> {
    let mut status = 0;
    for container in args.containers {
        match sessions::stop(&container, args.timeout) {
            Ok(()) => writeln!(io::stdout().lock(), "{container}")?,
            Err(error) => {
                eprintln!("kakuji: {error}");
                status = 1;
            }
        }
    }
    Ok(status)
}
