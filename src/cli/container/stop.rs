use crate::cli::policy::{CliCommand, CommandRequest, ExecutionPermit};
use std::io::{self, Write};
use std::process::ExitCode;

use super::sessions;
use clap::Args;

use crate::cli::CliResult;
use crate::host::policy::session::{SessionDirectoryHostPolicy, SessionStopHostPolicy};

#[derive(Args)]
pub(super) struct StopArgs {
    /// Seconds to wait after SIGTERM before sending SIGKILL.
    #[arg(short = 't', long, default_value_t = 10, value_name = "SECONDS")]
    timeout: u32,
    /// Container names or IDs.
    #[arg(required = true, value_name = "CONTAINER")]
    containers: Vec<String>,
}

impl CliCommand for StopArgs {
    const NAME: &'static str = "container stop";
    type HostPolicy = SessionStopHostPolicy;
    type Input = u32;

    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        let StopArgs {
            timeout,
            containers,
        } = self;
        let host_policy = SessionStopHostPolicy {
            directory: SessionDirectoryHostPolicy,
            containers,
        };
        Ok(CommandRequest {
            host_policy,
            input: timeout,
        })
    }

    fn execute(
        execution: ExecutionPermit,
        host_policy: Self::HostPolicy,
        input: Self::Input,
    ) -> CliResult<ExitCode> {
        let mut status = ExitCode::SUCCESS;
        for (container, result) in sessions::stop(host_policy, &execution, input) {
            match result {
                Ok(()) => writeln!(io::stdout().lock(), "{container}")?,
                Err(error) => {
                    eprintln!("kakuji: {error}");
                    status = ExitCode::FAILURE;
                }
            }
        }
        Ok(status)
    }
}
