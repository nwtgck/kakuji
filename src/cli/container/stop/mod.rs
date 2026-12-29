use crate::cli::policy::{CliCommand, CommandRequest, ExecutionPermit};
use std::io::{self, Write};
use std::process::ExitCode;

use crate::host::sessions;
use clap::Args;

use crate::cli::CliResult;
use crate::host::policy::session::{SessionDirectoryHostPolicy, SessionStopHostPolicy};

#[derive(Args)]
pub(super) struct StopArgs {
    /// Seconds to wait after SIGTERM before sending SIGKILL.
    #[arg(
        short = 't',
        long = "timeout",
        default_value_t = 10,
        value_name = "SECONDS"
    )]
    stop_timeout_seconds: u32,
    /// Container names or IDs.
    #[arg(required = true, value_name = "CONTAINER")]
    container_names_or_ids: Vec<String>,
}

impl CliCommand for StopArgs {
    const NAME: &'static str = "container stop";
    type HostPolicy = SessionStopHostPolicy;
    type Input = u32;

    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        let StopArgs {
            stop_timeout_seconds,
            container_names_or_ids,
        } = self;
        let host_policy = SessionStopHostPolicy {
            directory: SessionDirectoryHostPolicy,
            containers: container_names_or_ids,
        };
        Ok(CommandRequest {
            host_policy,
            input: stop_timeout_seconds,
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
