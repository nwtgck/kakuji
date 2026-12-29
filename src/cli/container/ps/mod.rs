use crate::cli::policy::{CliCommand, CommandRequest, ExecutionPermit};
use std::io::{self, Write};
use std::process::ExitCode;

use crate::host::sessions;
use clap::Args;

use crate::cli::CliResult;
use crate::host::policy::session::{SessionDirectoryHostPolicy, SessionListingHostPolicy};

#[derive(Args)]
pub(super) struct PsArgs {
    /// Only show container IDs.
    #[arg(short = 'q', long = "quiet")]
    ids_only: bool,
    /// Show full container IDs.
    #[arg(long = "no-trunc")]
    show_full_ids: bool,
}

impl CliCommand for PsArgs {
    const NAME: &'static str = "container ps";
    type HostPolicy = SessionListingHostPolicy;
    type Input = Self;

    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        // Both flags control display. The same session directory is read.
        let host_policy = SessionListingHostPolicy {
            directory: SessionDirectoryHostPolicy,
        };
        Ok(CommandRequest {
            host_policy,
            input: self,
        })
    }

    fn execute(
        execution: ExecutionPermit,
        host_policy: Self::HostPolicy,
        input: Self::Input,
    ) -> CliResult<ExitCode> {
        let PsArgs {
            ids_only,
            show_full_ids,
        } = input;
        let mut output = io::stdout().lock();
        let containers = sessions::list(host_policy, &execution)?;
        if !ids_only {
            writeln!(output, "CONTAINER ID\tIMAGE\tSTATUS\tNAMES")?;
        }
        for container in containers {
            let id = if show_full_ids {
                &container.id
            } else {
                &container.id[..12]
            };
            if ids_only {
                writeln!(output, "{id}")?;
            } else {
                writeln!(
                    output,
                    "{id}\t{}\tUp\t{}",
                    container.image,
                    container.name.as_deref().unwrap_or("")
                )?;
            }
        }
        Ok(ExitCode::SUCCESS)
    }
}
