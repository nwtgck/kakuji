use clap::Args;
use std::ffi::OsString;
use std::process::ExitCode;

use super::sessions;
use crate::cli::policy::{CliCommand, CommandRequest, ExecutionPermit, streams};
use crate::cli::{CliResult, exec};
use crate::host::policy::StdioHostPolicy;
use crate::host::policy::session::{SessionControlHostPolicy, SessionTerminalHostPolicy};

#[derive(Args)]
pub(super) struct ExecArgs {
    /// Keep standard input open.
    #[arg(short = 'i', long = "interactive")]
    keep_stdin_open: bool,
    /// Allocate a pseudoterminal.
    #[arg(short = 't', long = "tty")]
    allocate_tty: bool,
    /// Container name or ID.
    #[arg(value_name = "CONTAINER")]
    container_name_or_id: String,
    /// Run this command and its arguments directly in the container.
    #[arg(trailing_var_arg = true, required = true, value_name = "COMMAND", num_args = 1..)]
    guest_argv: Vec<OsString>,
}

impl CliCommand for ExecArgs {
    const NAME: &'static str = "container exec";
    type HostPolicy = SessionTerminalHostPolicy;
    type Input = Vec<OsString>;

    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        let ExecArgs {
            keep_stdin_open,
            allocate_tty,
            container_name_or_id,
            guest_argv,
        } = self;
        let host_policy = SessionTerminalHostPolicy {
            session: SessionControlHostPolicy::new(container_name_or_id),
            streams: StdioHostPolicy::container(allocate_tty, keep_stdin_open),
        };
        Ok(CommandRequest {
            host_policy,
            input: guest_argv,
        })
    }

    fn execute(
        execution: ExecutionPermit,
        host_policy: Self::HostPolicy,
        input: Self::Input,
    ) -> CliResult<ExitCode> {
        let tty = streams::tty(&host_policy.streams)?;
        let socket = sessions::connect(host_policy.session, &execution)?;
        exec::run_connected(socket, input, tty, host_policy.streams).map(ExitCode::from)
    }
}
