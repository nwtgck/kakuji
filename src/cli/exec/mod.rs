use crate::cli::policy::{CliCommand, CommandRequest, ExecutionPermit};
use crate::cli::{CliError, CliResult};
use crate::control::Endpoint;
use crate::host::client;
use crate::host::policy::{StdioHostPolicy, session::DirectTerminalHostPolicy};
use clap::Args;
use std::ffi::OsString;
use std::process::ExitCode;

#[derive(Args)]
pub(super) struct ExecArgs {
    /// Force a guest pseudoterminal.
    #[arg(long = "tty", conflicts_with = "disable_tty")]
    force_tty: bool,
    /// Keep guest streams separate even when all three use the same terminal.
    #[arg(long = "no-tty")]
    disable_tty: bool,
    /// Use a direct Unix socket or loopback TCP endpoint from run --control.
    #[arg(value_name = "ENDPOINT")]
    control_endpoint: Endpoint,
    /// Run this command and its arguments directly in the guest.
    #[arg(trailing_var_arg = true, required = true, value_name = "COMMAND", num_args = 1..)]
    guest_argv: Vec<OsString>,
}

impl CliCommand for ExecArgs {
    const NAME: &'static str = "exec";
    type HostPolicy = DirectTerminalHostPolicy;
    type Input = Vec<OsString>;

    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        let ExecArgs {
            force_tty,
            disable_tty,
            control_endpoint,
            guest_argv,
        } = self;
        let host_policy = DirectTerminalHostPolicy {
            endpoint: control_endpoint.into_direct()?,
            streams: StdioHostPolicy::auto(force_tty, disable_tty),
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
        client::exec_direct(&execution, host_policy, input)
            .map(ExitCode::from)
            .map_err(CliError::Host)
    }
}

#[cfg(test)]
mod test;
