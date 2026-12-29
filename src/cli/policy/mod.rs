//! Each command builds one request. The launcher lends its host policy to
//! the preview or hands it to the command's execution function. Only the
//! latter receives command arguments, build overrides and other inputs.
#[cfg(unix)]
mod build;
pub(super) mod commands;
#[cfg(unix)]
mod endpoints;
#[cfg(unix)]
mod images;
mod launch;
mod operations;
mod prepare;
mod report;
#[cfg(unix)]
mod run;
mod runtime;
#[cfg(unix)]
pub(super) mod session;
mod storage;
#[cfg(unix)]
pub(super) mod streams;
#[cfg(windows)]
mod windows;

use super::CliResult;
pub(super) use launch::{CommandLauncher, CommandOutcome, ExecutionPermit, launch};
pub(super) use operations::{AccessEntry, HostOperation};
pub(super) use report::{HostPolicyReport, display, path};
use std::io;
use std::process::ExitCode;

#[derive(Clone, Copy, clap::ValueEnum)]
pub(super) enum HostPolicyFormat {
    Text,
    Json,
}

/// One implementation for each public leaf command. The launcher owns the
/// choice between preview and execution, including for commands with no
/// arguments or with only standard output as a host resource.
pub(super) trait CliCommand: Sized {
    const NAME: &'static str;
    type HostPolicy: DescribeHostPolicy;
    type Input;

    /// Validate arguments without touching the resources they name.
    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>>;

    /// Consume the policy and input once the launcher has ruled out preview.
    fn execute(
        execution: ExecutionPermit,
        host_policy: Self::HostPolicy,
        input: Self::Input,
    ) -> CliResult<ExitCode>;

    /// Protect a binary or control stream if validation fails before execute.
    #[cfg(unix)]
    fn stdout_on_error(&self) -> ErrorStdout {
        ErrorStdout::Ordinary
    }
}

#[cfg(unix)]
pub(super) enum ErrorStdout {
    Ordinary,
    Control,
    PreparedImage,
}

pub(super) struct CommandRequest<C: CliCommand> {
    pub host_policy: C::HostPolicy,
    pub input: C::Input,
}

pub(super) trait DescribeHostPolicy {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl io::Write>)
    -> io::Result<()>;
}

// Execution-only inputs. No report receives this argument.
pub(super) struct RunInput {
    pub command: Vec<std::ffi::OsString>,
    pub minimal_devices: bool,
    pub guest_kvm: bool,
    #[cfg(unix)]
    pub display: crate::host::gui::display::DisplayOptions,
}
