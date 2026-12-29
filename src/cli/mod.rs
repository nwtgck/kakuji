mod error;
pub use error::CliFailure;
pub(crate) use error::{CliError, CliResult};
#[cfg(unix)]
mod container;
#[cfg(unix)]
mod control;
#[cfg(unix)]
mod exec;
#[cfg(unix)]
mod mount;
#[cfg(unix)]
mod named_image;
mod output;
mod policy;
#[cfg(unix)]
mod prepare;
#[cfg(unix)]
mod pull;
mod resources;
#[cfg(unix)]
mod run;
#[cfg(test)]
mod test;

use clap::{ArgAction, Args, Parser, Subcommand};
use std::process::ExitCode;

#[cfg(windows)]
mod windows;
#[cfg(unix)]
use self::prepare::PrepareArgs;
#[cfg(unix)]
use self::run::{RunArgs, WorkerArgs};
#[cfg(windows)]
use windows::{PrepareArgs, RunArgs};

use crate::artifacts::VERSION;

#[derive(Parser)]
#[command(
    name = "kakuji",
    version = VERSION,
    about = "Run Linux environments from container images",
    disable_version_flag = true,
    disable_help_subcommand = true,
    infer_subcommands = false
)]
struct Cli {
    #[command(flatten)]
    global_args: GlobalArgs,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct GlobalArgs {
    #[arg(long = "version", action = ArgAction::Version, help = "Print version")]
    print_version: Option<bool>,
    /// Show what the command may access on the host, then exit. Use --show-policy=json for JSON. Both formats may change incompatibly in minor releases.
    #[arg(long = "show-policy", num_args = 0..=1, require_equals = true, value_name = "FORMAT", default_missing_value = "text", hide_possible_values = true)]
    host_policy_format: Option<policy::HostPolicyFormat>,
}

#[derive(Subcommand)]
enum Command {
    #[cfg_attr(unix, doc = "Run a command from a local file or a named image.")]
    #[cfg_attr(
        windows,
        doc = "Run a local image with separate stdin, stdout and stderr."
    )]
    #[command(name = "run")]
    Run(RunArgs),
    #[cfg(unix)]
    /// Run another command inside a running guest.
    #[command(name = "exec")]
    Exec(exec::ExecArgs),
    #[cfg(unix)]
    /// Inspect the protocol for controlling a running guest.
    #[command(name = "control")]
    Control(control::ControlArgs),
    #[cfg(unix)]
    /// Download and prepare a named image without starting a guest.
    #[command(name = "pull")]
    Pull(pull::PullArgs),
    #[cfg(unix)]
    /// Manage and run container images.
    #[command(name = "container", visible_alias = "cont")]
    Container(container::ContainerArgs),
    #[cfg_attr(
        unix,
        doc = "Write a prepared Kakuji image from a local Docker tar or a named image."
    )]
    #[cfg_attr(windows, doc = "Write a prepared Kakuji image from a Docker tar.")]
    #[command(name = "prepare")]
    Prepare(PrepareArgs),
    #[cfg(unix)]
    #[command(flatten)]
    Worker(WorkerCommand),
}

// Internal entry points receive resources selected by a public command.
#[cfg(unix)]
#[derive(Subcommand)]
enum WorkerCommand {
    #[command(name = crate::host::process::RUN_WORKER_COMMAND, hide = true)]
    RunWorker(WorkerArgs),
    #[command(name = crate::host::process::PREPARE_WORKER_COMMAND, hide = true)]
    PrepareWorker(prepare::WorkerArgs),
    #[cfg(host_kvm)]
    #[command(name = "__kvm-cpu", hide = true)]
    KvmCpu {
        #[arg(long = "memory", value_name = "MEMORY", value_parser = resources::parse_memory)]
        guest_memory_bytes: u64,
    },
}

pub(crate) fn run_cli() -> CliResult<ExitCode> {
    policy::launch()
}

fn dispatch(command: Command, launcher: policy::CommandLauncher) -> policy::CommandOutcome {
    match command {
        Command::Run(args) => launcher.dispatch(args),
        #[cfg(unix)]
        Command::Exec(args) => launcher.dispatch(args),
        #[cfg(unix)]
        Command::Control(args) => control::dispatch(args, launcher),
        #[cfg(unix)]
        Command::Pull(args) => launcher.dispatch(args),
        #[cfg(unix)]
        Command::Container(args) => container::dispatch(args, launcher),
        Command::Prepare(args) => launcher.dispatch(args),
        #[cfg(unix)]
        Command::Worker(command) => launcher.worker(command),
    }
}
