mod error;
pub use error::CliFailure;
pub(crate) use error::{CliError, CliResult};
mod container;
mod control;
mod exec;
mod mount;
mod named_image;
mod output;
mod prepare;
mod pull;
mod run;
#[cfg(test)]
mod test;

use clap::{ArgAction, Args, Parser, Subcommand};

use self::prepare::PrepareArgs;
use self::run::{RunArgs, WorkerArgs};

const VERSION: &str = env!("CARGO_PKG_VERSION");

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
    #[arg(long, action = ArgAction::Version, help = "Print version")]
    version: Option<bool>,
}

#[derive(Subcommand)]
enum Command {
    /// Run a command from a local file or a named image.
    Run(RunArgs),
    /// Run another command inside a running guest.
    Exec(exec::ExecArgs),
    /// Inspect the protocol for controlling a running guest.
    Control(control::ControlArgs),
    /// Download and prepare a named image without starting a guest.
    Pull(pull::PullArgs),
    /// Pull and run named container images.
    #[command(visible_alias = "cont")]
    Container(container::ContainerArgs),
    /// Write a prepared Kakuji image from a local Docker tar or a named image.
    Prepare(PrepareArgs),
    #[command(name = crate::host::process::RUN_WORKER_COMMAND, hide = true)]
    RunWorker(WorkerArgs),
    #[command(name = crate::host::process::PREPARE_WORKER_COMMAND, hide = true)]
    PrepareWorker {
        #[arg(long)]
        stored: bool,
        #[arg(long, conflicts_with = "stored")]
        stream: bool,
        #[arg(long, conflicts_with_all = ["stream", "stored"])]
        ahead: bool,
        #[arg(long, conflicts_with_all = ["stream", "stored", "ahead"])]
        inflate: bool,
    },
}

pub(crate) fn run_cli() -> CliResult<u8> {
    let Cli {
        global_args: _global_args,
        command,
    } = Cli::parse();
    match command {
        Command::Run(args) => run::run(args),
        Command::Exec(args) => exec::exec(args),
        Command::Control(args) => control::dispatch(args),
        Command::Pull(args) => pull::pull(args),
        Command::Container(args) => container::dispatch(args),
        Command::Prepare(args) => prepare::prepare(args),
        Command::RunWorker(args) => run::worker(args),
        Command::PrepareWorker {
            stored,
            stream,
            ahead,
            inflate,
        } => prepare::worker(stored, stream, ahead, inflate),
    }
}
