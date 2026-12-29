mod spec;

use crate::cli::policy::{CommandLauncher, CommandOutcome};
use clap::{Args, Subcommand};

#[derive(Args)]
pub(super) struct ControlArgs {
    #[command(subcommand)]
    pub(super) command: Command,
}

#[derive(Subcommand)]
pub(super) enum Command {
    /// Print the control protocol or the details of one operation offline.
    #[command(name = "spec")]
    Spec(spec::SpecArgs),
}

pub(super) fn dispatch(args: ControlArgs, launcher: CommandLauncher) -> CommandOutcome {
    match args.command {
        Command::Spec(args) => launcher.dispatch(args),
    }
}
