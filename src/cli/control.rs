use crate::cli::CliResult;
use std::io::{self, Write as _};

use clap::{Args, Subcommand};

#[derive(Args)]
pub(super) struct ControlArgs {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print the control protocol or the details of one operation offline.
    Spec {
        /// Follow a topic or operation, such as exec or events subscribe.
        #[arg(value_name="TOPIC", num_args=0..=2)]
        path: Vec<String>,
        /// Print the complete protocol specification.
        #[arg(long, conflicts_with = "path")]
        all: bool,
        /// Emit a machine-readable specification.
        #[arg(long)]
        json: bool,
    },
}

pub(super) fn render(args: ControlArgs) -> CliResult<String> {
    match args.command {
        Command::Spec { path, all, json } => {
            crate::control::wire::spec(&path, all, json).map_err(crate::cli::CliError::Control)
        }
    }
}

pub(super) fn dispatch(args: ControlArgs) -> CliResult<u8> {
    let text = render(args)?;
    io::stdout().lock().write_all(text.as_bytes())?;
    Ok(0)
}
