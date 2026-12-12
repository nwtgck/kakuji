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

pub(super) fn render(args: ControlArgs) -> anyhow::Result<String> {
    match args.command {
        Command::Spec { path, all, json } => crate::control::wire::spec(&path, all, json),
    }
}

pub(super) fn dispatch(args: ControlArgs) -> anyhow::Result<u8> {
    let text = render(args)?;
    io::stdout().lock().write_all(text.as_bytes())?;
    Ok(0)
}
