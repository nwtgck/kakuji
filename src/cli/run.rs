use std::ffi::OsString;
use std::path::PathBuf;

use anyhow::Context as _;
use clap::Args;

use crate::guest::run_image;
use crate::host::process;

#[derive(Args)]
pub(super) struct RunArgs {
    /// Allocate a pseudoterminal for the guest.
    #[arg(long)]
    tty: bool,
    /// Path to a Docker image tar or a prepared Kakuji image.
    #[arg(value_name = "IMAGE")]
    image: PathBuf,
    /// Replace the image's Cmd.
    #[arg(trailing_var_arg = true, value_name = "COMMAND", num_args = 1..)]
    pub(super) command: Vec<OsString>,
}

#[derive(Args)]
pub(super) struct WorkerArgs {
    #[arg(last = true, num_args = 1..)]
    command: Vec<OsString>,
}

pub(super) fn run(args: RunArgs) -> anyhow::Result<u8> {
    let executable = std::env::current_exe().context("Locating the Kakuji executable")?;
    process::run_worker(&executable, &args.image, &args.command, args.tty)
}

pub(super) fn worker(args: WorkerArgs) -> anyhow::Result<u8> {
    let command = (!args.command.is_empty()).then_some(args.command);
    run_image(process::receive_worker_files()?, command)
}
