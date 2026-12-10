use std::ffi::OsString;
use std::path::PathBuf;

use anyhow::Context as _;
use clap::Args;

use crate::guest::run_image;
use crate::host::gui::GuiAddress;
use crate::host::process;

#[derive(Args)]
pub(super) struct RunArgs {
    /// Force a guest pseudoterminal.
    #[arg(long, conflicts_with = "no_tty")]
    tty: bool,
    /// Keep guest streams separate even when all three use the same terminal.
    #[arg(long)]
    no_tty: bool,
    /// Use the experimental Rust AArch64 interpreter.
    #[arg(long)]
    experimental_rust_cpu: bool,
    /// Maximum number of guest processes, including init. Defaults to 8, or 24 with a GUI.
    #[arg(long, value_name = "COUNT", value_parser = clap::value_parser!(u8).range(2..=i64::from(process::MAX_PROCESS_LIMIT)))]
    process_limit: Option<u8>,
    /// Serve the guest GUI over HTTP. Anyone who can connect can control it.
    #[arg(long, value_name = "PORT_OR_ADDRESS")]
    gui: Option<GuiAddress>,
    /// Path to a Docker image tar or a prepared Kakuji image.
    #[arg(value_name = "IMAGE")]
    image: PathBuf,
    /// Replace the image's Cmd.
    #[arg(trailing_var_arg = true, value_name = "COMMAND", num_args = 1..)]
    pub(super) command: Vec<OsString>,
}

#[derive(Args)]
pub(super) struct WorkerArgs {
    #[arg(long)]
    experimental_rust_cpu: bool,
    #[arg(long)]
    gui: bool,
    #[arg(long, value_parser = clap::value_parser!(u8).range(2..=i64::from(process::MAX_PROCESS_LIMIT)))]
    process_limit: u8,
    #[arg(last = true, num_args = 1..)]
    command: Vec<OsString>,
}

pub(super) fn run(args: RunArgs) -> anyhow::Result<u8> {
    let executable = std::env::current_exe().context("Locating the Kakuji executable")?;
    let tty = args.tty || (!args.no_tty && process::stdio_shares_terminal());
    let process_limit = args
        .process_limit
        .unwrap_or_else(|| process::default_process_limit(args.gui.is_some()));
    process::run_worker(
        &executable,
        &args.image,
        &args.command,
        process::RunOptions {
            tty,
            rust_cpu: args.experimental_rust_cpu,
            gui: args.gui,
            process_limit,
        },
    )
}

pub(super) fn worker(args: WorkerArgs) -> anyhow::Result<u8> {
    let command = (!args.command.is_empty()).then_some(args.command);
    run_image(
        process::receive_worker_files(args.experimental_rust_cpu, args.gui, args.process_limit)?,
        command,
    )
}
