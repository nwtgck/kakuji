use std::ffi::OsString;
use std::path::PathBuf;

use clap::Args;

use crate::guest::run_image;
use crate::host::gui::GuiAddress;
use crate::host::process;
use crate::network::{Forward, NetworkPolicy, NetworkRule};

#[derive(Args)]
struct NetworkArgs {
    /// Allow outbound TCP to a name, IPv4 address, or CIDR, optionally with a port.
    #[arg(long, value_name = "DESTINATION")]
    allow_net: Vec<NetworkRule>,
    /// Allow outbound TCP to any destination supported by the guest network.
    #[arg(long)]
    allow_net_all: bool,
    /// Forward a TCP or UDP port between host and guest.
    #[arg(long, value_name = "SOURCE=DESTINATION[/PROTOCOL]")]
    port: Vec<Forward>,
}

impl From<NetworkArgs> for NetworkPolicy {
    fn from(args: NetworkArgs) -> Self {
        Self {
            all: args.allow_net_all,
            rules: args.allow_net,
            forwards: args.port,
        }
    }
}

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
    /// Limit guest RAM (bytes, K, M, or G) and use the Rust CPU interpreter.
    #[arg(long, value_name = "SIZE", value_parser = parse_memory)]
    memory: Option<u64>,
    /// Maximum number of guest processes, including init. Defaults to 8, or 24 with a GUI.
    #[arg(long, value_name = "COUNT", value_parser = clap::value_parser!(u8).range(2..=i64::from(process::MAX_PROCESS_LIMIT)))]
    process_limit: Option<u8>,
    /// Serve the guest GUI over HTTP. Anyone who can connect can control it.
    #[arg(long, value_name = "PORT_OR_ADDRESS")]
    gui: Option<GuiAddress>,
    #[command(flatten)]
    network: NetworkArgs,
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
    #[arg(long, requires = "experimental_rust_cpu", value_parser = parse_memory)]
    memory: Option<u64>,
    #[arg(long)]
    gui: bool,
    #[command(flatten)]
    network: NetworkArgs,
    #[arg(long, value_parser = clap::value_parser!(u8).range(2..=i64::from(process::MAX_PROCESS_LIMIT)))]
    process_limit: u8,
    #[arg(last = true, num_args = 1..)]
    command: Vec<OsString>,
}

pub(super) fn run(args: RunArgs) -> anyhow::Result<u8> {
    let executable = process::current_executable()?;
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
            stdin: true,
            rust_cpu: args.experimental_rust_cpu || args.memory.is_some(),
            memory: args.memory,
            gui: args.gui,
            network: args.network.into(),
            process_limit,
        },
    )
}

pub(super) fn worker(args: WorkerArgs) -> anyhow::Result<u8> {
    let command = (!args.command.is_empty()).then_some(args.command);
    run_image(
        process::receive_worker_files(
            args.experimental_rust_cpu,
            args.gui,
            args.process_limit,
            args.memory,
            args.network.into(),
        )?,
        command,
    )
}

fn parse_memory(size: &str) -> Result<u64, &'static str> {
    let (number, multiplier) = match size.as_bytes().last() {
        Some(b'k' | b'K') => (&size[..size.len() - 1], 1 << 10),
        Some(b'm' | b'M') => (&size[..size.len() - 1], 1 << 20),
        Some(b'g' | b'G') => (&size[..size.len() - 1], 1 << 30),
        _ => (size, 1),
    };
    number
        .parse::<u64>()
        .ok()
        .and_then(|number| number.checked_mul(multiplier))
        .filter(|&bytes| bytes != 0 && bytes.is_multiple_of(4096))
        .ok_or("Specify a positive 4 KiB multiple in bytes or with a K, M, or G suffix")
}
