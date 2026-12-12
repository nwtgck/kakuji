use std::ffi::OsString;
use std::io::{self, IsTerminal as _};
use std::path::PathBuf;

use anyhow::ensure;
use clap::{Args, ValueEnum};

use crate::host::process::{self, RunOptions};
use crate::image::registry::ImageReference;
use crate::network::{Forward, NetworkPolicy, parse_publish};

use super::super::named_image::Fetch;
use super::Platform;

#[derive(Clone, Copy, ValueEnum)]
enum PullPolicy {
    Missing,
    Always,
    Never,
}

#[derive(Args)]
pub(super) struct RunArgs {
    /// Keep standard input open.
    #[arg(short, long)]
    interactive: bool,
    /// Allocate a pseudoterminal.
    #[arg(short, long)]
    tty: bool,
    /// Set a guest variable, or inherit it from the host by name. Repeatable.
    #[arg(short = 'e', long, value_name = "NAME[=VALUE]")]
    env: Vec<OsString>,
    /// Read a Docker environment file. Explicit --env values take precedence.
    #[arg(long, value_name = "FILE")]
    env_file: Vec<PathBuf>,
    /// Control when to pull the image.
    #[arg(long, value_enum, default_value = "missing")]
    pull: PullPolicy,
    /// Select the platform when the registry offers multiple variants.
    #[arg(long, value_enum, default_value = "linux/arm64")]
    platform: Platform,
    /// Publish a guest port using Docker's [IP:]HOST_PORT:CONTAINER_PORT format.
    #[arg(short = 'p', long, value_name = "[IP:]HOST_PORT:CONTAINER_PORT[/PROTOCOL]", value_parser = parse_publish)]
    publish: Vec<Forward>,
    /// Bind a host path into the guest. Defaults to read-write.
    #[arg(short = 'v', long, value_name = "HOST_PATH:GUEST_PATH[:ro|rw]")]
    volume: Vec<OsString>,
    /// Image name with an optional tag or digest.
    #[arg(value_name = "IMAGE")]
    image: ImageReference,
    /// Replace the image's Cmd.
    #[arg(trailing_var_arg = true, value_name = "COMMAND", num_args = 1..)]
    pub(super) command: Vec<OsString>,
}

pub(super) fn run(args: RunArgs) -> anyhow::Result<u8> {
    let Platform::LinuxArm64 = args.platform;
    let env = super::env_file::read(&args.env_file)?.arguments(args.env)?;
    ensure!(
        !args.tty || !args.interactive || io::stdin().is_terminal(),
        "The input device is not a TTY"
    );
    let bindings = args
        .volume
        .into_iter()
        .map(super::super::mount::volume)
        .collect::<anyhow::Result<_>>()?;
    let mounts = crate::host::mount::Sources::prepare(bindings)?;
    let executable = process::current_executable()?;
    let fetch = match args.pull {
        PullPolicy::Missing => Fetch::IfMissing,
        PullPolicy::Always => Fetch::Refresh,
        PullPolicy::Never => Fetch::LocalOnly,
    };
    let path = fetch.resolve(&executable, &args.image)?;
    let cpu = process::Cpu::Rust { memory: None };
    let process_limit = cpu.default_process_limit(false);
    process::run_worker(
        &executable,
        &path,
        &args.command,
        RunOptions {
            env,
            mounts,
            tty: args.tty,
            stdin: args.interactive,
            cpu,
            gui: None,
            control: None,
            event_log: None,
            profile: None,
            network: NetworkPolicy {
                forwards: args.publish,
                ..NetworkPolicy::default()
            },
            process_limit,
        },
    )
}
