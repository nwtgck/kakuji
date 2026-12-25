use crate::cli::CliResult;
use crate::diagnostic::ensure;
use std::ffi::OsString;
use std::io::{self, IsTerminal as _};
use std::path::PathBuf;
use std::str::FromStr as _;

use clap::{Args, ValueEnum, builder::TypedValueParser as _, error::ErrorKind};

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

// Docker stops interpreting launcher options at IMAGE. Capture the whole tail
// as one positional so even a leading --help belongs to the entrypoint.
// Show the image and the optional command separately in the help.
const USAGE: &str = "kakuji container run [OPTIONS] <IMAGE> [COMMAND]...";

#[derive(Args)]
#[command(
    override_usage = USAGE,
    help_template = "{about-with-newline}
{usage-heading} {usage}

Arguments:
  <IMAGE>       Image name with an optional registry, tag or digest
  [COMMAND]...  Replace the image's Cmd

Options:
{options}"
)]
pub(super) struct RunArgs {
    /// Assign a name to the running container.
    #[arg(long, value_parser = super::sessions::name)]
    name: Option<String>,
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
    #[arg(trailing_var_arg = true, required = true, value_name = "IMAGE", num_args = 1..)]
    pub(super) image_and_command: Vec<OsString>,
}

pub(super) fn split_command(
    args: &[OsString],
) -> clap::error::Result<(ImageReference, &[OsString])> {
    let (image, command) = args
        .split_first()
        .ok_or_else(|| clap::Error::raw(ErrorKind::MissingRequiredArgument, "Missing image"))?;
    // Use clap's normal validation and exit status for the image name only.
    let image = ImageReference::from_str.parse_ref(
        &clap::Command::new("run").override_usage(USAGE),
        Some(&clap::Arg::new("IMAGE").required(true)),
        image,
    )?;
    let command = match command {
        [separator, rest @ ..] if separator == "--" => rest,
        _ => command,
    };
    Ok((image, command))
}

pub(super) fn run(args: RunArgs) -> CliResult<u8> {
    let (image, command) = match split_command(&args.image_and_command) {
        Ok(parsed) => parsed,
        Err(error) => {
            error.print()?;
            return Ok(u8::try_from(error.exit_code())?);
        }
    };
    let Platform::LinuxArm64 = args.platform;
    let env = super::env_file::read(&args.env_file)?.arguments(args.env)?;
    ensure!(
        !args.tty || !args.interactive || io::stdin().is_terminal(),
        "The input device is not a TTY"
    );
    let bindings: Vec<_> = args
        .volume
        .into_iter()
        .map(super::super::mount::volume)
        .collect::<CliResult<_>>()?;
    let mounts = crate::host::mount::Sources::prepare(bindings)?;
    let executable = process::current_executable()?;
    let fetch = match args.pull {
        PullPolicy::Missing => Fetch::IfMissing,
        PullPolicy::Always => Fetch::Refresh,
        PullPolicy::Never => Fetch::LocalOnly,
    };
    let path = fetch.resolve(&executable, &image)?;
    // Only container run opts into discovery. Never register a plain
    // kakuji run, even with --image or --control. Its guest must stay
    // private to the caller and the control endpoint they explicitly chose.
    let (_registration, control) = super::sessions::register(args.name, &image)?.unzip();
    process::run_worker(
        &executable,
        Some(&path),
        command,
        RunOptions {
            env,
            mounts,
            tty: args.tty,
            idle: false,
            stdin: args.interactive,
            cpu: process::Cpu::software(None),
            guest_kvm: false,
            minimal_devices: false,
            disk: None,
            disk_fs: None,
            disk_file: None,
            in_place: false,
            gui: None,
            control,
            event_log: None,
            profile: None,
            network: NetworkPolicy {
                forwards: args.publish,
                ..NetworkPolicy::default()
            },
        },
    )
    .map_err(crate::cli::CliError::Host)
}
