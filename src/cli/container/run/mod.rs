use crate::cli::policy::{
    CliCommand, CommandRequest, ExecutionPermit, commands::ContainerRunHostPolicy,
};
use crate::cli::{CliError, CliResult};
use crate::host::policy::EnvironmentHostPolicy;
use crate::host::policy::{
    FileReadHostPolicy, NetworkHostPolicy, StdioHostPolicy,
    images::RegistryFetchHostPolicy,
    mount::SharesHostPolicy,
    session::{EnvironmentFilesHostPolicy, SessionRegistrationHostPolicy},
    storage::StorageHostPolicy,
};
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr as _;

use clap::{Args, ValueEnum, builder::TypedValueParser as _, error::ErrorKind};

use crate::host::{environment, mount, process};
use crate::image::registry::{self, ImageReference};
use crate::network::{Forward, parse_publish};

use super::Platform;
use crate::host::{env_file, sessions};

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
    #[arg(long = "name", value_name = "NAME")]
    container_name: Option<sessions::ContainerName>,
    /// Keep standard input open.
    #[arg(short = 'i', long = "interactive")]
    keep_stdin_open: bool,
    /// Allocate a pseudoterminal.
    #[arg(short = 't', long = "tty")]
    allocate_tty: bool,
    /// Set a guest variable, or inherit it from the host by name. Repeatable.
    #[arg(short = 'e', long = "env", value_name = "NAME[=VALUE]")]
    guest_env_specs: Vec<OsString>,
    /// Read a Docker environment file. Explicit --env values take precedence.
    #[arg(long = "env-file", value_name = "FILE")]
    env_file_paths: Vec<PathBuf>,
    /// Control when to pull the image.
    #[arg(
        long = "pull",
        value_name = "PULL",
        value_enum,
        default_value = "missing"
    )]
    pull_policy: PullPolicy,
    /// Select the platform when the registry offers multiple variants.
    #[arg(
        long = "platform",
        value_name = "PLATFORM",
        value_enum,
        default_value = "linux/arm64"
    )]
    platform: Platform,
    /// Publish a guest port using Docker's [IP:]HOST_PORT:CONTAINER_PORT format.
    #[arg(short = 'p', long = "publish", value_name = "[IP:]HOST_PORT:CONTAINER_PORT[/PROTOCOL]", value_parser = parse_publish)]
    port_forwards: Vec<Forward>,
    /// Bind a host path into the guest. Defaults to read-write.
    #[arg(
        short = 'v',
        long = "volume",
        value_name = "HOST_PATH:GUEST_PATH[:ro|rw]"
    )]
    volume_specs: Vec<OsString>,
    #[arg(trailing_var_arg = true, required = true, value_name = "IMAGE", num_args = 1..)]
    image_and_command: Vec<OsString>,
}

impl CliCommand for RunArgs {
    const NAME: &'static str = "container run";
    type HostPolicy = ContainerRunHostPolicy;
    type Input = std::vec::IntoIter<OsString>;

    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        let Self {
            container_name,
            keep_stdin_open,
            allocate_tty,
            guest_env_specs,
            env_file_paths,
            pull_policy,
            platform: Platform::LinuxArm64,
            port_forwards,
            volume_specs,
            image_and_command,
        } = self;
        // Consume just IMAGE and the optional separator. Guest arguments
        // stay in their original allocation, including non-UTF-8 strings.
        let mut command = image_and_command.into_iter();
        let image = command.next().ok_or_else(|| {
            CliError::InvalidContainerImage(clap::Error::raw(
                ErrorKind::MissingRequiredArgument,
                "Missing image",
            ))
        })?;
        let image = ImageReference::from_str
            .parse_ref(
                &clap::Command::new("run").override_usage(USAGE),
                Some(&clap::Arg::new("IMAGE").required(true)),
                &image,
            )
            .map_err(CliError::InvalidContainerImage)?;
        if command.as_slice().first().is_some_and(|arg| arg == "--") {
            command.next();
        }
        let fetch_host_policy = match pull_policy {
            PullPolicy::Missing => RegistryFetchHostPolicy::IfMissing,
            PullPolicy::Always => RegistryFetchHostPolicy::Refresh,
            PullPolicy::Never => RegistryFetchHostPolicy::LocalOnly,
        };
        let bindings = volume_specs
            .into_iter()
            .map(crate::cli::shared::mount::volume)
            .collect::<CliResult<_>>()?;
        let network_host_policy = NetworkHostPolicy::new(Vec::new(), port_forwards)?;
        let shares_host_policy = SharesHostPolicy::new(bindings)?;
        // Only container run opts into discovery. Never register a plain
        // kakuji run, even with --image or --control. Its guest must stay
        // private to the caller and the control endpoint they explicitly chose.
        let host_policy = ContainerRunHostPolicy {
            image: fetch_host_policy.for_image(image),
            registration: SessionRegistrationHostPolicy::new(container_name),
            streams: StdioHostPolicy::container(allocate_tty, keep_stdin_open),
            files: EnvironmentFilesHostPolicy {
                paths: env_file_paths
                    .into_iter()
                    .map(FileReadHostPolicy::new)
                    .collect(),
            },
            environment: EnvironmentHostPolicy::new(guest_env_specs)?,
            shares: shares_host_policy,
            network: network_host_policy,
            storage: StorageHostPolicy::default(),
        };
        Ok(CommandRequest {
            host_policy,
            input: command,
        })
    }

    fn execute(
        execution: ExecutionPermit,
        host_policy: Self::HostPolicy,
        command: Self::Input,
    ) -> CliResult<ExitCode> {
        let storage = process::prepare_storage(host_policy.storage)?;
        let file_env = env_file::read(host_policy.files, &execution)?;
        let env = environment::resolve(host_policy.environment, file_env)?;
        let tty = crate::host::terminal::use_tty(&host_policy.streams)?;
        let mounts = mount::prepare(host_policy.shares)?;
        let executable = process::current_executable()?;
        let (image, file) = registry::resolve(host_policy.image, &executable)?;
        let (_registration, control) =
            sessions::register(host_policy.registration, &execution, &image)?.unzip();
        process::run_worker(
            &executable,
            process::RunImage::Stored(file),
            command.as_slice(),
            process::RunOptions {
                env,
                mounts,
                tty,
                idle: false,
                stdin: host_policy.streams.stdin,
                cpu: process::Cpu::software(None),
                minimal_devices: false,
                storage,
                gui: None,
                control,
                network_host_policy: host_policy.network,
                links: None,
            },
        )
        .map(ExitCode::from)
        .map_err(CliError::Host)
    }
}
