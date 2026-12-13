use crate::cli::CliError;
use crate::cli::CliResult;
use std::ffi::OsString;
use std::num::NonZeroUsize;
use std::path::PathBuf;

use clap::Args;

use super::named_image::PullPolicy;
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
struct CpuArgs {
    /// Use kwemu for comparison with the default Rust interpreter.
    #[cfg(kakuji_kwemu)]
    #[arg(long, conflicts_with_all = ["memory", "host_cpus"])]
    use_kwemu: bool,
    /// Limit guest RAM (bytes, K, M, or G).
    #[arg(long, value_name = "SIZE", value_parser = parse_memory)]
    memory: Option<u64>,
    /// Limit how many host processes can execute guest instructions at once. The guest CPU count stays the same.
    #[arg(long, value_name = "COUNT", default_value = "1")]
    host_cpus: NonZeroUsize,
}

impl From<CpuArgs> for process::Cpu {
    fn from(args: CpuArgs) -> Self {
        #[cfg(kakuji_kwemu)]
        if args.use_kwemu {
            return Self::Kwemu;
        }
        Self::Rust {
            memory: args.memory,
        }
    }
}

#[derive(Args)]
pub(super) struct RunArgs {
    /// Interpret SOURCE as a Docker Hub image name. Reuse images from pull and container pull.
    #[arg(long)]
    image: bool,
    /// Control when to pull a named image. Requires --image.
    #[arg(long, value_enum, requires = "image", default_value = "missing")]
    pull: PullPolicy,
    // Keep --env-file specific to container run. File syntax and expansion
    // rules vary across tools, so run needs a deliberate choice of format.
    /// Set a guest variable, or inherit it from the host by name. Repeatable.
    #[arg(short = 'e', long, value_name = "NAME[=VALUE]")]
    env: Vec<OsString>,
    /// Force a guest pseudoterminal.
    #[arg(long, conflicts_with = "no_tty")]
    tty: bool,
    /// Keep guest streams separate even when all three use the same terminal.
    #[arg(long)]
    no_tty: bool,
    #[command(flatten)]
    cpu: CpuArgs,
    /// Maximum number of guest processes, including init. Defaults to 24.
    #[cfg_attr(
        kakuji_kwemu,
        doc = "With kwemu, the default is 8 unless a GUI is requested."
    )]
    #[arg(long, value_name = "COUNT", value_parser = clap::value_parser!(u8).range(2..=i64::from(process::MAX_PROCESS_LIMIT)))]
    process_limit: Option<u8>,
    /// Accept guest commands at a Unix path, loopback PORT or IP:PORT, stdio:, http://IP:PORT or http+unix:PATH.
    /// Anyone who can connect can run commands and access shared files.
    #[arg(long, value_name = "ENDPOINT")]
    control: Option<crate::control::Endpoint>,
    /// Serve the guest GUI over HTTP. Anyone who can connect can control it.
    #[arg(long, value_name = "PORT_OR_ADDRESS")]
    gui: Option<GuiAddress>,
    /// Write guest compatibility and network denial events to a new JSON Lines file.
    #[arg(long, value_name = "PATH")]
    event_log: Option<PathBuf>,
    /// Write guest timing and syscall statistics to a new JSON Lines file.
    #[arg(long, value_name = "PATH")]
    profile: Option<PathBuf>,
    #[command(flatten)]
    network: NetworkArgs,
    #[command(flatten)]
    mounts: super::mount::MountArgs,
    /// Path to a local tar or prepared image, or an image name with --image.
    #[arg(value_name = "SOURCE")]
    source: OsString,
    /// Replace the image's Cmd.
    #[arg(trailing_var_arg = true, value_name = "COMMAND", num_args = 1..)]
    pub(super) command: Vec<OsString>,
}

#[derive(Args)]
pub(super) struct WorkerArgs {
    #[arg(long)]
    control: bool,
    #[arg(long, requires = "control")]
    control_stdio: bool,
    #[command(flatten)]
    cpu: CpuArgs,
    #[arg(long)]
    gui: bool,
    #[arg(long)]
    event_log: bool,
    #[arg(long)]
    profile: bool,
    #[arg(long)]
    mounts: bool,
    #[command(flatten)]
    network: NetworkArgs,
    #[arg(long, value_parser = clap::value_parser!(u8).range(2..=i64::from(process::MAX_PROCESS_LIMIT)))]
    process_limit: u8,
    #[arg(last = true, num_args = 1..)]
    command: Vec<OsString>,
}

pub(super) fn run(args: RunArgs) -> CliResult<u8> {
    let stdio = matches!(args.control, Some(crate::control::Endpoint::Stdio));
    crate::diagnostic::ensure!(
        !stdio || !args.tty,
        "Use a separate control socket with --tty"
    );
    let control = match args.control {
        Some(crate::control::Endpoint::Stdio) => Some(crate::control::Config::Stdio {
            output: super::output::reserve_stdout()?,
            input: super::output::reserve_stdin()?,
        }),
        Some(endpoint) => Some(crate::control::Config::Socket(endpoint)),
        None => None,
    };
    let env = crate::host::environment::GuestEnv::default().arguments(args.env)?;
    let mounts = crate::host::mount::Sources::prepare(args.mounts.bindings()?)?;
    let executable = process::current_executable()?;
    let tty = !stdio && (args.tty || (!args.no_tty && process::stdio_shares_terminal()));
    let host_cpus = args.cpu.host_cpus.get();
    let cpu = process::Cpu::from(args.cpu);
    let process_limit = args
        .process_limit
        .unwrap_or_else(|| cpu.default_process_limit(args.gui.is_some()));
    let path = if args.image {
        args.pull.resolve_name(&executable, &args.source)?
    } else {
        args.source.into()
    };
    process::run_worker(
        &executable,
        &path,
        &args.command,
        process::RunOptions {
            env,
            mounts,
            tty,
            stdin: !stdio,
            control,
            cpu,
            host_cpus,
            gui: args.gui,
            event_log: args.event_log,
            profile: args.profile,
            network: args.network.into(),
            process_limit,
        },
    )
    .map_err(CliError::Host)
}

pub(super) fn worker(args: WorkerArgs) -> CliResult<u8> {
    let command = (!args.command.is_empty()).then_some(args.command);
    let host_cpus = args.cpu.host_cpus.get();
    run_image(
        process::receive_worker_files(
            args.cpu.into(),
            host_cpus,
            args.gui,
            args.event_log,
            args.profile,
            args.process_limit,
            args.network.into(),
            args.mounts,
            args.control,
            args.control_stdio,
        )?,
        command,
    )
    .map_err(CliError::Kernel)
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

#[cfg(test)]
mod tests {
    use clap::{Parser as _, error::ErrorKind};

    use super::super::{Cli, Command};
    use super::*;

    fn parse(arguments: &[&str]) -> Result<RunArgs, clap::Error> {
        let cli = Cli::try_parse_from(
            ["kakuji", "run"]
                .into_iter()
                .chain(arguments.iter().copied()),
        )?;
        let Command::Run(args) = cli.command else {
            panic!("Expected run");
        };
        Ok(args)
    }

    #[test]
    fn rust_is_the_default_interpreter() -> anyhow::Result<()> {
        for argv in [vec!["app.tar"], vec!["--image", "ubuntu"]] {
            let args = parse(&argv)?;
            assert_eq!(args.cpu.host_cpus.get(), 1);
            assert!(matches!(
                process::Cpu::from(args.cpu),
                process::Cpu::Rust { memory: None }
            ));
        }
        for flag in ["--experimental-rust-cpu", "--cpu"] {
            let Err(error) = parse(&[flag, "app.tar"]) else {
                panic!("Unexpectedly accepted {flag}");
            };
            assert_eq!(error.kind(), ErrorKind::UnknownArgument);
        }
        Ok(())
    }

    #[test]
    fn host_cpus_is_a_positive_run_option() -> anyhow::Result<()> {
        let args = parse(&["--host-cpus", "4", "--memory", "1G", "app.tar"])?;
        assert_eq!(args.cpu.host_cpus.get(), 4);
        assert_eq!(args.cpu.memory, Some(1 << 30));
        let args = parse(&[
            "--image",
            "--host-cpus=2",
            "ubuntu",
            "echo",
            "--host-cpus",
            "8",
        ])?;
        assert_eq!(args.cpu.host_cpus.get(), 2);
        assert_eq!(args.command, ["echo", "--host-cpus", "8"]);
        for value in ["0", "-1", "1.5", "all", "18446744073709551616"] {
            assert!(parse(&["--host-cpus", value, "app.tar"]).is_err());
        }
        assert!(parse(&["app.tar", "--host-cpus"]).is_err());
        for name in ["container", "cont"] {
            let Err(error) =
                Cli::try_parse_from(["kakuji", name, "run", "--host-cpus", "2", "ubuntu"])
            else {
                panic!("Unexpected --host-cpus on {name} run");
            };
            assert_eq!(error.kind(), ErrorKind::UnknownArgument);
        }
        Ok(())
    }

    #[test]
    fn worker_parses_host_cpus_before_the_guest_command() -> anyhow::Result<()> {
        let cli = Cli::try_parse_from([
            "kakuji",
            process::RUN_WORKER_COMMAND,
            "--process-limit",
            "8",
            "--memory",
            "1073741824",
            "--host-cpus",
            "3",
            "--",
            "echo",
            "--host-cpus=1",
        ])?;
        let Command::RunWorker(args) = cli.command else {
            panic!("Expected a run worker");
        };
        assert_eq!(args.cpu.host_cpus.get(), 3);
        assert_eq!(args.command, ["echo", "--host-cpus=1"]);
        Ok(())
    }

    #[test]
    fn kwemu_is_only_available_for_diagnostics_on_supported_builds() -> anyhow::Result<()> {
        let choice = parse(&["--use-kwemu", "app.tar"]);
        #[cfg(kakuji_kwemu)]
        {
            assert!(matches!(
                process::Cpu::from(choice?.cpu),
                process::Cpu::Kwemu
            ));
            let Err(error) = parse(&["--use-kwemu", "--memory", "1G", "--image", "ubuntu"]) else {
                panic!("kwemu does not implement guest memory limits");
            };
            assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
            for value in ["1", "2"] {
                let Err(error) = parse(&["--use-kwemu", "--host-cpus", value, "app.tar"]) else {
                    panic!("kwemu does not support --host-cpus");
                };
                assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
            }
        }
        #[cfg(not(kakuji_kwemu))]
        assert_eq!(
            choice.err().map(|e| e.kind()),
            Some(ErrorKind::UnknownArgument)
        );
        for command in ["container", "cont"] {
            let Err(error) =
                Cli::try_parse_from(["kakuji", command, "run", "--use-kwemu", "ubuntu"])
            else {
                panic!("Unexpected kwemu option on {command} run");
            };
            assert_eq!(error.kind(), ErrorKind::UnknownArgument);
        }
        let args = parse(&["app.tar", "echo", "--use-kwemu"])?;
        assert_eq!(args.command, ["echo", "--use-kwemu"]);
        Ok(())
    }

    #[test]
    fn image_is_an_explicit_source_mode() -> anyhow::Result<()> {
        for name in ["ubuntu", "ubuntu:latest", "./ubuntu:latest", "images/app"] {
            let args = parse(&[name, "--tty"])?;
            assert!(!args.image);
            assert_eq!(args.source, name);
            assert!(args.tty);
        }
        let args = parse(&["--image", "--memory", "4G", "ubuntu", "ls", "-la"])?;
        assert!(args.image);
        assert_eq!(args.source, "ubuntu");
        assert_eq!(args.pull, PullPolicy::Missing);
        assert_eq!(args.cpu.memory, Some(4 << 30));
        assert_eq!(args.command, ["ls", "-la"]);
        Ok(())
    }

    #[test]
    fn named_images_preserve_guest_arguments() -> anyhow::Result<()> {
        let args = parse(&["--pull", "never", "--image", "ubuntu", "--", "ls", "-la"])?;
        assert_eq!(args.pull, PullPolicy::Never);
        assert_eq!(args.command, ["ls", "-la"]);
        let args = parse(&[
            "--image",
            "--pull=always",
            "ubuntu",
            "echo",
            "--image",
            "--pull",
            "never",
        ])?;
        assert_eq!(args.pull, PullPolicy::Always);
        assert_eq!(args.command, ["echo", "--image", "--pull", "never"]);
        let args = parse(&["app.tar", "--", "--image", "--pull=always"])?;
        assert!(!args.image);
        assert_eq!(args.command, ["--image", "--pull=always"]);
        Ok(())
    }

    #[test]
    fn pull_requires_image_mode_and_a_valid_policy() {
        for (argv, expected) in [
            (
                vec!["--pull=always", "app.tar"],
                ErrorKind::MissingRequiredArgument,
            ),
            (
                vec!["--image", "--pull=maybe", "ubuntu"],
                ErrorKind::InvalidValue,
            ),
            (vec!["--image"], ErrorKind::MissingRequiredArgument),
        ] {
            let Err(error) = parse(&argv) else {
                panic!("Unexpected success for {argv:?}")
            };
            assert_eq!(error.kind(), expected);
        }
    }
}
