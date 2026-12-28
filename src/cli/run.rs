use super::named_image::PullPolicy;
use super::policy::{
    CliCommand, CommandRequest, ErrorStdout, ExecutionPermit, RunInput,
    commands::{MainStreamHostPolicy, RunHostPolicy, RunImageHostPolicy},
    streams,
};
#[cfg(test)]
use super::resources::parse_memory;
use super::resources::{CpuArgs, parse_disk};
use super::{CliError, CliResult};
use crate::control::Endpoint;
use crate::host::gui::GuiAddress;
use crate::host::volume::UpperFs;
use crate::host::{
    environment, mount,
    policy::{
        AccelerationHostPolicy, EnvironmentHostPolicy, NetworkHostPolicy, StdioHostPolicy,
        storage::StorageHostPolicy,
    },
    process,
};
use crate::image::registry;
use crate::machine::run_image;
use crate::network::{Forward, NetworkRule, Transport};
use clap::Args;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

impl CpuArgs {
    fn acceleration_host_policy(&self) -> AccelerationHostPolicy {
        // Clap rejects conflicting flags on both the launcher and worker.
        if self.host_hvf {
            AccelerationHostPolicy::Hvf
        } else if self.host_kvm {
            AccelerationHostPolicy::Kvm
        } else {
            AccelerationHostPolicy::None
        }
    }

    fn mode(&self) -> process::CpuMode {
        cpu_mode(self.acceleration_host_policy(), self.guest_kvm)
    }
}

fn cpu_mode(host_policy: AccelerationHostPolicy, guest_kvm: bool) -> process::CpuMode {
    match host_policy {
        AccelerationHostPolicy::Hvf => process::CpuMode::HostHvf,
        AccelerationHostPolicy::Kvm => process::CpuMode::HostKvm,
        AccelerationHostPolicy::None if guest_kvm => process::CpuMode::GuestKvm,
        AccelerationHostPolicy::None => process::CpuMode::Software,
    }
}

#[derive(Args)]
struct NetworkArgs {
    /// Allow outbound TCP and UDP to a hostname, IPv4 address, CIDR, or ** for all destinations. Append :PORT to restrict the port. Use *.example.com for one level and **.example.com for any depth. Patch releases may add more protocols.
    #[arg(long, value_name = "DESTINATION")]
    allow_net: Vec<NetworkRule>,
    /// Allow only TCP for this rule. Same destinations as --allow-net.
    #[arg(long, value_name = "DESTINATION")]
    allow_tcp: Vec<NetworkRule>,
    /// Allow only UDP for this rule. Same destinations as --allow-net.
    #[arg(long, value_name = "DESTINATION")]
    allow_udp: Vec<NetworkRule>,
    /// Allow outbound TCP and UDP to all destinations. Equivalent to --allow-net '**'. Patch releases may add more protocols.
    #[arg(long)]
    allow_net_all: bool,
    /// Forward a TCP or UDP port between host and guest.
    #[arg(long, value_name = "SOURCE=DESTINATION[/PROTOCOL]")]
    port: Vec<Forward>,
}

impl NetworkArgs {
    fn host_policy(self) -> CliResult<NetworkHostPolicy> {
        let NetworkArgs {
            allow_net: mut rules,
            allow_tcp,
            allow_udp,
            allow_net_all,
            port: forwards,
        } = self;
        for (transport, destinations) in [(Transport::Tcp, allow_tcp), (Transport::Udp, allow_udp)]
        {
            rules.extend(
                destinations
                    .into_iter()
                    .map(|rule| rule.for_transport(transport)),
            );
        }
        if allow_net_all {
            rules.push(NetworkRule::ALL);
        }
        Ok(NetworkHostPolicy::new(rules, forwards)?)
    }
}

#[derive(Args)]
#[command(
    after_help = "With --control stdio: the controller owns stdin and stdout. A main command uses stream 0 without a terminal. With --idle there is no stream 0."
)]
pub(super) struct RunArgs {
    /// Interpret SOURCE as an image name. The registry defaults to Docker Hub. Reuse images from pull and container pull.
    #[arg(long, requires = "source")]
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
    /// Set the disk size for guest changes (64 MiB to 1 TiB in bytes, K, M, G, or T). New disks default to 64 GiB.
    #[arg(long, value_name = "SIZE", value_parser = parse_disk)]
    disk: Option<u64>,
    /// Choose the filesystem for guest changes. New disks default to ext4. With tmpfs, --disk caps usage of guest RAM (default: half of RAM).
    #[arg(long, value_name = "TYPE", value_enum)]
    disk_fs: Option<UpperFs>,
    /// Keep guest changes in a raw disk file. Create it if absent or reuse it as is.
    #[arg(long, value_name = "PATH")]
    disk_file: Option<PathBuf>,
    /// Write directly to an existing raw ext4 or Btrfs SOURCE. This modifies the original file.
    #[arg(long, requires = "source", conflicts_with_all = ["image", "disk", "disk_fs", "disk_file"])]
    in_place: bool,
    /// Accept guest commands at a Unix path, loopback PORT or IP:PORT, stdio:, http://IP:PORT or http+unix:PATH.
    /// Anyone who can connect can run commands and access shared files.
    #[arg(long, value_name = "ENDPOINT")]
    control: Option<Endpoint>,
    /// Wait for control requests without a main command. Omit SOURCE for an empty guest.
    #[arg(long, requires = "control", conflicts_with_all = ["command", "tty"])]
    idle: bool,
    /// Serve the guest GUI over HTTP. Anyone who can connect can control it.
    #[arg(long, value_name = "PORT_OR_ADDRESS")]
    gui: Option<GuiAddress>,
    /// Write guest events as JSON Lines to a new file or /dev/stderr.
    #[arg(long, value_name = "PATH")]
    event_log: Option<PathBuf>,
    /// Write guest timing and syscall statistics to a new JSON Lines file.
    #[arg(long, value_name = "PATH")]
    profile: Option<PathBuf>,
    #[command(flatten)]
    network: NetworkArgs,
    #[command(flatten)]
    mounts: super::mount::MountArgs,
    /// Docker tar (plain, gzip or zstd), prepared image, raw ext4 or Btrfs filesystem, or image name with --image. Required unless --idle is set.
    #[arg(value_name = "SOURCE", required_unless_present = "idle")]
    source: Option<OsString>,
    /// Replace the image's Cmd. Raw filesystems default to /bin/sh.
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
    #[arg(last = true, num_args = 1..)]
    command: Vec<OsString>,
}

impl CliCommand for RunArgs {
    const NAME: &'static str = "run";
    type HostPolicy = RunHostPolicy;
    type Input = RunInput;

    fn stdout_on_error(&self) -> ErrorStdout {
        if matches!(self.control, Some(Endpoint::Stdio)) {
            ErrorStdout::Control
        } else {
            ErrorStdout::Ordinary
        }
    }

    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        let RunArgs {
            image,
            pull,
            env,
            tty,
            no_tty,
            cpu,
            disk,
            disk_fs,
            disk_file,
            in_place,
            control,
            idle,
            gui,
            event_log,
            profile,
            network,
            mounts,
            source,
            command,
        } = self;
        let stdio = matches!(control, Some(Endpoint::Stdio));
        crate::diagnostic::ensure!(!stdio || !tty, "Use a separate control socket with --tty");
        let storage_host_policy =
            StorageHostPolicy::new(disk, disk_fs, disk_file, in_place, event_log, profile)?;
        let network_host_policy = network.host_policy()?;
        let shares_host_policy = mounts.host_policy()?;
        let environment_host_policy = EnvironmentHostPolicy::new(env)?;
        cpu.mode().validate(cpu.memory)?;
        let image_host_policy = match source {
            Some(name) if image => RunImageHostPolicy::Stored(pull.host_policy(&name)?),
            Some(path) => RunImageHostPolicy::Local(storage_host_policy.local_image(path.into())),
            None => RunImageHostPolicy::Empty,
        };
        let streams_host_policy = if idle {
            MainStreamHostPolicy::Idle
        } else if stdio {
            MainStreamHostPolicy::ControlStream
        } else {
            MainStreamHostPolicy::Attached(StdioHostPolicy::auto(tty, no_tty))
        };
        Ok(CommandRequest {
            host_policy: RunHostPolicy {
                image: image_host_policy,
                environment: environment_host_policy,
                streams: streams_host_policy,
                control,
                gui,
                acceleration: cpu.acceleration_host_policy(),
                memory: cpu.memory,
                storage: storage_host_policy,
                shares: shares_host_policy,
                network: network_host_policy,
            },
            input: RunInput {
                command,
                guest_kvm: cpu.guest_kvm,
                minimal_devices: cpu.minimal_devices,
            },
        })
    }

    fn execute(
        _execution: ExecutionPermit,
        host_policy: RunHostPolicy,
        input: RunInput,
    ) -> CliResult<ExitCode> {
        // Claim both protocol descriptors before starting helpers, pulling
        // images or issuing diagnostics (even when stderr aliases stdout).
        let control = match host_policy.control {
            Some(Endpoint::Stdio) => Some(crate::control::Config::Stdio {
                output: crate::cli::output::reserve_stdout()?,
                input: crate::cli::output::reserve_stdin()?,
            }),
            Some(endpoint) => Some(crate::control::Config::Socket(endpoint)),
            None => None,
        };
        let storage = process::prepare_storage(host_policy.storage)?;
        let env = environment::resolve(host_policy.environment, environment::GuestEnv::default())?;
        let executable = process::current_executable()?;
        let cpu = process::Cpu::prepare(
            &executable,
            cpu_mode(host_policy.acceleration, input.guest_kvm),
            host_policy.memory,
        )?;
        let mounts = mount::prepare(host_policy.shares)?;
        let (idle, tty, stdin) = match host_policy.streams {
            MainStreamHostPolicy::Attached(stdio_host_policy) => (
                false,
                streams::tty(&stdio_host_policy)?,
                stdio_host_policy.stdin(),
            ),
            MainStreamHostPolicy::ControlStream => (false, false, false),
            MainStreamHostPolicy::Idle => (true, false, false),
        };
        let image = match host_policy.image {
            RunImageHostPolicy::Local(file_host_policy) => {
                process::RunImage::Local(file_host_policy)
            }
            RunImageHostPolicy::Stored(image_host_policy) => {
                let (_, file) = registry::resolve(image_host_policy, &executable)?;
                process::RunImage::Stored(file)
            }
            RunImageHostPolicy::Empty => process::RunImage::Empty,
        };
        process::run_worker(
            &executable,
            image,
            &input.command,
            process::RunOptions {
                env,
                mounts,
                tty,
                idle,
                stdin,
                control,
                cpu,
                minimal_devices: input.minimal_devices,
                storage,
                gui: host_policy.gui,
                network_host_policy: host_policy.network,
            },
        )
        .map(ExitCode::from)
        .map_err(CliError::Host)
    }
}

pub(super) fn worker(args: WorkerArgs) -> CliResult<u8> {
    let command = (!args.command.is_empty()).then_some(args.command);
    run_image(
        process::receive_worker_files(
            args.cpu.memory,
            args.gui,
            args.event_log,
            args.profile,
            args.mounts,
            args.control,
            args.control_stdio,
            args.cpu.mode(),
            args.cpu.minimal_devices,
        )?,
        command,
    )
    .map_err(CliError::Machine)
}

#[cfg(test)]
mod tests {
    use crate::host::disk::DiskFs;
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
    fn selection_does_not_promote_command_arguments_to_host_access() -> anyhow::Result<()> {
        let run = parse(&[
            "./missing.tar",
            "--",
            "other-app",
            "--image",
            "--mount-rw",
            "./data=/data",
            "--in-place",
            "--env",
            "TOKEN",
            "--control",
            "stdio:",
        ])?
        .build_host_policy_and_input()?;
        assert!(matches!(
            run.host_policy.image,
            RunImageHostPolicy::Local(_)
        ));
        assert!(run.host_policy.shares.entries().is_empty());
        assert!(matches!(
            run.host_policy.storage.disk,
            crate::host::policy::storage::DiskHostPolicy::Temporary { .. }
        ));
        assert!(run.host_policy.environment.inherited().next().is_none());
        assert!(run.host_policy.control.is_none());
        assert!(matches!(
            run.host_policy.streams,
            MainStreamHostPolicy::Attached(_)
        ));
        assert_eq!(
            run.input.command.first(),
            Some(&OsString::from("other-app"))
        );
        Ok(())
    }

    #[test]
    fn idle_and_stdio_control_exclude_direct_guest_streams() -> anyhow::Result<()> {
        let idle = parse(&["--control", "1234", "--idle"])?.build_host_policy_and_input()?;
        assert!(matches!(idle.host_policy.image, RunImageHostPolicy::Empty));
        assert!(matches!(
            idle.host_policy.streams,
            MainStreamHostPolicy::Idle
        ));
        let control = parse(&["--control", "stdio:", "app.tar"])?.build_host_policy_and_input()?;
        assert!(matches!(
            control.host_policy.streams,
            MainStreamHostPolicy::ControlStream
        ));
        assert!(
            parse(&["--control", "stdio:", "--tty", "app.tar"])?
                .build_host_policy_and_input()
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn all_destinations_has_two_equivalent_spellings() -> anyhow::Result<()> {
        for args in [
            &["--allow-net-all", "app.tar"][..],
            &["--allow-net", "**", "app.tar"],
        ] {
            let policy = parse(args)?.network.host_policy()?;
            assert_eq!(policy.rules().len(), 1);
            assert_eq!(policy.rules()[0].to_string(), "**");
        }
        let Err(error) = parse(&["--allow-net", "*", "app.tar"]) else {
            panic!("A bare * is not a valid destination");
        };
        assert_eq!(error.kind(), ErrorKind::ValueValidation);
        Ok(())
    }

    #[test]
    fn grants_match_the_protocol_and_destination_in_the_same_rule() -> anyhow::Result<()> {
        use crate::network::Destination;
        use Transport::{Tcp, Udp};

        let policy = parse(&[
            "--allow-tcp",
            "**.example.test:443",
            "--allow-udp",
            "*.example.test:53",
            "--allow-udp",
            "192.0.2.0/24:443",
            "--allow-tcp",
            "198.51.100.7",
            "--allow-net",
            "example.test:80",
            "app.tar",
        ])?
        .network
        .host_policy()?;
        for (name, port, tcp, udp) in [
            ("example.test", 80, true, true),
            ("api.example.test", 443, true, false),
            ("api.example.test", 53, false, true),
            ("v2.api.example.test", 443, true, false),
            ("v2.api.example.test", 53, false, false),
        ] {
            let peer = Destination::Name(name, port);
            assert!(policy.allows_lookup(name));
            assert_eq!(policy.allows(Tcp, peer), tcp, "{peer:?}");
            assert_eq!(policy.allows(Udp, peer), udp, "{peer:?}");
        }
        for (address, tcp, udp) in [
            ("192.0.2.10:443", false, true),
            ("192.0.2.10:53", false, false),
            ("192.0.3.10:443", false, false),
            ("198.51.100.7:53", true, false),
        ] {
            let peer = Destination::Ip(address.parse()?);
            assert_eq!(policy.allows(Tcp, peer), tcp, "{peer:?}");
            assert_eq!(policy.allows(Udp, peer), udp, "{peer:?}");
        }
        Ok(())
    }

    #[test]
    fn protocol_specific_wildcards_grant_only_one_transport() -> anyhow::Result<()> {
        use crate::network::Destination;
        for (option, grant, reject) in [
            ("--allow-tcp", Transport::Tcp, Transport::Udp),
            ("--allow-udp", Transport::Udp, Transport::Tcp),
        ] {
            let policy = parse(&[option, "**", "app.tar"])?.network.host_policy()?;
            for peer in [
                Destination::Name("example.test", 443),
                Destination::Ip("192.0.2.10:53".parse()?),
            ] {
                assert!(policy.allows(grant, peer));
                assert!(!policy.allows(reject, peer));
            }
            assert!(parse(&[option, "*", "app.tar"]).is_err());
            assert!(parse(&[option, "example.com:443/udp", "app.tar"]).is_err());
            assert!(
                Cli::try_parse_from(["kakuji", "cont", "run", option, "**", "ubuntu"]).is_err()
            );
        }
        for unknown in ["--allow-tcp-all", "--allow-udp-all"] {
            assert!(parse(&[unknown, "app.tar"]).is_err());
        }
        Ok(())
    }

    #[test]
    fn disk_size_is_independent_of_memory() -> anyhow::Result<()> {
        assert_eq!(parse(&["app.tar"])?.disk, None);
        assert_eq!(parse(&["app.tar"])?.disk_fs, None);
        assert_eq!(
            parse(&["--disk-fs", "btrfs", "app.tar"])?.disk_fs,
            Some(UpperFs::Disk(DiskFs::Btrfs))
        );
        assert_eq!(
            parse(&["--disk-fs", "tmpfs", "app.tar"])?.disk_fs,
            Some(UpperFs::Tmpfs)
        );
        assert!(parse(&["--disk-fs", "unknown", "app.tar"]).is_err());
        for (flag, value) in [
            ("--disk", "8G"),
            ("--disk-fs", "ext4"),
            ("--disk-file", "work.img"),
        ] {
            assert!(Cli::try_parse_from(["kakuji", "cont", "run", flag, value, "image"]).is_err());
        }
        let args = parse(&["--disk", "64G", "--memory", "1g", "app.tar"])?;
        assert_eq!(args.disk, Some(crate::host::disk::DEFAULT_DISK));
        assert_eq!(args.cpu.memory, Some(1 << 30));
        for (size, bytes) in [
            ("64M", 64 << 20),
            ("65540k", 65540 << 10),
            ("67112960", 67112960),
            ("1t", 1u64 << 40),
        ] {
            assert_eq!(parse_disk(size), Ok(bytes));
        }
        for size in ["0", "63M", "67108865", "1025G", "18446744073709551615T"] {
            assert!(parse_disk(size).is_err(), "{size}");
        }
        Ok(())
    }

    #[test]
    fn in_place_needs_an_explicit_local_source_and_no_other_disk() -> anyhow::Result<()> {
        assert!(parse(&["--in-place", "rootfs"])?.in_place);
        assert!(!parse(&["rootfs"])?.in_place);
        let idle = ["--control", "stdio:", "--idle", "--in-place"];
        assert!(parse(&idle).is_err());
        assert!(parse(&[idle.as_slice(), &["rootfs"]].concat())?.in_place);
        for other in [
            &["--image"][..],
            &["--disk", "1G"],
            &["--disk-fs", "ext4"],
            &["--disk-fs", "tmpfs"],
            &["--disk-file", "delta"],
        ] {
            assert!(parse(&[&["--in-place"], other, &["rootfs"]].concat()).is_err());
        }
        assert!(Cli::try_parse_from(["kakuji", "cont", "run", "--in-place", "image"]).is_err());
        Ok(())
    }

    #[test]
    fn disk_file_preserves_explicit_options() -> anyhow::Result<()> {
        let args = parse(&["--disk-file", "work.img", "--image", "alpine:3"])?;
        assert_eq!(
            args.disk_file.as_deref(),
            Some(std::path::Path::new("work.img"))
        );
        assert_eq!((args.disk, args.disk_fs), (None, None));
        let args = parse(&[
            "--disk-file",
            "work.img",
            "--disk",
            "64G",
            "--disk-fs",
            "ext4",
            "--control",
            "stdio:",
            "--idle",
        ])?;
        assert_eq!(args.source, None);
        assert_eq!(
            (args.disk, args.disk_fs),
            (Some(64 << 30), Some(UpperFs::Disk(DiskFs::Ext4)))
        );
        Ok(())
    }

    #[test]
    fn memory_is_checked_before_starting_the_worker() {
        for (size, bytes) in [
            ("64M", 64 << 20),
            ("64g", 64u64 << 30),
            ("65540K", 65540 << 10),
        ] {
            assert_eq!(parse_memory(size), Ok(bytes));
        }
        for size in [
            "0",
            "65532K",
            "67108865",
            "68719480832",
            "18446744073709551615G",
        ] {
            assert!(parse_memory(size).is_err(), "{size}");
        }
    }

    #[test]
    fn run_defaults_to_one_host_cpu_and_automatic_memory() -> anyhow::Result<()> {
        for argv in [vec!["app.tar"], vec!["--image", "ubuntu"]] {
            let args = parse(&argv)?;
            assert_eq!(args.cpu.host_cpus.get(), 1);
            assert_eq!(args.cpu.memory, None);
            assert_eq!(args.cpu.mode(), process::CpuMode::Software);
            assert!(!args.cpu.minimal_devices);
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
    fn kvm_options_apply_to_the_selected_level_only() -> anyhow::Result<()> {
        let accelerated = parse(&["--host-kvm", "app.tar"])?;
        assert!(accelerated.cpu.host_kvm);
        assert!(!accelerated.cpu.guest_kvm);
        let outer = parse(&[
            "--kvm",
            "outer.tar",
            "--",
            "kakuji",
            "run",
            "--host-kvm",
            "inner.tar",
        ])?;
        assert!(!outer.cpu.host_kvm);
        assert!(outer.cpu.guest_kvm);
        assert_eq!(outer.command, ["kakuji", "run", "--host-kvm", "inner.tar"]);
        assert!(parse(&["--no-host-kvm", "app.tar"]).is_err());
        assert!(parse(&["--host-kvm", "--kvm", "app.tar"]).is_err());
        assert!(parse(&["--profile", "p.jsonl", "--host-kvm", "app.tar"]).is_err());
        for flag in ["--host-kvm", "--kvm", "--host-hvf", "--minimal-devices"] {
            let Err(error) = Cli::try_parse_from(["kakuji", "cont", "run", flag, "ubuntu"]) else {
                panic!("Unexpected {flag} on container run");
            };
            assert_eq!(error.kind(), ErrorKind::UnknownArgument);
        }
        Ok(())
    }

    #[test]
    fn minimal_devices_is_independent_of_cpu_mode() -> anyhow::Result<()> {
        use crate::host::process::CpuMode;
        for (flags, mode) in [
            (&[][..], CpuMode::Software),
            (&["--kvm"], CpuMode::GuestKvm),
            (&["--host-kvm"], CpuMode::HostKvm),
            (&["--host-hvf"], CpuMode::HostHvf),
        ] {
            let guest = parse(&[&["--minimal-devices"][..], flags, &["app.tar"]].concat())?;
            assert_eq!(guest.cpu.mode(), mode);
            assert!(guest.cpu.minimal_devices);
            let worker = Cli::try_parse_from(
                [
                    &["kakuji", process::RUN_WORKER_COMMAND][..],
                    flags,
                    &["--minimal-devices"],
                ]
                .concat(),
            )?;
            let Command::Worker(crate::cli::WorkerCommand::RunWorker(args)) = worker.command else {
                panic!("Expected run worker");
            };
            assert_eq!(args.cpu.mode(), mode);
            assert!(args.cpu.minimal_devices);
        }
        Ok(())
    }

    #[test]
    fn host_hvf_selects_one_backend_in_both_launcher_and_worker() -> anyhow::Result<()> {
        let guest = parse(&["--host-hvf", "app.tar", "--", "echo", "--kvm"])?;
        assert_eq!(guest.cpu.mode(), process::CpuMode::HostHvf);
        assert_eq!(guest.command, ["echo", "--kvm"]);
        assert_eq!(
            parse(&["app.tar", "echo", "--host-hvf"])?.cpu.mode(),
            process::CpuMode::Software
        );
        let worker = Cli::try_parse_from(["kakuji", process::RUN_WORKER_COMMAND, "--host-hvf"])?;
        let Command::Worker(crate::cli::WorkerCommand::RunWorker(args)) = worker.command else {
            panic!("Expected run worker");
        };
        assert_eq!(args.cpu.mode(), guest.cpu.mode());
        for conflict in [&["--kvm"][..], &["--host-kvm"], &["--profile", "p.jsonl"]] {
            let Err(error) = parse(&[&["--host-hvf"], conflict, &["app.tar"]].concat()) else {
                panic!("Unexpected --host-hvf with {conflict:?}");
            };
            assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
        }
        Ok(())
    }

    #[test]
    fn retired_process_limit_is_only_a_guest_argument() -> anyhow::Result<()> {
        for command in ["run", process::RUN_WORKER_COMMAND] {
            let Err(error) =
                Cli::try_parse_from(["kakuji", command, "--process-limit", "4", "app.tar"])
            else {
                panic!("Unexpected --process-limit on {command}");
            };
            assert_eq!(error.kind(), ErrorKind::UnknownArgument);
        }
        let args = parse(&["app.tar", "echo", "--process-limit", "4"])?;
        assert_eq!(args.command, ["echo", "--process-limit", "4"]);
        let args = parse(&["--image", "ubuntu", "--", "--process-limit", "4"])?;
        assert_eq!(args.command, ["--process-limit", "4"]);
        Ok(())
    }

    #[test]
    fn host_cpus_is_a_positive_run_option() -> anyhow::Result<()> {
        let cap = parse(&["--host-cpus=100", "app.tar"])?;
        assert_eq!(cap.cpu.host_cpus.get(), 100);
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
    fn host_routes_are_not_worker_arguments() -> anyhow::Result<()> {
        for flag in [
            "--allow-net",
            "--allow-tcp",
            "--allow-udp",
            "--allow-net-all",
            "--port",
            "--mount",
            "--mount-rw",
            "--disk-file",
            "--in-place",
        ] {
            let Err(error) = Cli::try_parse_from(["kakuji", process::RUN_WORKER_COMMAND, flag])
            else {
                panic!("unexpected launcher argument {flag} on worker");
            };
            assert_eq!(error.kind(), ErrorKind::UnknownArgument);
        }
        let cli = Cli::try_parse_from([
            "kakuji",
            process::RUN_WORKER_COMMAND,
            "--",
            "echo",
            "--allow-net-all",
        ])?;
        let Command::Worker(crate::cli::WorkerCommand::RunWorker(args)) = cli.command else {
            panic!("expected a run worker");
        };
        assert_eq!(args.command, ["echo", "--allow-net-all"]);
        Ok(())
    }

    #[test]
    fn worker_parses_host_cpus_before_the_guest_command() -> anyhow::Result<()> {
        let cli = Cli::try_parse_from([
            "kakuji",
            process::RUN_WORKER_COMMAND,
            "--memory",
            "1073741824",
            "--host-cpus",
            "3",
            "--",
            "echo",
            "--host-cpus=1",
        ])?;
        let Command::Worker(crate::cli::WorkerCommand::RunWorker(args)) = cli.command else {
            panic!("Expected a run worker");
        };
        assert_eq!(args.cpu.host_cpus.get(), 3);
        assert_eq!(args.command, ["echo", "--host-cpus=1"]);
        Ok(())
    }

    #[test]
    fn retired_kwemu_option_is_only_a_guest_argument() -> anyhow::Result<()> {
        let choice = parse(&["--use-kwemu", "app.tar"]);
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
    fn idle_needs_control_but_no_main_command_or_image() -> anyhow::Result<()> {
        let args = parse(&["--control", "stdio:", "--idle"])?;
        assert!(args.idle && args.source.is_none() && args.command.is_empty());
        let args = parse(&["--control", "1234", "--idle", "--image", "alpine"])?;
        assert_eq!(args.source, Some("alpine".into()));
        for args in [
            &["--idle"][..],
            &["--control", "stdio:"],
            &["--control", "stdio:", "--idle", "--image"],
            &["--control", "stdio:", "--idle", "app.tar", "--", "sh"],
            &["--control", "1234", "--idle", "--tty"],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
        Ok(())
    }

    #[test]
    fn image_is_an_explicit_source_mode() -> anyhow::Result<()> {
        let registry_image = "mcr.microsoft.com/devcontainers/base:trixie";
        for name in [
            "ubuntu",
            "ubuntu:latest",
            "./ubuntu:latest",
            "images/app",
            registry_image,
        ] {
            let args = parse(&[name, "--tty"])?;
            assert!(!args.image);
            assert_eq!(args.source, Some(name.into()));
            assert!(args.tty);
        }
        let args = parse(&["--image", registry_image, "bash", "-l"])?;
        assert!(args.image);
        assert_eq!(args.source, Some(registry_image.into()));
        assert_eq!(args.command, ["bash", "-l"]);
        let args = parse(&["--image", "--memory", "4G", "ubuntu", "ls", "-la"])?;
        assert!(args.image);
        assert_eq!(args.source, Some("ubuntu".into()));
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
