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
use crate::host::gui::display::{DisplayDensity, DisplayOptions, DisplaySize};
use crate::host::gui::{self, GuiAddress};
use crate::host::volume::UpperFs;
use crate::host::{
    environment, mount,
    policy::{
        AccelerationHostPolicy, EnvironmentHostPolicy, FileReadHostPolicy, GuiListenerHostPolicy,
        NetworkHostPolicy, StdioHostPolicy, storage::StorageHostPolicy,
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
        if self.use_host_hvf {
            AccelerationHostPolicy::Hvf
        } else if self.use_host_kvm {
            AccelerationHostPolicy::Kvm
        } else {
            AccelerationHostPolicy::None
        }
    }

    fn mode(&self) -> process::CpuMode {
        cpu_mode(self.acceleration_host_policy(), self.provide_guest_kvm)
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
    #[arg(long = "allow-net", value_name = "DESTINATION")]
    allowed_network_rules: Vec<NetworkRule>,
    /// Allow only TCP for this rule. Same destinations as --allow-net.
    #[arg(long = "allow-tcp", value_name = "DESTINATION")]
    allowed_tcp_rules: Vec<NetworkRule>,
    /// Allow only UDP for this rule. Same destinations as --allow-net.
    #[arg(long = "allow-udp", value_name = "DESTINATION")]
    allowed_udp_rules: Vec<NetworkRule>,
    /// Allow outbound TCP and UDP to all destinations. Equivalent to --allow-net '**'. Patch releases may add more protocols.
    #[arg(long = "allow-net-all")]
    allow_all_outbound: bool,
    /// Forward a TCP or UDP port between host and guest.
    #[arg(long = "port", value_name = "SOURCE=DESTINATION[/PROTOCOL]")]
    port_forwards: Vec<Forward>,
}

impl NetworkArgs {
    fn host_policy(self) -> CliResult<NetworkHostPolicy> {
        let NetworkArgs {
            allowed_network_rules: mut rules,
            allowed_tcp_rules,
            allowed_udp_rules,
            allow_all_outbound,
            port_forwards,
        } = self;
        for (transport, destinations) in [
            (Transport::Tcp, allowed_tcp_rules),
            (Transport::Udp, allowed_udp_rules),
        ] {
            rules.extend(
                destinations
                    .into_iter()
                    .map(|rule| rule.for_transport(transport)),
            );
        }
        if allow_all_outbound {
            rules.push(NetworkRule::ALL);
        }
        Ok(NetworkHostPolicy::new(rules, port_forwards)?)
    }
}

#[derive(Args)]
#[command(
    after_help = "With --control stdio: the controller owns stdin and stdout. A main command uses stream 0 without a terminal. With --idle there is no stream 0."
)]
pub(super) struct RunArgs {
    /// Interpret SOURCE as an image name. The registry defaults to Docker Hub. Reuse images from pull and container pull.
    #[arg(long = "image", requires = "image_source")]
    use_named_image: bool,
    /// Control when to pull a named image. Requires --image.
    #[arg(
        long = "pull",
        value_name = "PULL",
        value_enum,
        requires = "use_named_image",
        default_value = "missing"
    )]
    pull_policy: PullPolicy,
    // Keep --env-file specific to container run. File syntax and expansion
    // rules vary across tools, so run needs a deliberate choice of format.
    /// Set a guest variable, or inherit it from the host by name. Repeatable.
    #[arg(short = 'e', long = "env", value_name = "NAME[=VALUE]")]
    guest_env_specs: Vec<OsString>,
    /// Force a guest pseudoterminal.
    #[arg(long = "tty", conflicts_with = "disable_tty")]
    force_tty: bool,
    /// Keep guest streams separate even when all three use the same terminal.
    #[arg(long = "no-tty")]
    disable_tty: bool,
    #[command(flatten)]
    cpu_args: CpuArgs,
    /// Set the disk size for guest changes (64 MiB to 1 TiB in bytes, K, M, G, or T). New disks default to 64 GiB.
    #[arg(long = "disk", value_name = "SIZE", value_parser = parse_disk)]
    guest_disk_bytes: Option<u64>,
    /// Choose the filesystem for guest changes. New disks default to ext4. With tmpfs, --disk caps usage of guest RAM (default: half of RAM).
    #[arg(long = "disk-fs", value_name = "TYPE", value_enum)]
    writable_layer_fs: Option<UpperFs>,
    /// Keep guest changes in a raw disk file. Create it if absent or reuse it as is.
    #[arg(long = "disk-file", value_name = "PATH")]
    disk_file_path: Option<PathBuf>,
    /// Write directly to an existing raw ext4 or Btrfs SOURCE. This modifies the original file.
    #[arg(long = "in-place", requires = "image_source", conflicts_with_all = ["use_named_image", "guest_disk_bytes", "writable_layer_fs", "disk_file_path"])]
    write_image_in_place: bool,
    /// Accept guest commands at a Unix path, loopback PORT or IP:PORT, stdio:, http://IP:PORT or http+unix:PATH.
    /// Anyone who can connect can run commands and access shared files.
    #[arg(long = "control", value_name = "ENDPOINT")]
    control_endpoint: Option<Endpoint>,
    /// Wait for control requests without a main command. Omit SOURCE for an empty guest.
    #[arg(long = "idle", requires = "control_endpoint", conflicts_with_all = ["guest_argv", "force_tty"])]
    start_idle: bool,
    /// Serve the guest GUI over HTTP. Anyone who can connect can control it.
    #[arg(
        long = "gui",
        value_name = "PORT_OR_ADDRESS",
        group = "display_endpoint"
    )]
    gui_bind_address: Option<GuiAddress>,
    /// Serve the guest GUI over VNC. No encryption. Authentication is off by default. Conflicts with --gui.
    #[arg(
        long = "vnc",
        value_name = "PORT_OR_ADDRESS",
        group = "display_endpoint"
    )]
    vnc_bind_address: Option<GuiAddress>,
    /// Read one plaintext password (1-8 bytes) at startup. Requires --vnc.
    /// Supports Bash and Zsh process substitution, e.g. <(echo 'demo').
    #[arg(
        long = "vnc-password-file",
        value_name = "PATH",
        requires = "vnc_bind_address",
        conflicts_with = "gui_bind_address"
    )]
    vnc_password_file_path: Option<PathBuf>,
    /// Set a fixed resolution in pixels for --gui or --vnc. Uses 1x density unless --display-density is set.
    #[arg(
        long = "display-size",
        value_name = "WIDTHxHEIGHT",
        requires = "display_endpoint"
    )]
    display_size: Option<DisplaySize>,
    /// Set the display density for --gui or --vnc (1 to 4). Use 2 for HiDPI.
    #[arg(
        long = "display-density",
        value_name = "FACTOR",
        requires = "display_endpoint"
    )]
    display_density: Option<DisplayDensity>,
    /// Write guest events as JSON Lines to a new file or /dev/stderr.
    #[arg(long = "event-log", value_name = "PATH")]
    event_log_path: Option<PathBuf>,
    /// Write guest timing and syscall statistics to a new JSON Lines file.
    #[arg(long = "profile", id = "profile", value_name = "PATH")]
    profile_path: Option<PathBuf>,
    #[command(flatten)]
    network_args: NetworkArgs,
    #[command(flatten)]
    mount_args: super::mount::MountArgs,
    /// Docker tar (plain, gzip or zstd), prepared image, raw ext4 or Btrfs filesystem, or image name with --image. Required unless --idle is set.
    #[arg(value_name = "SOURCE", required_unless_present = "start_idle")]
    image_source: Option<OsString>,
    /// Replace the image's Cmd. Raw filesystems default to /bin/sh.
    #[arg(trailing_var_arg = true, value_name = "COMMAND", num_args = 1..)]
    pub(super) guest_argv: Vec<OsString>,
}

#[derive(Args)]
pub(super) struct WorkerArgs {
    #[arg(long = "control")]
    control_enabled: bool,
    #[arg(long = "control-stdio", requires = "control_enabled")]
    use_control_stdio: bool,
    #[command(flatten)]
    cpu_args: CpuArgs,
    #[arg(long = "gui")]
    gui_enabled: bool,
    #[arg(long = "event-log")]
    event_log_enabled: bool,
    #[arg(long = "profile", id = "profile")]
    profiling_enabled: bool,
    #[arg(long = "mounts")]
    has_mounts: bool,
    #[arg(value_name = "COMMAND", last = true, num_args = 1..)]
    guest_argv: Vec<OsString>,
}

impl CliCommand for RunArgs {
    const NAME: &'static str = "run";
    type HostPolicy = RunHostPolicy;
    type Input = RunInput;

    fn stdout_on_error(&self) -> ErrorStdout {
        if matches!(self.control_endpoint, Some(Endpoint::Stdio)) {
            ErrorStdout::Control
        } else {
            ErrorStdout::Ordinary
        }
    }

    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        let RunArgs {
            use_named_image,
            pull_policy,
            guest_env_specs,
            force_tty,
            disable_tty,
            cpu_args,
            guest_disk_bytes,
            writable_layer_fs,
            disk_file_path,
            write_image_in_place,
            control_endpoint,
            start_idle,
            gui_bind_address,
            vnc_bind_address,
            vnc_password_file_path,
            display_size,
            display_density,
            event_log_path,
            profile_path,
            network_args,
            mount_args,
            image_source,
            guest_argv,
        } = self;
        let stdio = matches!(control_endpoint, Some(Endpoint::Stdio));
        crate::diagnostic::ensure!(
            !stdio || !force_tty,
            "Use a separate control socket with --tty"
        );
        let storage_host_policy = StorageHostPolicy::new(
            guest_disk_bytes,
            writable_layer_fs,
            disk_file_path,
            write_image_in_place,
            event_log_path,
            profile_path,
        )?;
        let network_host_policy = network_args.host_policy()?;
        let gui_host_policy = gui_bind_address
            .map(|address| GuiListenerHostPolicy::Http(address.bind_address()))
            .or(vnc_bind_address.map(|address| GuiListenerHostPolicy::Vnc {
                address: address.bind_address(),
                password_file: vnc_password_file_path.map(FileReadHostPolicy::new),
            }));
        let shares_host_policy = mount_args.host_policy()?;
        let environment_host_policy = EnvironmentHostPolicy::new(guest_env_specs)?;
        cpu_args.mode().validate(cpu_args.guest_memory_bytes)?;
        let image_host_policy = match image_source {
            Some(name) if use_named_image => {
                RunImageHostPolicy::Stored(pull_policy.host_policy(&name)?)
            }
            Some(path) => RunImageHostPolicy::Local(storage_host_policy.local_image(path.into())),
            None => RunImageHostPolicy::Empty,
        };
        let streams_host_policy = if start_idle {
            MainStreamHostPolicy::Idle
        } else if stdio {
            MainStreamHostPolicy::ControlStream
        } else {
            MainStreamHostPolicy::Attached(StdioHostPolicy::auto(force_tty, disable_tty))
        };
        Ok(CommandRequest {
            host_policy: RunHostPolicy {
                image: image_host_policy,
                environment: environment_host_policy,
                streams: streams_host_policy,
                control: control_endpoint,
                gui: gui_host_policy,
                acceleration: cpu_args.acceleration_host_policy(),
                memory: cpu_args.guest_memory_bytes,
                storage: storage_host_policy,
                shares: shares_host_policy,
                network: network_host_policy,
            },
            input: RunInput {
                command: guest_argv,
                display: DisplayOptions::new(display_size, display_density),
                guest_kvm: cpu_args.provide_guest_kvm,
                minimal_devices: cpu_args.use_minimal_devices,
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
        // Consume a password pipe before any helpers or registry requests.
        // Opening the listener still waits until the input image is validated.
        let gui = host_policy
            .gui
            .map(|gui_host_policy| gui::prepare(gui_host_policy, input.display))
            .transpose()?;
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
                gui,
                network_host_policy: host_policy.network,
            },
        )
        .map(ExitCode::from)
        .map_err(CliError::Host)
    }
}

pub(super) fn worker(args: WorkerArgs) -> CliResult<u8> {
    let command = (!args.guest_argv.is_empty()).then_some(args.guest_argv);
    run_image(
        process::receive_worker_files(
            args.cpu_args.guest_memory_bytes,
            args.gui_enabled,
            args.event_log_enabled,
            args.profiling_enabled,
            args.has_mounts,
            args.control_enabled,
            args.use_control_stdio,
            args.cpu_args.mode(),
            args.cpu_args.use_minimal_devices,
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
            "--vnc",
            "5900",
            "--vnc-password-file",
            "guest-only",
            "--display-size",
            "guest-size",
            "--display-density",
            "guest-density",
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
        assert!(run.host_policy.gui.is_none());
        assert_eq!(run.input.display, DisplayOptions::default());
        assert_eq!(
            run.input.command.last(),
            Some(&OsString::from("guest-density"))
        );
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
    fn vnc_uses_gui_address_syntax() -> anyhow::Result<()> {
        for value in ["0", "5900", "192.0.2.7:5901", "[::1]:5900"] {
            let vnc = parse(&["--vnc", value, "app.tar"])?.build_host_policy_and_input()?;
            let http = parse(&["--gui", value, "app.tar"])?.build_host_policy_and_input()?;
            let Some(GuiListenerHostPolicy::Vnc {
                address: vnc,
                password_file: None,
            }) = vnc.host_policy.gui
            else {
                panic!("Expected a VNC endpoint");
            };
            let Some(GuiListenerHostPolicy::Http(http)) = http.host_policy.gui else {
                panic!("Expected an HTTP endpoint");
            };
            assert_eq!(vnc, http);
        }
        for value in ["65536", "localhost:5900", "vnc://127.0.0.1:5900"] {
            assert!(parse(&["--vnc", value, "app.tar"]).is_err());
        }
        Ok(())
    }

    #[test]
    fn vnc_password_file_requires_vnc_and_only_grants_a_path() -> anyhow::Result<()> {
        for (suffix, expected) in [
            (&["app.tar"][..], ErrorKind::MissingRequiredArgument),
            (&["--gui", "0", "app.tar"], ErrorKind::ArgumentConflict),
        ] {
            let args = [&["--vnc-password-file", "missing"][..], suffix].concat();
            let Err(error) = parse(&args) else {
                panic!("Accepted a VNC password without --vnc");
            };
            assert_eq!(error.kind(), expected);
        }
        let run = parse(&[
            "--vnc-password-file",
            "/dev/fd/63",
            "--vnc",
            "0",
            "app.tar",
            "--",
            "editor",
        ])?
        .build_host_policy_and_input()?;
        let Some(GuiListenerHostPolicy::Vnc {
            password_file: Some(file),
            ..
        }) = run.host_policy.gui
        else {
            panic!("Missing password read grant");
        };
        assert_eq!(file.path(), std::path::Path::new("/dev/fd/63"));
        assert_eq!(run.input.command, [OsString::from("editor")]);
        Ok(())
    }

    #[test]
    fn vnc_and_gui_cannot_share_a_guest() {
        for args in [
            ["--gui", "0", "--vnc", "5900", "app.tar"],
            ["--vnc", "0", "--gui", "8080", "app.tar"],
        ] {
            let Err(error) = parse(&args) else {
                panic!("Unexpected simultaneous GUI endpoints");
            };
            assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
        }
    }

    #[test]
    fn display_settings_require_a_viewer_and_preserve_the_guest_command() -> anyhow::Result<()> {
        for (option, value) in [("--display-size", "1920x1080"), ("--display-density", "2")] {
            let Err(error) = parse(&[option, value, "app.tar"]) else {
                panic!("Accepted {option} without a display");
            };
            assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
        }
        for endpoint in ["--gui", "--vnc"] {
            let run = parse(&[
                "--display-density",
                "1.5",
                endpoint,
                "0",
                "--display-size",
                "1920x1080",
                "app.tar",
                "--",
                "editor",
            ])?
            .build_host_policy_and_input()?;
            assert_eq!(run.input.command, [OsString::from("editor")]);
            assert_eq!(
                run.input.display,
                DisplayOptions::new(
                    Some("1920x1080".parse().unwrap()),
                    Some("1.5".parse().unwrap())
                )
            );
        }
        Ok(())
    }

    #[test]
    fn reject_explicit_density_below_one_even_if_it_would_round_up() {
        for endpoint in ["--gui", "--vnc"] {
            for density in ["0.5", "0.9999"] {
                let Err(error) = parse(&[endpoint, "0", "--display-density", density, "app.tar"])
                else {
                    panic!("Accepted display density {density} for {endpoint}");
                };
                assert_eq!(error.kind(), ErrorKind::ValueValidation);
            }
        }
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
            let policy = parse(args)?.network_args.host_policy()?;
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
        .network_args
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
            let policy = parse(&[option, "**", "app.tar"])?
                .network_args
                .host_policy()?;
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
        assert_eq!(parse(&["app.tar"])?.guest_disk_bytes, None);
        assert_eq!(parse(&["app.tar"])?.writable_layer_fs, None);
        assert_eq!(
            parse(&["--disk-fs", "btrfs", "app.tar"])?.writable_layer_fs,
            Some(UpperFs::Disk(DiskFs::Btrfs))
        );
        assert_eq!(
            parse(&["--disk-fs", "tmpfs", "app.tar"])?.writable_layer_fs,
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
        assert_eq!(args.guest_disk_bytes, Some(crate::host::disk::DEFAULT_DISK));
        assert_eq!(args.cpu_args.guest_memory_bytes, Some(1 << 30));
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
        assert!(parse(&["--in-place", "rootfs"])?.write_image_in_place);
        assert!(!parse(&["rootfs"])?.write_image_in_place);
        let idle = ["--control", "stdio:", "--idle", "--in-place"];
        assert!(parse(&idle).is_err());
        assert!(parse(&[idle.as_slice(), &["rootfs"]].concat())?.write_image_in_place);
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
            args.disk_file_path.as_deref(),
            Some(std::path::Path::new("work.img"))
        );
        assert_eq!(
            (args.guest_disk_bytes, args.writable_layer_fs),
            (None, None)
        );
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
        assert_eq!(args.image_source, None);
        assert_eq!(
            (args.guest_disk_bytes, args.writable_layer_fs),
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
            assert_eq!(args.cpu_args.max_host_cpu_count.get(), 1);
            assert_eq!(args.cpu_args.guest_memory_bytes, None);
            assert_eq!(args.cpu_args.mode(), process::CpuMode::Software);
            assert!(!args.cpu_args.use_minimal_devices);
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
        assert!(accelerated.cpu_args.use_host_kvm);
        assert!(!accelerated.cpu_args.provide_guest_kvm);
        let outer = parse(&[
            "--kvm",
            "outer.tar",
            "--",
            "kakuji",
            "run",
            "--host-kvm",
            "inner.tar",
        ])?;
        assert!(!outer.cpu_args.use_host_kvm);
        assert!(outer.cpu_args.provide_guest_kvm);
        assert_eq!(
            outer.guest_argv,
            ["kakuji", "run", "--host-kvm", "inner.tar"]
        );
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
            assert_eq!(guest.cpu_args.mode(), mode);
            assert!(guest.cpu_args.use_minimal_devices);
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
            assert_eq!(args.cpu_args.mode(), mode);
            assert!(args.cpu_args.use_minimal_devices);
        }
        Ok(())
    }

    #[test]
    fn host_hvf_selects_one_backend_in_both_launcher_and_worker() -> anyhow::Result<()> {
        let guest = parse(&["--host-hvf", "app.tar", "--", "echo", "--kvm"])?;
        assert_eq!(guest.cpu_args.mode(), process::CpuMode::HostHvf);
        assert_eq!(guest.guest_argv, ["echo", "--kvm"]);
        assert_eq!(
            parse(&["app.tar", "echo", "--host-hvf"])?.cpu_args.mode(),
            process::CpuMode::Software
        );
        let worker = Cli::try_parse_from(["kakuji", process::RUN_WORKER_COMMAND, "--host-hvf"])?;
        let Command::Worker(crate::cli::WorkerCommand::RunWorker(args)) = worker.command else {
            panic!("Expected run worker");
        };
        assert_eq!(args.cpu_args.mode(), guest.cpu_args.mode());
        for conflict in [&["--kvm"][..], &["--host-kvm"], &["--profile", "p.jsonl"]] {
            let Err(error) = parse(&[&["--host-hvf"], conflict, &["app.tar"]].concat()) else {
                panic!("Unexpected --host-hvf with {conflict:?}");
            };
            assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
        }
        Ok(())
    }

    #[test]
    fn worker_profile_flag_conflicts_with_host_acceleration() -> anyhow::Result<()> {
        let worker = process::RUN_WORKER_COMMAND;
        let cli = Cli::try_parse_from(["kakuji", worker, "--profile"])?;
        let Command::Worker(crate::cli::WorkerCommand::RunWorker(args)) = cli.command else {
            panic!("Expected run worker");
        };
        assert!(args.profiling_enabled);
        for backend in ["--host-kvm", "--host-hvf"] {
            let Err(error) = Cli::try_parse_from(["kakuji", worker, backend, "--profile"]) else {
                panic!("Accepted --profile with {backend}");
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
        assert_eq!(args.guest_argv, ["echo", "--process-limit", "4"]);
        let args = parse(&["--image", "ubuntu", "--", "--process-limit", "4"])?;
        assert_eq!(args.guest_argv, ["--process-limit", "4"]);
        Ok(())
    }

    #[test]
    fn host_cpus_is_a_positive_run_option() -> anyhow::Result<()> {
        let cap = parse(&["--host-cpus=100", "app.tar"])?;
        assert_eq!(cap.cpu_args.max_host_cpu_count.get(), 100);
        let args = parse(&["--host-cpus", "4", "--memory", "1G", "app.tar"])?;
        assert_eq!(args.cpu_args.max_host_cpu_count.get(), 4);
        assert_eq!(args.cpu_args.guest_memory_bytes, Some(1 << 30));
        let args = parse(&[
            "--image",
            "--host-cpus=2",
            "ubuntu",
            "echo",
            "--host-cpus",
            "8",
        ])?;
        assert_eq!(args.cpu_args.max_host_cpu_count.get(), 2);
        assert_eq!(args.guest_argv, ["echo", "--host-cpus", "8"]);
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
        assert_eq!(args.guest_argv, ["echo", "--allow-net-all"]);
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
        assert_eq!(args.cpu_args.max_host_cpu_count.get(), 3);
        assert_eq!(args.guest_argv, ["echo", "--host-cpus=1"]);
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
        assert_eq!(args.guest_argv, ["echo", "--use-kwemu"]);
        Ok(())
    }

    #[test]
    fn idle_needs_control_but_no_main_command_or_image() -> anyhow::Result<()> {
        let args = parse(&["--control", "stdio:", "--idle"])?;
        assert!(args.start_idle && args.image_source.is_none() && args.guest_argv.is_empty());
        let args = parse(&["--control", "1234", "--idle", "--image", "alpine"])?;
        assert_eq!(args.image_source, Some("alpine".into()));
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
            assert!(!args.use_named_image);
            assert_eq!(args.image_source, Some(name.into()));
            assert!(args.force_tty);
        }
        let args = parse(&["--image", registry_image, "bash", "-l"])?;
        assert!(args.use_named_image);
        assert_eq!(args.image_source, Some(registry_image.into()));
        assert_eq!(args.guest_argv, ["bash", "-l"]);
        let args = parse(&["--image", "--memory", "4G", "ubuntu", "ls", "-la"])?;
        assert!(args.use_named_image);
        assert_eq!(args.image_source, Some("ubuntu".into()));
        assert_eq!(args.pull_policy, PullPolicy::Missing);
        assert_eq!(args.cpu_args.guest_memory_bytes, Some(4 << 30));
        assert_eq!(args.guest_argv, ["ls", "-la"]);
        Ok(())
    }

    #[test]
    fn named_images_preserve_guest_arguments() -> anyhow::Result<()> {
        let args = parse(&["--pull", "never", "--image", "ubuntu", "--", "ls", "-la"])?;
        assert_eq!(args.pull_policy, PullPolicy::Never);
        assert_eq!(args.guest_argv, ["ls", "-la"]);
        let args = parse(&[
            "--image",
            "--pull=always",
            "ubuntu",
            "echo",
            "--image",
            "--pull",
            "never",
        ])?;
        assert_eq!(args.pull_policy, PullPolicy::Always);
        assert_eq!(args.guest_argv, ["echo", "--image", "--pull", "never"]);
        let args = parse(&["app.tar", "--", "--image", "--pull=always"])?;
        assert!(!args.use_named_image);
        assert_eq!(args.guest_argv, ["--image", "--pull=always"]);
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
