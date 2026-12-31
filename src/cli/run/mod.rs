mod input;
mod links;
use super::policy::{
    CliCommand, CommandRequest, ErrorStdout, ExecutionPermit,
    commands::{MainStreamHostPolicy, RunHostPolicy, RunImageHostPolicy},
};
use super::shared::resources::{CpuArgs, parse_disk};
use super::shared::{endpoint, named_image::PullPolicy};
use super::{CliError, CliResult};
use crate::control::Endpoint;
use crate::host::gui::display::{DisplayDensity, DisplayOptions, DisplaySize};
use crate::host::gui::{self, GuiAddress};
use crate::host::volume::UpperFs;
use crate::host::{
    environment, mount,
    policy::{
        AccelerationHostPolicy, EnvironmentHostPolicy, FileReadHostPolicy, GuiListenerHostPolicy,
        HvfHostPolicy, NetworkHostPolicy, StdioHostPolicy, storage::StorageHostPolicy,
    },
    process,
};
use crate::image::registry;
use crate::machine::run_image;
use crate::network::{Forward, NetworkRule, Transport};
use clap::Args;
use input::RunInput;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

impl CpuArgs {
    fn acceleration_host_policy(&self, profiling: bool) -> AccelerationHostPolicy {
        // Clap rejects conflicting flags on both the launcher and worker.
        if self.use_host_hvf {
            AccelerationHostPolicy::Hvf(HvfHostPolicy::Required)
        } else if self.use_host_kvm {
            AccelerationHostPolicy::Kvm
        } else if cfg!(host_hvf)
            && !self.disable_host_hvf
            && !self.provide_guest_kvm
            && !profiling
            && self
                .guest_memory_bytes
                .is_none_or(process::hvf_memory_aligned)
        {
            AccelerationHostPolicy::Hvf(HvfHostPolicy::IfAvailable)
        } else {
            AccelerationHostPolicy::None
        }
    }

    fn mode(&self, profiling: bool) -> process::CpuMode {
        cpu_mode(
            self.acceleration_host_policy(profiling),
            self.provide_guest_kvm,
        )
    }
}

fn cpu_mode(host_policy: AccelerationHostPolicy, guest_kvm: bool) -> process::CpuMode {
    match host_policy {
        AccelerationHostPolicy::Hvf(preference) => process::CpuMode::HostHvf(preference),
        AccelerationHostPolicy::Kvm => process::CpuMode::HostKvm,
        AccelerationHostPolicy::None if guest_kvm => process::CpuMode::GuestKvm,
        AccelerationHostPolicy::None => process::CpuMode::Software,
    }
}

#[derive(Args)]
#[group(id = "direct_network")]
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
    after_help = links::RUN_HELP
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
    /// Accept guest commands at a Unix path, Linux @NAME, loopback PORT or IP:PORT, stdio:, http://IP:PORT or http+unix:PATH.
    /// Anyone who can connect can run commands and access shared files.
    #[arg(long = "control", value_name = "ENDPOINT", value_parser = endpoint::control())]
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
    /// Serve the guest GUI over VNC. No encryption. Authentication is off by default. Conflicts with --gui and --rdp.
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
        conflicts_with_all = ["gui_bind_address", "rdp_bind_address"]
    )]
    vnc_password_file_path: Option<PathBuf>,
    /// Serve the guest GUI over RDP with TLS. Anyone who can connect can control the guest. Conflicts with --gui and --vnc.
    #[arg(
        long = "rdp",
        value_name = "PORT_OR_ADDRESS",
        group = "display_endpoint"
    )]
    rdp_bind_address: Option<GuiAddress>,
    /// Set a fixed resolution in pixels for --gui, --vnc or --rdp. Uses 1x density unless --display-density is set.
    #[arg(
        long = "display-size",
        value_name = "WIDTHxHEIGHT",
        requires = "display_endpoint"
    )]
    display_size: Option<DisplaySize>,
    /// Set the display density for --gui, --vnc or --rdp (1 to 4). Use 2 for HiDPI.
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
    link_args: links::LinkArgs,
    #[command(flatten)]
    mount_args: super::shared::mount::MountArgs,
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
        if matches!(self.control_endpoint, Some(Endpoint::Stdio)) || self.link_args.uses_stdio() {
            ErrorStdout::Protocol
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
            rdp_bind_address,
            display_size,
            display_density,
            event_log_path,
            profile_path,
            network_args,
            link_args,
            mount_args,
            image_source,
            guest_argv,
        } = self;
        let stdio = matches!(control_endpoint, Some(Endpoint::Stdio));
        crate::diagnostic::ensure!(
            !stdio || !force_tty,
            "Use a separate control socket with --tty"
        );
        let link_stdio = link_args.uses_stdio();
        crate::diagnostic::ensure!(
            !link_stdio || (!stdio && !force_tty),
            "A stdio: network link cannot share standard streams with --control stdio: or --tty"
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
        let (links_host_policy, link_options) =
            link_args.build_host_policy_and_input(&network_host_policy)?;
        let gui_host_policy = gui_bind_address
            .map(|address| GuiListenerHostPolicy::Http(address.bind_address()))
            .or(vnc_bind_address.map(|address| GuiListenerHostPolicy::Vnc {
                address: address.bind_address(),
                password_file: vnc_password_file_path.map(FileReadHostPolicy::new),
            }))
            .or(rdp_bind_address.map(|address| GuiListenerHostPolicy::Rdp(address.bind_address())));
        let shares_host_policy = mount_args.host_policy()?;
        let environment_host_policy = EnvironmentHostPolicy::new(guest_env_specs)?;
        let acceleration = cpu_args.acceleration_host_policy(storage_host_policy.profile.is_some());
        cpu_mode(acceleration, cpu_args.provide_guest_kvm).validate(cpu_args.guest_memory_bytes)?;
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
        } else if link_stdio {
            MainStreamHostPolicy::NetworkStream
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
                acceleration,
                memory: cpu_args.guest_memory_bytes,
                storage: storage_host_policy,
                shares: shares_host_policy,
                network: network_host_policy,
                links: links_host_policy,
            },
            input: RunInput {
                command: guest_argv,
                display: DisplayOptions::new(display_size, display_density),
                guest_kvm: cpu_args.provide_guest_kvm,
                minimal_devices: cpu_args.use_minimal_devices,
                links: link_options,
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
        let links = host_policy
            .links
            .map(|links_host_policy| {
                let stdio = if links_host_policy.uses_stdio() {
                    let output = crate::cli::output::reserve_stdout()?;
                    let input = crate::cli::output::reserve_stdin()?;
                    Some((input, output))
                } else {
                    None
                };
                let control_stdio = match &control {
                    Some(crate::control::Config::Stdio { input, output }) => Some([input, output]),
                    _ => None,
                };
                crate::host::link::inherited::reserve(links_host_policy, stdio, control_stdio)
                    .map(|reserved| (reserved, input.links))
            })
            .transpose()?;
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
                crate::host::terminal::use_tty(&stdio_host_policy)?,
                stdio_host_policy.stdin,
            ),
            MainStreamHostPolicy::ControlStream | MainStreamHostPolicy::NetworkStream => {
                (false, false, false)
            }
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
                links,
            },
        )
        .map(ExitCode::from)
        .map_err(CliError::Host)
    }
}

pub(super) fn worker(args: WorkerArgs) -> CliResult<ExitCode> {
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
            args.cpu_args.mode(args.profiling_enabled),
            args.cpu_args.use_minimal_devices,
        )?,
        command,
    )
    .map(ExitCode::from)
    .map_err(CliError::Machine)
}

#[cfg(test)]
mod test;
