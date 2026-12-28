//! Single-process, local-image commands. No inherited worker handles or host
//! services are exposed to the Linux guest.
use super::policy::{
    CliCommand, CommandRequest, ExecutionPermit, RunInput,
    commands::{PrepareHostPolicy, PrepareSourceHostPolicy, RunHostPolicy},
};
use super::resources::{CpuArgs, parse_disk};
use super::{CliError, CliResult};
use crate::host::{
    disk, environment, files, memory,
    policy::EnvironmentHostPolicy,
    policy::{
        ArchiveReadHostPolicy, ArchiveWriteHostPolicy, FileCreateHostPolicy, FileReadHostPolicy,
    },
    volume::UpperFs,
};
use crate::image::{self, compression};
use crate::machine;
use clap::Args;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Seek as _};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Args)]
pub(super) struct RunArgs {
    /// Set a guest variable, or inherit it from the host by name. Repeatable.
    #[arg(short = 'e', long, value_name = "NAME[=VALUE]")]
    env: Vec<OsString>,
    /// Keep guest streams separate (always enabled on Windows).
    #[arg(long)]
    no_tty: bool,
    #[command(flatten)]
    cpu: CpuArgs,
    /// Set the temporary disk size. Defaults to 256 MiB and may use real disk space.
    #[arg(long, value_name = "SIZE", value_parser = parse_disk)]
    disk: Option<u64>,
    /// Choose the filesystem for guest changes. With tmpfs, --disk caps usage of guest RAM (default: half of RAM).
    #[arg(long, value_name = "TYPE", value_enum, default_value = "ext4")]
    disk_fs: UpperFs,
    /// Write guest events as JSON Lines to a new file.
    #[arg(long, value_name = "PATH")]
    event_log: Option<PathBuf>,
    /// Write guest timing and syscall statistics to a new JSON Lines file.
    #[arg(long, value_name = "PATH")]
    profile: Option<PathBuf>,
    /// Local linux/arm64 Docker tar (plain, gzip or zstd), prepared image, or raw ext4 or Btrfs filesystem.
    source: PathBuf,
    /// Replace the image's Cmd.
    #[arg(trailing_var_arg = true, value_name = "COMMAND", num_args = 1..)]
    pub(super) command: Vec<OsString>,
}

#[derive(Args)]
pub(super) struct PrepareArgs {
    /// Local Docker tar. Omit or use '-' for stdin.
    source: Option<PathBuf>,
    /// Create a new file. The default is standard output.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
}

pub(super) fn local_image(file: File) -> CliResult<File> {
    if !compression::compressed(&file)? {
        return Ok(file);
    }
    let archive = tempfile::tempfile()?;
    compression::unpack(file, archive.try_clone()?)?;
    Ok(archive)
}

impl CliCommand for RunArgs {
    const NAME: &'static str = "run";
    type HostPolicy = RunHostPolicy;
    type Input = RunInput;
    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        let RunArgs {
            env,
            no_tty: _,
            cpu,
            disk,
            disk_fs,
            event_log,
            profile,
            source,
            command,
        } = self;
        let CpuArgs {
            memory,
            guest_kvm,
            host_kvm,
            host_hvf,
            host_cpus: _,
            minimal_devices,
        } = cpu;
        crate::diagnostic::ensure!(!host_kvm, "--host-kvm requires a Linux arm64 host");
        crate::diagnostic::ensure!(
            !host_hvf,
            "--host-hvf requires Apple silicon and macOS 15 or later"
        );
        if let (Some(events), Some(profile)) = (&event_log, &profile) {
            crate::diagnostic::ensure!(
                events != profile,
                "Use separate paths for --event-log and --profile"
            );
        }
        let host_policy = RunHostPolicy {
            environment: EnvironmentHostPolicy::new(env)?,
            memory,
            disk,
            disk_fs,
            event_log: event_log.map(FileCreateHostPolicy::new),
            profile: profile.map(FileCreateHostPolicy::new),
            source: FileReadHostPolicy::new(source),
        };
        let input = RunInput {
            command,
            guest_kvm,
            minimal_devices,
        };
        Ok(CommandRequest { host_policy, input })
    }

    fn execute(
        _execution: ExecutionPermit,
        host_policy: RunHostPolicy,
        input: RunInput,
    ) -> CliResult<ExitCode> {
        let env = environment::resolve(host_policy.environment, environment::GuestEnv::default())?;
        let file = files::open(&host_policy.source)?;
        let (file, raw) = match disk::probe(&file)? {
            Some(fs) => (file, Some(fs)),
            None => (local_image(file)?, None),
        };
        let command = (!input.command.is_empty()).then_some(input.command);
        let files = machine::LocalFiles {
            image: crate::host::volume::ImageSource::Local {
                file: Some(file),
                idle: false,
            },
            env,
            memory: host_policy
                .memory
                .unwrap_or_else(memory::default_guest_memory),
            guest_kvm: input.guest_kvm,
            minimal_devices: input.minimal_devices,
            spool: tempfile::tempfile()?,
            disks: crate::host::volume::Disks {
                raw,
                upper: host_policy.disk_fs,
                tmpfs_size: host_policy
                    .disk
                    .filter(|_| host_policy.disk_fs == UpperFs::Tmpfs),
                mode: crate::host::volume::DiskMode::Temporary,
            },
            writable_disk: host_policy.disk_fs.temporary(host_policy.disk)?,
            event_log: host_policy.event_log.map(files::create).transpose()?,
            profile: host_policy.profile.map(files::create).transpose()?,
        };
        machine::run_image(files, command)
            .map(ExitCode::from)
            .map_err(CliError::Machine)
    }
}
impl CliCommand for PrepareArgs {
    const NAME: &'static str = "prepare";
    type HostPolicy = PrepareHostPolicy;
    type Input = ();
    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        let PrepareArgs { source, output } = self;
        let host_policy = PrepareHostPolicy::new(PrepareSourceHostPolicy::local(source), output)?;
        Ok(CommandRequest {
            host_policy,
            input: (),
        })
    }

    fn execute(
        _execution: ExecutionPermit,
        host_policy: PrepareHostPolicy,
        (): (),
    ) -> CliResult<ExitCode> {
        let input = match host_policy.input {
            PrepareSourceHostPolicy::Archive(ArchiveReadHostPolicy::File(file_host_policy)) => {
                files::open(&file_host_policy)?
            }
            PrepareSourceHostPolicy::Archive(ArchiveReadHostPolicy::Stdin) => {
                let mut file = tempfile::tempfile()?;
                image::copy_archive(io::stdin().lock(), &mut file)?;
                file.rewind()?;
                file
            }
        };
        let archive = local_image(input)?;
        let spool = tempfile::tempfile()?;
        match host_policy.output {
            ArchiveWriteHostPolicy::CreateNew(file_host_policy) => {
                files::stage(file_host_policy, |output| {
                    image::prepare(archive, spool, output)
                })?;
            }
            ArchiveWriteHostPolicy::Stdout => {
                let output = super::output::reserve_stdout()?;
                image::prepare(archive, spool, output)?;
            }
        }
        Ok(ExitCode::SUCCESS)
    }
}
