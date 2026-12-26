//! Single-process, local-image commands. No inherited worker handles or host
//! services are exposed to the Linux guest.
use super::resources::{CpuArgs, parse_disk};
use super::{CliError, CliResult};
use crate::host::{disk, environment::GuestEnv, memory, volume::UpperFs};
use crate::image::{self, compression};
use crate::machine;
use clap::Args;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Seek as _};
use std::path::{Path, PathBuf};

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

fn local_image(file: File) -> CliResult<File> {
    if !compression::compressed(&file)? {
        return Ok(file);
    }
    let archive = tempfile::tempfile()?;
    compression::unpack(file, archive.try_clone()?)?;
    Ok(archive)
}

pub(super) fn run(args: RunArgs) -> CliResult<u8> {
    crate::diagnostic::ensure!(!args.cpu.host_kvm, "--host-kvm requires a Linux arm64 host");
    crate::diagnostic::ensure!(
        !args.cpu.host_hvf,
        "--host-hvf requires Apple silicon and macOS 15 or later"
    );
    let env = GuestEnv::default().arguments(args.env)?;
    let file = File::open(args.source)?;
    let (file, raw) = match disk::probe(&file)? {
        Some(fs) => (file, Some(fs)),
        None => (local_image(file)?, None),
    };
    let command = (!args.command.is_empty()).then_some(args.command);
    let files = machine::LocalFiles {
        image: crate::host::volume::ImageSource::Local {
            file: Some(file),
            idle: false,
        },
        env,
        memory: args.cpu.memory.unwrap_or_else(memory::default_guest_memory),
        guest_kvm: args.cpu.guest_kvm,
        minimal_devices: args.cpu.minimal_devices,
        spool: tempfile::tempfile()?,
        disks: crate::host::volume::Disks {
            raw,
            upper: args.disk_fs,
            tmpfs_size: args.disk.filter(|_| args.disk_fs == UpperFs::Tmpfs),
            mode: crate::host::volume::DiskMode::Temporary,
        },
        writable_disk: args.disk_fs.temporary(args.disk)?,
        event_log: args.event_log.map(File::create_new).transpose()?,
        profile: args.profile.map(File::create_new).transpose()?,
    };
    machine::run_image(files, command).map_err(CliError::Machine)
}

pub(super) fn prepare(args: PrepareArgs) -> CliResult<u8> {
    let input = match args.source {
        Some(path) if path != Path::new("-") => File::open(path)?,
        _ => {
            let mut file = tempfile::tempfile()?;
            image::copy_archive(io::stdin().lock(), &mut file)?;
            file.rewind()?;
            file
        }
    };
    let archive = local_image(input)?;
    let spool = tempfile::tempfile()?;
    if let Some(path) = args.output {
        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        image::prepare(archive, spool, temp.as_file_mut())?;
        temp.persist_noclobber(path).map_err(|e| e.error)?;
    } else {
        let output = super::output::reserve_stdout()?;
        image::prepare(archive, spool, output)?;
    }
    Ok(0)
}
