use std::fs::File;
use std::io::{self, IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

use clap::Args;

use super::Platform;
use crate::cli::CliResult;
use crate::diagnostic::ensure;
use crate::host::process;
use crate::image::registry::ImageStore;

#[derive(Args)]
pub(super) struct LoadArgs {
    /// Read the Docker tar (plain, gzip or zstd) from FILE instead of standard input.
    #[arg(short, long, value_name = "FILE")]
    input: Option<PathBuf>,
    /// Suppress progress output.
    #[arg(short, long)]
    quiet: bool,
    /// Select the platform to load.
    #[arg(long, value_enum, default_value = "linux/arm64")]
    platform: Platform,
}

pub(super) fn load(args: LoadArgs) -> CliResult<u8> {
    let Platform::LinuxArm64 = args.platform;
    let executable = process::current_executable()?;
    let store = ImageStore::open()?;
    let (mut stderr, mut sink) = (io::stderr(), io::sink());
    let progress: &mut dyn io::Write = if args.quiet { &mut sink } else { &mut stderr };
    let tags = if let Some(path) = args.input.filter(|p| p != Path::new("-")) {
        store.load(&executable, File::open(path)?, progress)?
    } else {
        let stdin = io::stdin().lock();
        ensure!(
            !stdin.is_terminal(),
            "Use -i FILE or pipe a Docker image archive to standard input"
        );
        store.load(&executable, stdin, progress)?
    };
    let mut stdout = io::stdout().lock();
    for tag in tags {
        writeln!(stdout, "Loaded image: {tag}")?;
    }
    Ok(0)
}
