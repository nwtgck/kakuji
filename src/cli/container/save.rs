use std::io::{self, IsTerminal as _};
use std::path::{Path, PathBuf};

use super::Platform;
use crate::cli::{CliResult, output};
use crate::diagnostic::ensure;
use crate::image::registry::{ImageStore, Selection};
use clap::Args;

#[derive(Args)]
pub(super) struct SaveArgs {
    /// Local image name. Omit the tag to save all local tags in the repository.
    #[arg(required = true, value_name = "IMAGE")]
    images: Vec<Selection>,
    /// Write the tar to FILE instead of standard output.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Select the platform to save.
    #[arg(long, value_enum, default_value = "linux/arm64")]
    platform: Platform,
}

pub(super) fn save(args: SaveArgs) -> CliResult<u8> {
    let Platform::LinuxArm64 = args.platform;
    if let Some(path) = args.output.filter(|p| p != Path::new("-")) {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut staged = tempfile::NamedTempFile::new_in(parent)?;
        ImageStore::open()?.save(&args.images, staged.as_file_mut())?;
        staged.persist(path).map_err(|e| e.error)?;
    } else {
        ensure!(
            !io::stdout().is_terminal(),
            "Use -o FILE or redirect standard output to save an image archive"
        );
        let output = output::reserve_stdout()?;
        ImageStore::open()?.save(&args.images, output)?;
    }
    Ok(0)
}
