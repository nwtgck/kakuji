use std::path::PathBuf;

use anyhow::Context as _;
use clap::Args;

use crate::host::process;

#[derive(Args)]
pub(super) struct PrepareArgs {
    /// Path to a local Docker image tar. Omit or use '-' to read standard input.
    #[arg(value_name = "IMAGE_TAR")]
    image: Option<PathBuf>,
    /// Write to this file. The default is standard output.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
}

pub(super) fn prepare(args: PrepareArgs) -> anyhow::Result<u8> {
    let executable = std::env::current_exe().context("Locating the Kakuji executable")?;
    let image = args.image.as_deref().filter(|path| path.as_os_str() != "-");
    process::prepare_worker(&executable, image, args.output.as_deref())
}

pub(super) fn worker() -> anyhow::Result<u8> {
    let [image, spool] = process::receive_prepare_files()?;
    crate::image::prepare(image, spool, std::io::stdout().lock())
        .context("Preparing the local Docker image")?;
    Ok(0)
}
