use std::path::PathBuf;

use anyhow::Context as _;
use clap::Args;

use crate::host::process;

#[derive(Args)]
pub(super) struct PrepareArgs {
    /// Path to a local Docker image tar.
    #[arg(value_name = "IMAGE_TAR")]
    image: PathBuf,
    /// Write to this file. The default is standard output.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
}

pub(super) fn prepare(args: PrepareArgs) -> anyhow::Result<u8> {
    let executable = std::env::current_exe().context("Locating the Kakuji executable")?;
    process::prepare_worker(&executable, &args.image, args.output.as_deref())
}

pub(super) fn worker() -> anyhow::Result<u8> {
    let [image, spool] = process::receive_prepare_files()?;
    crate::image::prepare(image, spool, std::io::stdout().lock())
        .context("Preparing the local Docker image")?;
    Ok(0)
}
