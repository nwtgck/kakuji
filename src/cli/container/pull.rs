use std::io::{self, Write};

use clap::Args;

use crate::host::process;
use crate::image::registry::{ImageReference, ImageStore};

use super::Platform;

#[derive(Args)]
pub(super) struct PullArgs {
    /// Image name with an optional tag or digest.
    #[arg(value_name = "IMAGE")]
    image: ImageReference,
    /// Select the platform when the registry offers multiple variants.
    #[arg(long, value_enum, default_value = "linux/arm64")]
    platform: Platform,
    /// Suppress verbose output.
    #[arg(short, long)]
    quiet: bool,
}

pub(super) fn pull(args: PullArgs) -> anyhow::Result<u8> {
    let Platform::LinuxArm64 = args.platform;
    let executable = process::current_executable()?;
    let store = ImageStore::open()?;
    let (mut stderr, mut sink) = (io::stderr(), io::sink());
    let progress: &mut dyn Write = if args.quiet { &mut sink } else { &mut stderr };
    let digest = store.pull(&executable, &args.image, progress)?;
    if !args.quiet {
        println!("Digest: {digest}");
    }
    println!("{}", args.image);
    Ok(0)
}
