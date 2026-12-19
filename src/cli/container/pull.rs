use crate::cli::CliResult;
use std::io::{self, Write};

use clap::Args;

use crate::image::registry::ImageReference;

use super::super::named_image;
use super::Platform;

#[derive(Args)]
pub(super) struct PullArgs {
    /// Image name with an optional registry, tag or digest.
    #[arg(value_name = "IMAGE")]
    image: ImageReference,
    /// Select the platform when the registry offers multiple variants.
    #[arg(long, value_enum, default_value = "linux/arm64")]
    platform: Platform,
    /// Suppress verbose output.
    #[arg(short, long)]
    quiet: bool,
}

pub(super) fn pull(args: PullArgs) -> CliResult<u8> {
    let Platform::LinuxArm64 = args.platform;
    let (mut stderr, mut sink) = (io::stderr(), io::sink());
    let progress: &mut dyn Write = if args.quiet { &mut sink } else { &mut stderr };
    let digest = named_image::pull(&args.image, progress)?;
    if !args.quiet {
        println!("Digest: {digest}");
    }
    println!("{}", args.image);
    Ok(0)
}
