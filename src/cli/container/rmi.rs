use std::io::{self, Write as _};

use clap::Args;

use crate::cli::CliResult;
use crate::image::registry::ImageStore;

#[derive(Args)]
pub(super) struct RmiArgs {
    /// Local image name, digest reference or unambiguous image ID.
    #[arg(required = true, value_name = "IMAGE")]
    images: Vec<String>,
    /// Allow an image ID to remove all of its references.
    #[arg(short, long)]
    force: bool,
}

pub(super) fn rmi(args: RmiArgs) -> CliResult<u8> {
    let messages = ImageStore::open()?.remove(&args.images, args.force)?;
    let mut stdout = io::stdout().lock();
    for message in messages {
        writeln!(stdout, "{message}")?;
    }
    Ok(0)
}
