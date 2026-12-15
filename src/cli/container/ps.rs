use std::io::{self, Write as _};

use clap::Args;

use super::sessions;
use crate::cli::CliResult;

#[derive(Args)]
pub(super) struct PsArgs {
    /// Only show container IDs.
    #[arg(short, long)]
    quiet: bool,
    /// Show full container IDs.
    #[arg(long)]
    no_trunc: bool,
}

pub(super) fn ps(args: PsArgs) -> CliResult<u8> {
    let mut output = io::stdout().lock();
    let containers = sessions::list()?;
    if !args.quiet {
        writeln!(output, "CONTAINER ID\tIMAGE\tSTATUS\tNAMES")?;
    }
    for container in containers {
        let id = if args.no_trunc {
            &container.id
        } else {
            &container.id[..12]
        };
        if args.quiet {
            writeln!(output, "{id}")?;
        } else {
            writeln!(
                output,
                "{id}\t{}\tUp\t{}",
                container.image,
                container.name.as_deref().unwrap_or("")
            )?;
        }
    }
    Ok(0)
}
