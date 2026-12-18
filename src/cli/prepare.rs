use crate::cli::{CliError, CliResult};
use std::io::{self, IsTerminal as _};
use std::path::PathBuf;

use anyhow::Context as _;
use clap::Args;

use super::named_image::PullPolicy;
use crate::host::process::{self, PrepareOutput, PrepareSource};

#[derive(Args)]
pub(super) struct PrepareArgs {
    /// Interpret SOURCE as an image name. The registry defaults to Docker Hub.
    #[arg(long, requires = "source")]
    image: bool,
    /// Control when to pull a named image. Requires --image.
    #[arg(long, value_enum, requires = "image", default_value = "missing")]
    pull: PullPolicy,
    /// Docker tar (plain, gzip or zstd) or an image name with --image. Omit or use '-' to read a tar from stdin.
    #[arg(value_name = "SOURCE")]
    source: Option<PathBuf>,
    /// Write to this file. The default is standard output.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
}

pub(super) fn prepare(args: PrepareArgs) -> CliResult<u8> {
    let output = match args.output {
        Some(path) => PrepareOutput::Path(path),
        None => {
            crate::diagnostic::ensure!(
                !io::stdout().is_terminal(),
                "Use -o FILE or redirect standard output to save the prepared image"
            );
            PrepareOutput::Stream(
                super::output::reserve_stdout()
                    .context("Reserving stdout for the prepared image")
                    .map_err(CliError::Anyhow)?,
            )
        }
    };
    let executable = process::current_executable()?;
    let source = match args.source {
        Some(name) if args.image => {
            PrepareSource::Stored(args.pull.resolve_name(&executable, name.as_os_str())?)
        }
        Some(path) if path.as_os_str() != "-" => PrepareSource::Tar(path),
        _ => PrepareSource::Stdin,
    };
    process::prepare_worker(&executable, source, output).map_err(CliError::Host)
}

#[derive(Args)]
#[group(multiple = false)]
pub(super) struct WorkerArgs {
    #[arg(long)]
    stored: bool,
    #[arg(long)]
    stream: bool,
    #[arg(long)]
    ahead: bool,
    #[arg(long)]
    inflate: bool,
    #[arg(long)]
    unpack: bool,
}

pub(super) fn worker(args: WorkerArgs) -> CliResult<u8> {
    if args.unpack {
        let [image, output] = process::receive_prepare_files()?;
        crate::image::compression::unpack(image, output)
            .context("Reading Docker archive")
            .map_err(CliError::Anyhow)?;
    } else if args.inflate {
        let [image, scratch, reply] = process::receive_prepare_files()?;
        crate::image::inflate(image, scratch, reply)
            .context("Inflating the next layer")
            .map_err(CliError::Anyhow)?;
    } else if args.ahead {
        let [image, spool, channel, scratch, ask] = process::receive_prepare_files()?;
        crate::image::stream_with_ahead(image, spool, channel, Some([scratch, ask]))
            .context("Streaming image metadata")
            .map_err(CliError::Anyhow)?;
    } else if args.stream {
        let [image, spool, channel] = process::receive_prepare_files()?;
        crate::image::stream_image(image, spool, channel)
            .context("Streaming image metadata")
            .map_err(CliError::Anyhow)?;
    } else if args.stored {
        let [image, output] = process::receive_prepare_files()?;
        crate::image::copy_prepared(image, output)
            .context("Writing the stored Kakuji image")
            .map_err(CliError::Anyhow)?;
    } else {
        let [image, spool, output] = process::receive_prepare_files()?;
        crate::image::prepare(image, spool, output)
            .context("Preparing the local Docker image")
            .map_err(CliError::Anyhow)?;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::super::{Cli, Command};
    use super::*;

    #[test]
    fn registry_paths_are_local_unless_image_is_set() -> anyhow::Result<()> {
        let source = "mcr.microsoft.com/devcontainers/base:trixie";
        for (argv, named) in [
            (vec!["kakuji", "prepare", source], false),
            (vec!["kakuji", "prepare", "--image", source], true),
        ] {
            let Command::Prepare(args) = Cli::try_parse_from(argv)?.command else {
                panic!("Expected prepare");
            };
            assert_eq!(args.image, named);
            assert_eq!(args.source, Some(PathBuf::from(source)));
        }
        Ok(())
    }

    #[test]
    fn prepare_selects_a_named_image_explicitly() -> anyhow::Result<()> {
        for args in [
            vec!["--image", "ubuntu", "--pull=never", "-o", "app.kakuji"],
            vec![
                "--image",
                "--pull",
                "never",
                "ubuntu",
                "--output",
                "app.kakuji",
            ],
        ] {
            let cli = Cli::try_parse_from(["kakuji", "prepare"].into_iter().chain(args))?;
            let Command::Prepare(args) = cli.command else {
                panic!("Expected prepare");
            };
            assert!(args.image);
            assert_eq!(args.source, Some(PathBuf::from("ubuntu")));
            assert_eq!(args.pull, PullPolicy::Never);
            assert_eq!(args.output, Some(PathBuf::from("app.kakuji")));
        }
        for args in [
            vec!["--image"],
            vec!["--image", "-o", "app.kakuji"],
            vec!["--image", "ubuntu", "file.tar"],
            vec!["--pull=always", "file.tar"],
        ] {
            assert!(Cli::try_parse_from(["kakuji", "prepare"].into_iter().chain(args)).is_err());
        }
        Ok(())
    }
}
