use crate::cli::{CliError, CliResult};
use std::io::{self, IsTerminal as _};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Context as _;
use clap::Args;

use super::named_image::PullPolicy;
use super::policy::commands::{PrepareHostPolicy, PrepareSourceHostPolicy};
use super::policy::{CliCommand, CommandRequest, ErrorStdout, ExecutionPermit};
use crate::host::files;
use crate::host::policy::{ArchiveReadHostPolicy, ArchiveWriteHostPolicy};
use crate::host::process::{self, PrepareOutput, PrepareRole, PrepareSource};
use crate::image::registry;

#[derive(Args)]
pub(super) struct PrepareArgs {
    /// Interpret SOURCE as an image name. The registry defaults to Docker Hub.
    #[arg(long = "image", requires = "image_source")]
    use_named_image: bool,
    /// Control when to pull a named image. Requires --image.
    #[arg(
        long = "pull",
        value_name = "PULL",
        value_enum,
        requires = "use_named_image",
        default_value = "missing"
    )]
    pull_policy: PullPolicy,
    /// Docker tar (plain, gzip or zstd) or an image name with --image. Omit or use '-' to read a tar from stdin.
    #[arg(value_name = "SOURCE")]
    image_source: Option<PathBuf>,
    /// Write to this file. The default is standard output.
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    output_path: Option<PathBuf>,
}

impl CliCommand for PrepareArgs {
    const NAME: &'static str = "prepare";
    type HostPolicy = PrepareHostPolicy;
    type Input = ();

    fn stdout_on_error(&self) -> ErrorStdout {
        if self.output_path.is_none() {
            ErrorStdout::PreparedImage
        } else {
            ErrorStdout::Ordinary
        }
    }

    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        let PrepareArgs {
            use_named_image,
            pull_policy,
            image_source,
            output_path,
        } = self;
        let source_host_policy = match image_source {
            Some(name) if use_named_image => {
                PrepareSourceHostPolicy::Stored(pull_policy.host_policy(name.as_os_str())?)
            }
            image_source => PrepareSourceHostPolicy::local(image_source),
        };
        Ok(CommandRequest {
            host_policy: PrepareHostPolicy::new(source_host_policy, output_path)?,
            input: (),
        })
    }

    fn execute(
        _execution: ExecutionPermit,
        host_policy: Self::HostPolicy,
        (): (),
    ) -> CliResult<ExitCode> {
        let output = match host_policy.output {
            ArchiveWriteHostPolicy::Replace(file_host_policy) => {
                PrepareOutput::Path(file_host_policy)
            }
            ArchiveWriteHostPolicy::Stdout => {
                check_stdout()?;
                PrepareOutput::Stream(
                    super::output::reserve_stdout()
                        .context("Reserving stdout for the prepared image")
                        .map_err(CliError::Anyhow)?,
                )
            }
        };
        let executable = process::current_executable()?;
        let source = match host_policy.input {
            PrepareSourceHostPolicy::Stored(image_host_policy) => {
                let (_, file) = registry::resolve(image_host_policy, &executable)?;
                PrepareSource::Stored(file)
            }
            PrepareSourceHostPolicy::Archive(ArchiveReadHostPolicy::File(file_host_policy)) => {
                PrepareSource::Tar(files::open_image(file_host_policy)?)
            }
            PrepareSourceHostPolicy::Archive(ArchiveReadHostPolicy::Stdin) => PrepareSource::Stdin,
        };
        process::prepare_worker(&executable, source, output)
            .map(ExitCode::from)
            .map_err(CliError::Host)
    }
}

pub(super) fn check_stdout() -> CliResult<()> {
    // Do not reserve an interactive terminal, even when rejecting an image
    // name. The caller must still see this diagnostic on that terminal.
    crate::diagnostic::ensure!(
        !io::stdout().is_terminal(),
        "Use -o FILE or redirect standard output to save the prepared image"
    );
    Ok(())
}

#[derive(Args)]
#[group(multiple = false)]
pub(super) struct WorkerArgs {
    #[arg(long = "stored")]
    copy_stored_image: bool,
    #[arg(long = "stream")]
    stream_metadata: bool,
    #[arg(long = "ahead")]
    stream_metadata_with_prefetch: bool,
    #[arg(long = "inflate")]
    inflate_next_layer: bool,
    #[arg(long = "unpack")]
    unpack_archive: bool,
}

pub(super) fn worker(args: WorkerArgs) -> CliResult<u8> {
    let WorkerArgs {
        copy_stored_image,
        stream_metadata,
        stream_metadata_with_prefetch,
        inflate_next_layer,
        unpack_archive,
    } = args;
    let role = if unpack_archive {
        PrepareRole::Unpack
    } else if inflate_next_layer {
        PrepareRole::Inflate
    } else if stream_metadata_with_prefetch {
        PrepareRole::Ahead
    } else if stream_metadata {
        PrepareRole::Stream
    } else if copy_stored_image {
        PrepareRole::Stored
    } else {
        PrepareRole::Tar
    };
    match role {
        PrepareRole::Unpack => {
            let [image, output] = process::receive_prepare_files(role)?;
            crate::image::compression::unpack(image, output)
                .context("Reading Docker archive")
                .map_err(CliError::Anyhow)?;
        }
        PrepareRole::Inflate => {
            let [image, scratch, reply] = process::receive_prepare_files(role)?;
            crate::image::inflate(image, scratch, reply)
                .context("Inflating the next layer")
                .map_err(CliError::Anyhow)?;
        }
        PrepareRole::Ahead => {
            let [image, spool, channel, scratch, ask] = process::receive_prepare_files(role)?;
            crate::image::stream_with_ahead(image, spool, channel, Some([scratch, ask]))
                .context("Streaming image metadata")
                .map_err(CliError::Anyhow)?;
        }
        PrepareRole::Stream => {
            let [image, spool, channel] = process::receive_prepare_files(role)?;
            crate::image::stream_image(image, spool, channel)
                .context("Streaming image metadata")
                .map_err(CliError::Anyhow)?;
        }
        PrepareRole::Stored => {
            let [image, output] = process::receive_prepare_files(role)?;
            crate::image::copy_prepared(image, output)
                .context("Writing the stored Kakuji image")
                .map_err(CliError::Anyhow)?;
        }
        PrepareRole::Tar => {
            let [image, spool, output] = process::receive_prepare_files(role)?;
            crate::image::prepare(image, spool, output)
                .context("Preparing the local Docker image")
                .map_err(CliError::Anyhow)?;
        }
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
            assert_eq!(args.use_named_image, named);
            assert_eq!(args.image_source, Some(PathBuf::from(source)));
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
            assert!(args.use_named_image);
            assert_eq!(args.image_source, Some(PathBuf::from("ubuntu")));
            assert_eq!(args.pull_policy, PullPolicy::Never);
            assert_eq!(args.output_path, Some(PathBuf::from("app.kakuji")));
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
