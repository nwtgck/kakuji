use crate::cli::{CliError, CliResult};
use std::io::{self, IsTerminal as _};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Context as _;
use clap::Args;

use super::policy::commands::{PrepareHostPolicy, PrepareSourceHostPolicy};
use super::policy::{CliCommand, CommandRequest, ErrorStdout, ExecutionPermit};
use super::shared::named_image::PullPolicy;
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

pub(super) fn worker(args: WorkerArgs) -> CliResult<ExitCode> {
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
    process::prepare::execute(role)?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod test;
