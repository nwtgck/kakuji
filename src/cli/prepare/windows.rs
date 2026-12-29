use super::CliResult;
use super::policy::{
    CliCommand, CommandRequest, ExecutionPermit,
    commands::{PrepareHostPolicy, PrepareSourceHostPolicy},
};
use crate::host::{
    files,
    policy::{ArchiveReadHostPolicy, ArchiveWriteHostPolicy},
};
use crate::image::{self, compression};
use clap::Args;
use std::io::{self, Seek as _};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Args)]
pub(super) struct PrepareArgs {
    /// Local Docker tar. Omit or use '-' for stdin.
    #[arg(value_name = "SOURCE")]
    image_source: Option<PathBuf>,
    /// Create a new file. The default is standard output.
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    output_path: Option<PathBuf>,
}

impl CliCommand for PrepareArgs {
    const NAME: &'static str = "prepare";
    type HostPolicy = PrepareHostPolicy;
    type Input = ();
    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        let PrepareArgs {
            image_source,
            output_path,
        } = self;
        let host_policy =
            PrepareHostPolicy::new(PrepareSourceHostPolicy::local(image_source), output_path)?;
        Ok(CommandRequest {
            host_policy,
            input: (),
        })
    }

    fn execute(
        _execution: ExecutionPermit,
        host_policy: PrepareHostPolicy,
        (): (),
    ) -> CliResult<ExitCode> {
        let input = match host_policy.input {
            PrepareSourceHostPolicy::Archive(ArchiveReadHostPolicy::File(file_host_policy)) => {
                files::open(&file_host_policy)?
            }
            PrepareSourceHostPolicy::Archive(ArchiveReadHostPolicy::Stdin) => {
                let mut file = tempfile::tempfile()?;
                image::copy_archive(io::stdin().lock(), &mut file)?;
                file.rewind()?;
                file
            }
        };
        let archive = compression::unpack_if_needed(input)?;
        let spool = tempfile::tempfile()?;
        match host_policy.output {
            ArchiveWriteHostPolicy::CreateNew(file_host_policy) => {
                files::stage(file_host_policy, |output| {
                    image::prepare(archive, spool, output)
                })?;
            }
            ArchiveWriteHostPolicy::Stdout => {
                let output = super::output::reserve_stdout()?;
                image::prepare(archive, spool, output)?;
            }
        }
        Ok(ExitCode::SUCCESS)
    }
}
