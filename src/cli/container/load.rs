use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args;

use super::Platform;
use crate::cli::CliResult;
use crate::cli::policy::{CliCommand, CommandRequest, ExecutionPermit};
use crate::host::policy::images::ImageImportHostPolicy;
use crate::host::process;
use crate::image::registry;

#[derive(Args)]
pub(super) struct LoadArgs {
    /// Read the Docker tar (plain, gzip or zstd) from FILE instead of standard input.
    #[arg(short = 'i', long = "input", value_name = "FILE")]
    input_path: Option<PathBuf>,
    /// Suppress progress output.
    #[arg(short = 'q', long = "quiet")]
    suppress_progress: bool,
    /// Select the platform to load.
    #[arg(
        long = "platform",
        value_name = "PLATFORM",
        value_enum,
        default_value = "linux/arm64"
    )]
    platform: Platform,
}

impl CliCommand for LoadArgs {
    const NAME: &'static str = "container load";
    type HostPolicy = ImageImportHostPolicy;
    type Input = bool;

    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        let Self {
            platform: Platform::LinuxArm64,
            input_path,
            suppress_progress,
        } = self;
        let host_policy = ImageImportHostPolicy::new(input_path);
        Ok(CommandRequest {
            host_policy,
            input: suppress_progress,
        })
    }

    fn execute(
        _execution: ExecutionPermit,
        host_policy: Self::HostPolicy,
        suppress_progress: Self::Input,
    ) -> CliResult<ExitCode> {
        let executable = process::current_executable()?;
        let (mut stderr, mut sink) = (io::stderr(), io::sink());
        let progress: &mut dyn io::Write = if suppress_progress {
            &mut sink
        } else {
            &mut stderr
        };
        let tags = registry::load(host_policy, &executable, progress)?;
        let mut stdout = io::stdout().lock();
        for tag in tags {
            writeln!(stdout, "Loaded image: {tag}")?;
        }
        Ok(ExitCode::SUCCESS)
    }
}
