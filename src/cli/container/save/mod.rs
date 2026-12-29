use std::io::{self, IsTerminal as _};
use std::path::PathBuf;
use std::process::ExitCode;

use super::Platform;
use crate::cli::policy::{
    CliCommand, CommandRequest, ExecutionPermit, commands::ImageExportHostPolicy,
};
use crate::cli::{CliResult, output};
use crate::diagnostic::ensure;
use crate::host::files;
use crate::host::policy::ArchiveWriteHostPolicy;
use crate::image::registry::{self, ImageSelector, SaveOutput};
use clap::Args;

#[derive(Args)]
pub(super) struct SaveArgs {
    /// Local image name. Omit the tag to save all local tags in the repository.
    #[arg(required = true, value_name = "IMAGE")]
    image_selectors: Vec<ImageSelector>,
    /// Write the tar to FILE instead of standard output.
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    output_path: Option<PathBuf>,
    /// Select the platform to save.
    #[arg(
        long = "platform",
        value_name = "PLATFORM",
        value_enum,
        default_value = "linux/arm64"
    )]
    platform: Platform,
}

impl CliCommand for SaveArgs {
    const NAME: &'static str = "container save";
    type HostPolicy = ImageExportHostPolicy;
    type Input = ();

    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        let Self {
            platform: Platform::LinuxArm64,
            image_selectors,
            output_path,
        } = self;
        let host_policy = ImageExportHostPolicy::new(image_selectors, output_path)?;
        Ok(CommandRequest {
            host_policy,
            input: (),
        })
    }

    fn execute(
        _execution: ExecutionPermit,
        host_policy: Self::HostPolicy,
        (): Self::Input,
    ) -> CliResult<ExitCode> {
        let ImageExportHostPolicy {
            source: source_host_policy,
            output: output_host_policy,
        } = host_policy;
        match output_host_policy {
            ArchiveWriteHostPolicy::Replace(file_host_policy) => {
                let mut staged = files::stage(file_host_policy)?;
                registry::save(source_host_policy, SaveOutput::Staged(staged.file()))?;
                staged.publish()?;
            }
            ArchiveWriteHostPolicy::Stdout => {
                ensure!(
                    !io::stdout().is_terminal(),
                    "Use -o FILE or redirect standard output to save an image archive"
                );
                let output = output::reserve_stdout()?;
                registry::save(source_host_policy, SaveOutput::Stream(output))?;
            }
        }
        Ok(ExitCode::SUCCESS)
    }
}
