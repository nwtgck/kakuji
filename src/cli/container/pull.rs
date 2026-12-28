use clap::Args;
use std::process::ExitCode;

use crate::cli::CliResult;
use crate::cli::named_image::{self, PullOutput};
use crate::cli::policy::{CliCommand, CommandRequest, ExecutionPermit};
use crate::host::policy::images::{NamedImageHostPolicy, RegistryFetchHostPolicy};
use crate::image::registry::ImageReference;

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

impl CliCommand for PullArgs {
    const NAME: &'static str = "container pull";
    type HostPolicy = NamedImageHostPolicy;
    type Input = bool;

    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        let Self {
            image,
            platform: Platform::LinuxArm64,
            quiet,
        } = self;
        let host_policy = RegistryFetchHostPolicy::Refresh.for_image(image);
        Ok(CommandRequest {
            host_policy,
            input: quiet,
        })
    }

    fn execute(
        _execution: ExecutionPermit,
        host_policy: Self::HostPolicy,
        quiet: Self::Input,
    ) -> CliResult<ExitCode> {
        named_image::pull(host_policy, PullOutput::Container { quiet })
    }
}
