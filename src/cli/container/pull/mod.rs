use clap::Args;
use std::process::ExitCode;

use crate::cli::CliResult;
use crate::cli::policy::{CliCommand, CommandRequest, ExecutionPermit};
use crate::cli::shared::named_image::{self, PullOutput};
use crate::host::policy::images::{NamedImageHostPolicy, RegistryFetchHostPolicy};
use crate::image::registry::ImageReference;

use super::Platform;

#[derive(Args)]
pub(super) struct PullArgs {
    /// Image name with an optional registry, tag or digest.
    #[arg(value_name = "IMAGE")]
    image_reference: ImageReference,
    /// Select the platform when the registry offers multiple variants.
    #[arg(
        long = "platform",
        value_name = "PLATFORM",
        value_enum,
        default_value = "linux/arm64"
    )]
    platform: Platform,
    /// Suppress verbose output.
    #[arg(short = 'q', long = "quiet")]
    print_reference_only: bool,
}

impl CliCommand for PullArgs {
    const NAME: &'static str = "container pull";
    type HostPolicy = NamedImageHostPolicy;
    type Input = bool;

    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        let Self {
            image_reference,
            platform: Platform::LinuxArm64,
            print_reference_only,
        } = self;
        let host_policy = RegistryFetchHostPolicy::Refresh.for_image(image_reference);
        Ok(CommandRequest {
            host_policy,
            input: print_reference_only,
        })
    }

    fn execute(
        _execution: ExecutionPermit,
        host_policy: Self::HostPolicy,
        print_reference_only: Self::Input,
    ) -> CliResult<ExitCode> {
        named_image::pull(
            host_policy,
            PullOutput::Container {
                quiet: print_reference_only,
            },
        )
    }
}
