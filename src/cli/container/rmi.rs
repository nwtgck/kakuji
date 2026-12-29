use std::io::{self, Write};
use std::process::ExitCode;

use clap::Args;

use crate::cli::CliResult;
use crate::cli::policy::{CliCommand, CommandRequest, ExecutionPermit};
use crate::host::policy::images::ImageRemovalHostPolicy;
use crate::image::registry::{self, ImageRemovalTarget};

#[derive(Args)]
pub(super) struct RmiArgs {
    /// Local image name, digest reference or unambiguous image ID.
    #[arg(required = true, value_name = "IMAGE")]
    removal_targets: Vec<ImageRemovalTarget>,
    /// Allow an image ID to remove all of its references.
    #[arg(short = 'f', long = "force")]
    allow_multi_reference_id: bool,
}

impl CliCommand for RmiArgs {
    const NAME: &'static str = "container rmi";
    type HostPolicy = ImageRemovalHostPolicy;
    type Input = ();

    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        let Self {
            removal_targets,
            allow_multi_reference_id,
        } = self;
        let host_policy = ImageRemovalHostPolicy {
            images: removal_targets,
            all_references: allow_multi_reference_id,
        };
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
        let messages = registry::remove(host_policy)?;
        let mut stdout = io::stdout().lock();
        for message in messages {
            writeln!(stdout, "{message}")?;
        }
        Ok(ExitCode::SUCCESS)
    }
}
