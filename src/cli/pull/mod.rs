use clap::Args;
use std::process::ExitCode;

use crate::cli::CliResult;
use crate::cli::policy::{CliCommand, CommandRequest, ExecutionPermit};
use crate::cli::shared::named_image::{self, PullOutput};
use crate::host::policy::images::{NamedImageHostPolicy, RegistryFetchHostPolicy};
use crate::image::registry::ImageReference;

#[derive(Args)]
pub(super) struct PullArgs {
    /// Public image name with an optional registry, tag or digest.
    #[arg(long = "image", value_name = "NAME")]
    image_reference: ImageReference,
}

impl CliCommand for PullArgs {
    const NAME: &'static str = "pull";
    type HostPolicy = NamedImageHostPolicy;
    type Input = ();

    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        let Self { image_reference } = self;
        let host_policy = RegistryFetchHostPolicy::Refresh.for_image(image_reference);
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
        named_image::pull(host_policy, PullOutput::Kakuji)
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::super::{Cli, Command};

    #[test]
    fn pull_takes_an_explicit_image_name() -> anyhow::Result<()> {
        for (name, canonical) in [
            ("ubuntu", "docker.io/library/ubuntu:latest"),
            ("GHCR.IO/org/image", "ghcr.io/org/image:latest"),
        ] {
            let cli = Cli::try_parse_from(["kakuji", "pull", "--image", name])?;
            let Command::Pull(args) = cli.command else {
                panic!("Expected pull");
            };
            assert_eq!(args.image_reference.to_string(), canonical);
        }
        for args in [
            vec!["pull"],
            vec!["pull", "ubuntu"],
            vec!["pull", "--image"],
            vec!["pull", "--image", "./file.tar"],
            vec!["pull", "--image", "ubuntu", "bash"],
        ] {
            assert!(Cli::try_parse_from(["kakuji"].into_iter().chain(args)).is_err());
        }
        Ok(())
    }
}
