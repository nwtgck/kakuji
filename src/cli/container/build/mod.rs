use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args;

use super::Platform;
use crate::cli::CliResult;
use crate::cli::policy::{
    CliCommand, CommandRequest, ExecutionPermit, commands::ImageBuildHostPolicy,
};
use crate::image::{build, registry::ImageReference};

#[derive(Args)]
pub(super) struct BuildArgs {
    /// Tag the resulting image. Repeat for additional tags.
    #[arg(short = 't', long = "tag", required = true, value_name = "NAME[:TAG]")]
    image_tags: Vec<ImageReference>,
    /// Read the Dockerfile from FILE or - for standard input.
    #[arg(short = 'f', long = "file", value_name = "FILE")]
    dockerfile_path: Option<PathBuf>,
    /// Set a build argument. Repeat for additional arguments.
    #[arg(long = "build-arg", value_name = "NAME=VALUE")]
    build_arg_specs: Vec<String>,
    /// Always pull the base image.
    #[arg(long = "pull")]
    always_pull_base: bool,
    /// Select the image platform.
    #[arg(
        long = "platform",
        value_name = "PLATFORM",
        value_enum,
        default_value = "linux/arm64"
    )]
    platform: Platform,
    /// Context directory, or - for a Dockerfile on stdin without a context.
    #[arg(value_name = "CONTEXT")]
    context_path: PathBuf,
}

impl CliCommand for BuildArgs {
    const NAME: &'static str = "container build";
    type HostPolicy = ImageBuildHostPolicy;
    type Input = build::BuildArguments;

    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        let Self {
            image_tags,
            build_arg_specs,
            dockerfile_path,
            context_path,
            always_pull_base,
            platform: Platform::LinuxArm64,
        } = self;
        let host_policy =
            ImageBuildHostPolicy::new(context_path, dockerfile_path, always_pull_base, image_tags)?;
        Ok(CommandRequest {
            host_policy,
            input: build::BuildArguments::parse(&build_arg_specs)?,
        })
    }

    fn execute(
        _execution: ExecutionPermit,
        host_policy: Self::HostPolicy,
        overrides: Self::Input,
    ) -> CliResult<ExitCode> {
        let saved = build::build_image(
            host_policy.context,
            host_policy.base,
            host_policy.step,
            host_policy.publication,
            overrides,
            || io::stdin().lock(),
            &mut io::stderr(),
        )?;
        for name in saved {
            eprintln!("Successfully tagged {name}");
        }
        Ok(ExitCode::SUCCESS)
    }
}
