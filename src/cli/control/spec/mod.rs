use crate::cli::CliResult;
use crate::cli::policy::{
    CliCommand, CommandRequest, ExecutionPermit, commands::ControlSpecHostPolicy,
};
use std::io::{self, Write};
use std::process::ExitCode;

use clap::Args;

#[derive(Args)]
pub(in crate::cli) struct SpecArgs {
    /// Follow a topic or operation, such as exec or events subscribe.
    #[arg(value_name="TOPIC", num_args=0..=2)]
    topic_path: Vec<String>,
    /// Print the complete protocol specification.
    #[arg(long = "all", conflicts_with = "topic_path")]
    all_topics: bool,
    /// Emit a machine-readable specification.
    #[arg(long = "json")]
    output_json: bool,
}

impl CliCommand for SpecArgs {
    const NAME: &'static str = "control spec";
    type HostPolicy = ControlSpecHostPolicy;
    type Input = String;

    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        // Rendering is entirely local and validates the requested topic.
        let Self {
            topic_path,
            all_topics,
            output_json,
        } = self;
        let input = crate::control::wire::spec(&topic_path, all_topics, output_json)
            .map_err(crate::cli::CliError::Control)?;
        Ok(CommandRequest {
            host_policy: ControlSpecHostPolicy,
            input,
        })
    }

    fn execute(
        _execution: ExecutionPermit,
        _host_policy: Self::HostPolicy,
        contents: String,
    ) -> CliResult<ExitCode> {
        io::stdout().lock().write_all(contents.as_bytes())?;
        Ok(ExitCode::SUCCESS)
    }
}
