//! Named image selection, shared by the two CLIs. The guest receives a
//! read-only image descriptor. It never receives the registry connection,
//! store paths or the authority to fetch another image.
use crate::cli::{CliError, CliResult};
use crate::host::policy::images::{NamedImageHostPolicy, RegistryFetchHostPolicy};
use crate::host::process;
use crate::image::registry;
use anyhow::Context as _;
use clap::ValueEnum;
use std::ffi::OsStr;
use std::io;
use std::process::ExitCode;

pub(in crate::cli) enum PullOutput {
    Kakuji,
    Container { quiet: bool },
}

// Docker-compatible commands define their own values so the two CLI
// surfaces can evolve independently.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(in crate::cli) enum PullPolicy {
    Missing,
    Always,
    Never,
}

impl PullPolicy {
    pub(in crate::cli) fn host_policy(self, name: &OsStr) -> CliResult<NamedImageHostPolicy> {
        let name = name
            .to_str()
            .context("Expected a UTF-8 image name")
            .map_err(CliError::Anyhow)?;
        let fetch_host_policy = match self {
            Self::Missing => RegistryFetchHostPolicy::IfMissing,
            Self::Always => RegistryFetchHostPolicy::Refresh,
            Self::Never => RegistryFetchHostPolicy::LocalOnly,
        };
        Ok(fetch_host_policy.for_image(name.parse()?))
    }
}

pub(in crate::cli) fn pull(
    host_policy: NamedImageHostPolicy,
    output: PullOutput,
) -> CliResult<ExitCode> {
    let executable = process::current_executable()?;
    let (target, digest) = match output {
        PullOutput::Container { quiet: true } => {
            registry::pull(host_policy, &executable, &mut io::sink())?
        }
        PullOutput::Kakuji | PullOutput::Container { quiet: false } => {
            registry::pull(host_policy, &executable, &mut io::stderr())?
        }
    };
    if let (PullOutput::Container { quiet: false }, Some(digest)) = (output, digest) {
        println!("Digest: {digest}");
    }
    println!("{target}");
    Ok(ExitCode::SUCCESS)
}
