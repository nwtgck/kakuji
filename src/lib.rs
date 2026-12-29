#![forbid(unsafe_code)]

mod artifacts;
mod cli;
#[cfg(unix)]
pub(crate) use cli::ExecutionPermit;
#[cfg(unix)]
mod control;
mod diagnostic;
#[cfg(unix)]
mod framed;
mod guest;
mod host;
mod image;
mod machine;
#[cfg(unix)]
mod network;
#[cfg(any(unix, test))]
mod secret;

#[doc(hidden)]
pub use cli::CliFailure;

#[doc(hidden)]
pub fn run_cli() -> Result<std::process::ExitCode, CliFailure> {
    cli::run_cli().map_err(CliFailure::from)
}

#[cfg(test)]
mod test;
