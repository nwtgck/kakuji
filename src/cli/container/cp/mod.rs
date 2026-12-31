#[cfg(test)]
mod test;

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use crate::cli::CliResult;
use crate::cli::policy::{CliCommand, CommandRequest, ExecutionPermit};
use crate::diagnostic::{bail, ensure};
use crate::host::client::copy::{self, GuestCopyPathBuf};
use crate::host::policy::session::{
    CopyPathHostPolicy, SessionControlHostPolicy, SessionCopyHostPolicy,
};
use clap::Args;
use std::process::ExitCode;

#[derive(Args)]
pub(super) struct CpArgs {
    /// Local path or CONTAINER:PATH. End a directory with /. to copy its contents.
    #[arg(value_name = "SRC")]
    source_operand: PathBuf,
    /// Destination on the other side. Its parent directory must exist.
    #[arg(value_name = "DEST")]
    destination_operand: PathBuf,
}

enum Operand<'a> {
    Local(&'a Path),
    Container(&'a str, GuestCopyPathBuf),
}

fn operand(path: &Path) -> CliResult<Operand<'_>> {
    let bytes = path.as_os_str().as_bytes();
    ensure!(!bytes.is_empty(), "Expected a copy path");
    // An explicit ./ or / disambiguates a local name containing a colon.
    if let Some(index) = bytes.iter().position(|&b| b == b':' || b == b'/')
        && bytes[index] == b':'
    {
        let (name, rest) = bytes.split_at(index);
        ensure!(
            !name.is_empty() && rest.len() > 1,
            "Expected CONTAINER:PATH"
        );
        let Ok(name) = std::str::from_utf8(name) else {
            bail!("Invalid container name");
        };
        let path = GuestCopyPathBuf::rooted(OsStr::from_bytes(&rest[1..]));
        return Ok(Operand::Container(name, path));
    }
    ensure!(bytes != b"-", "Copying tar streams is not supported");
    Ok(Operand::Local(path))
}

impl<'a> CliCommand for &'a CpArgs {
    const NAME: &'static str = "container cp";
    type HostPolicy = SessionCopyHostPolicy<'a>;
    type Input = GuestCopyPathBuf;

    fn build_host_policy_and_input(self) -> CliResult<CommandRequest<Self>> {
        let CpArgs {
            source_operand,
            destination_operand,
        } = self;
        let (name, path_host_policy, guest) =
            match (operand(source_operand)?, operand(destination_operand)?) {
                (Operand::Local(host), Operand::Container(name, guest)) => {
                    (name, CopyPathHostPolicy::ReadTree(host), guest)
                }
                (Operand::Container(name, guest), Operand::Local(host)) => {
                    (name, CopyPathHostPolicy::PublishTree(host), guest)
                }
                _ => bail!("Specify one local path and one CONTAINER:PATH"),
            };
        let host_policy = SessionCopyHostPolicy {
            session: SessionControlHostPolicy::new(name),
            host: path_host_policy,
        };
        Ok(CommandRequest {
            host_policy,
            input: guest,
        })
    }

    fn execute(
        execution: ExecutionPermit,
        host_policy: Self::HostPolicy,
        input: Self::Input,
    ) -> CliResult<ExitCode> {
        copy::transfer(&execution, host_policy, &input)?;
        Ok(ExitCode::SUCCESS)
    }
}
