use clap::Args;
use std::ffi::OsString;
use std::io::{self, IsTerminal as _};

use super::sessions;
use crate::cli::{CliResult, exec};
use crate::diagnostic::ensure;

#[derive(Args)]
pub(super) struct ExecArgs {
    /// Keep standard input open.
    #[arg(short, long)]
    interactive: bool,
    /// Allocate a pseudoterminal.
    #[arg(short, long)]
    tty: bool,
    /// Container name or ID.
    container: String,
    /// Run this command and its arguments directly in the container.
    #[arg(trailing_var_arg = true, required = true, value_name = "COMMAND", num_args = 1..)]
    command: Vec<OsString>,
}

pub(super) fn exec(args: ExecArgs) -> CliResult<u8> {
    ensure!(
        !args.tty || !args.interactive || io::stdin().is_terminal(),
        "The input device is not a TTY"
    );
    let socket = sessions::connect(&args.container)?;
    exec::execute(socket, args.command, args.tty, args.interactive)
}
