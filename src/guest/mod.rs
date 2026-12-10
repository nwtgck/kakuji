pub(crate) mod io;
pub(crate) mod memory;
pub(crate) mod shared_memory;

use std::ffi::OsString;

use anyhow::Context as _;

use crate::host::process::WorkerFiles;
use crate::image::{self, Launch};
use io::GuestInput;

pub(crate) fn run_image(files: WorkerFiles, command: Option<Vec<OsString>>) -> anyhow::Result<u8> {
    let (Launch { argv, env }, rootfs) =
        image::load(files.image, files.spool, command).context("Preparing the guest rootfs")?;
    let argv = argv
        .iter()
        .map(|arg| arg.as_encoded_bytes())
        .collect::<Vec<_>>();
    let env = env.iter().map(|entry| entry.as_bytes()).collect::<Vec<_>>();
    crate::kernel::run_command(
        rootfs,
        files.shared_memory,
        files.cpus,
        &argv,
        &env,
        GuestInput::new(files.stdin, files.tty),
    )
}
