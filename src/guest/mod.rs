pub(crate) mod io;
pub(crate) mod memory;

use std::ffi::OsString;

use anyhow::Context as _;

use crate::host::process::WorkerFiles;
use crate::image::{Image, Launch};
use io::GuestInput;

pub(crate) fn run_image(files: WorkerFiles, command: Option<Vec<OsString>>) -> anyhow::Result<u8> {
    let image = Image::open(files.image).context("Reading the local Docker image")?;
    let (Launch { argv, env }, initrd) = image
        .prepare(
            command,
            crate::artifacts::bytes!("guest-init"),
            files.spool,
            files.initrd,
        )
        .context("Preparing the guest rootfs")?;
    let argv = argv
        .iter()
        .map(|arg| arg.as_encoded_bytes())
        .collect::<Vec<_>>();
    let env = env.iter().map(|entry| entry.as_bytes()).collect::<Vec<_>>();
    crate::kernel::run_command(
        initrd,
        files.cpus,
        &argv,
        &env,
        GuestInput::new(files.stdin),
    )
}
