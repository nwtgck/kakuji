pub(crate) mod diagnostic;
pub(crate) mod io;
pub(crate) mod memory;
pub(crate) mod memory_budget;
pub(crate) mod shared_memory;
#[cfg(test)]
mod test;

use std::ffi::OsString;

use anyhow::Context as _;

use crate::host::process::WorkerFiles;
use crate::image::{self, Launch};
use io::GuestInput;

fn guest_environment(configured: &[String], tty: bool) -> Vec<&[u8]> {
    let mut env: Vec<_> = configured.iter().map(String::as_bytes).collect();
    // Describe the guest PTY without forwarding the host's environment. Keep
    // explicit image settings, including TERM=dumb and an empty TERM.
    if tty && !env.iter().any(|entry| entry.starts_with(b"TERM=")) {
        env.push(b"TERM=xterm");
    }
    env
}

pub(crate) fn run_image(
    mut files: WorkerFiles,
    command: Option<Vec<OsString>>,
) -> anyhow::Result<u8> {
    let clock = std::cell::OnceCell::new();
    let start = || *clock.get_or_init(std::time::Instant::now);
    let events = files
        .event_log
        .take()
        .map(|file| diagnostic::JsonLines::new(file, "event log", start()));
    if let Some(file) = files.profile.take() {
        let log = diagnostic::JsonLines::new(file, "profile", start());
        let mut profile = crate::kernel::Profile::new(log, files.tty);
        let result = launch(files, command, events, &mut profile);
        profile.finish(result.as_ref().ok().copied());
        result
    } else {
        launch(files, command, events, &mut ())
    }
}

fn launch(
    files: WorkerFiles,
    command: Option<Vec<OsString>>,
    events: Option<diagnostic::JsonLines>,
    observer: &mut impl crate::kernel::Observer,
) -> anyhow::Result<u8> {
    let (
        Launch {
            argv,
            env,
            working_dir,
            user,
        },
        rootfs,
    ) = image::load(files.image, files.spool, command).context("Preparing the guest rootfs")?;
    if let Some(profile) = observer.profile() {
        profile.image_loaded();
    }
    let argv = argv
        .iter()
        .map(|arg| arg.as_encoded_bytes())
        .collect::<Vec<_>>();
    let env = guest_environment(&env, files.tty);
    crate::kernel::run_command(
        rootfs,
        files.cpu,
        &argv,
        &env,
        working_dir.as_bytes(),
        &user,
        GuestInput::new(files.stdin, files.tty, files.signals),
        files.mounts,
        files.gui,
        files.egress,
        events,
        observer,
    )
}
