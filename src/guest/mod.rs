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

// The image and explicit overrides are identical for every command. Only
// the default TERM depends on whether this particular command has a PTY.
pub(crate) struct Environments<'a> {
    pub primary: Vec<&'a [u8]>,
    pub primary_tty: bool,
    alternate: Option<Vec<&'a [u8]>>,
}

impl<'a> Environments<'a> {
    pub(crate) fn for_tty(&self, tty: bool) -> &[&'a [u8]] {
        if tty != self.primary_tty
            && let Some(env) = &self.alternate
        {
            return env;
        }
        &self.primary
    }
}

fn guest_environment<'a>(
    configured: &'a [String],
    tty: bool,
    overrides: impl IntoIterator<Item = &'a [u8]>,
) -> Vec<&'a [u8]> {
    let mut env: Vec<_> = configured.iter().map(String::as_bytes).collect();
    // Describe the guest PTY without forwarding the host's environment. Keep
    // explicit image settings, including TERM=dumb and an empty TERM.
    if tty && !env.iter().any(|entry| entry.starts_with(b"TERM=")) {
        env.push(b"TERM=xterm");
    }
    let mut overrides = overrides.into_iter().peekable();
    if overrides.peek().is_none() {
        return env;
    }
    let name = |entry: &'a [u8]| entry.split(|&b| b == b'=').next().unwrap_or_default();
    let mut positions = std::collections::HashMap::new();
    for (index, entry) in env.iter_mut().enumerate() {
        // Image metadata can contain duplicate names. Avoid leaving stale
        // copies behind when a variable is replaced or removed.
        if *positions.entry(name(entry)).or_insert(index) != index {
            *entry = &[];
        }
    }
    // Keep the image's order. A bare override removes the variable, while
    // NAME= is an explicit empty value. The last occurrence wins.
    for entry in overrides {
        let index = *positions.entry(name(entry)).or_insert_with(|| {
            env.push(&[]);
            env.len() - 1
        });
        env[index] = entry;
    }
    env.retain(|entry| entry.contains(&b'='));
    env
}

pub(crate) fn run_image(
    mut files: WorkerFiles,
    command: Option<Vec<OsString>>,
) -> anyhow::Result<u8> {
    let clock = std::cell::OnceCell::new();
    let start = || *clock.get_or_init(std::time::Instant::now);
    let events = (files.event_log.is_some() || files.control.is_some()).then(|| {
        diagnostic::JsonLines::events(
            files.event_log.take(),
            files.control.as_ref().map(|c| c.observer()),
            start(),
        )
    });
    let result = if let Some(file) = files.profile.take() {
        let log = diagnostic::JsonLines::new(file, "profile", start());
        let mut profile = crate::kernel::Profile::new(log, files.tty);
        let result = launch(files, command, events, &mut profile);
        profile.finish(result.as_ref().ok().copied());
        result
    } else {
        launch(files, command, events, &mut ())
    };
    match result {
        // The launcher went away during an idle wait. Report a hangup to
        // the worker's reaper without printing a guest execution failure.
        Err(error) if error.is::<io::LauncherClosed>() => Ok(129),
        result => result,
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
    let environments = Environments {
        primary: guest_environment(&env, files.tty, files.env.entries()),
        primary_tty: files.tty,
        alternate: files
            .control
            .as_ref()
            .map(|_| guest_environment(&env, !files.tty, files.env.entries())),
    };
    crate::kernel::run_command(
        rootfs,
        files.cpu,
        &argv,
        &environments,
        working_dir.as_bytes(),
        &user,
        GuestInput::new(files.stdin, files.tty, files.signals),
        files.mounts,
        files.gui,
        files.egress,
        events,
        files.control,
        observer,
    )
}
