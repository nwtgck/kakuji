use crate::kernel::{KernelError, KernelResult};
pub(crate) mod diagnostic;
pub(crate) mod io;
pub(crate) mod memory;
pub(crate) mod memory_budget;
pub(crate) mod shared_memory;
#[cfg(test)]
mod test;

use std::ffi::OsString;

use crate::host::process::WorkerFiles;
use crate::image::{self, Launch};
use io::GuestInput;

pub(crate) struct EnvironmentConfig {
    configured: Vec<String>,
    overrides: crate::host::environment::GuestEnv,
}

impl EnvironmentConfig {
    pub(crate) fn resolve(&mut self, home: &str, tty: bool, control: bool) -> Environments<'_> {
        // Supply guest defaults before applying overrides. An explicit empty
        // value or a request to remove a variable must survive this step.
        for (prefix, value) in [
            ("HOME=", home),
            ("HOSTNAME=", crate::kernel::DEFAULT_HOSTNAME),
            (
                "PATH=",
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            ),
        ] {
            if !self.configured.iter().any(|s| s.starts_with(prefix)) {
                self.configured.push(format!("{prefix}{value}"));
            }
        }
        let build = |tty| guest_environment(&self.configured, tty, self.overrides.entries());
        Environments {
            primary: build(tty),
            primary_tty: tty,
            alternate: control.then(|| build(!tty)),
        }
    }
}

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
    let mut env = Vec::with_capacity(configured.len() + usize::from(tty));
    let mut positions = std::collections::HashMap::with_capacity(configured.len());
    // Resolve duplicate names the same way whether or not the command line
    // supplied overrides. Keep the first position and the last value.
    for entry in configured.iter().map(String::as_bytes).chain(overrides) {
        let name = entry.split(|&b| b == b'=').next().unwrap_or_default();
        let index = *positions.entry(name).or_insert_with(|| {
            env.push(entry);
            env.len() - 1
        });
        env[index] = entry;
    }
    // Describe the guest PTY without forwarding the host's environment. Keep
    // explicit image settings, including TERM=dumb and an empty TERM.
    if tty && !positions.contains_key(b"TERM".as_slice()) {
        env.push(b"TERM=xterm");
    }
    // A bare override removes the variable, while NAME= is an empty value.
    env.retain(|entry| entry.contains(&b'='));
    env
}

pub(crate) fn run_image(
    mut files: WorkerFiles,
    command: Option<Vec<OsString>>,
) -> KernelResult<u8> {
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
    worker_status(result)
}

fn worker_status(result: KernelResult<u8>) -> KernelResult<u8> {
    match result {
        Ok(status) => Ok(status),
        // Report a hangup to the worker's reaper without printing a guest failure.
        Err(error) if error.is_launcher_closed() => Ok(129),
        Err(error) => Err(error),
    }
}

fn launch(
    files: WorkerFiles,
    command: Option<Vec<OsString>>,
    events: Option<diagnostic::JsonLines>,
    observer: &mut impl crate::kernel::Observer,
) -> KernelResult<u8> {
    let (
        Launch {
            argv,
            env,
            working_dir,
            user,
        },
        rootfs,
    ) = image::load(files.image, files.spool, command)
        .map_err(|e| KernelError::Image(e).context("Preparing the guest rootfs"))?;
    if let Some(profile) = observer.profile() {
        profile.image_loaded();
    }
    let argv = argv
        .iter()
        .map(|arg| arg.as_encoded_bytes())
        .collect::<Vec<_>>();
    crate::kernel::run_command(
        rootfs,
        files.cpu,
        &argv,
        EnvironmentConfig {
            configured: env,
            overrides: files.env,
        },
        working_dir.as_bytes(),
        &user,
        GuestInput::new(files.stdin, files.tty, files.signals, files.stream_modes),
        files.mounts,
        files.gui,
        files.egress,
        events,
        files.control,
        observer,
    )
}
