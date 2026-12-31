#[cfg(unix)]
pub(crate) mod account;
pub(crate) mod diagnostic;
mod display;
#[cfg(unix)]
pub(crate) mod layer;
#[cfg(unix)]
pub(crate) mod network;
pub(crate) mod streams;
#[cfg(test)]
mod test;
use std::ffi::OsString;

/// Status reported for a guest command. A closed output pipe is reported
/// as SIGPIPE even when no final status arrived from the guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GuestExitCode(pub(crate) u8);

impl GuestExitCode {
    pub(crate) const BROKEN_PIPE: Self = Self(128 + 13);
}

impl From<GuestExitCode> for std::process::ExitCode {
    fn from(code: GuestExitCode) -> Self {
        Self::from(code.0)
    }
}

pub(crate) struct EnvironmentConfig {
    configured: Vec<String>,
    overrides: crate::host::environment::GuestEnv,
}

impl EnvironmentConfig {
    fn configure_display(&mut self) {
        // An image can already have its own XDG_RUNTIME_DIR. A full path
        // keeps the supplied display independent of that setting. Some
        // clients select their display backend from the session type.
        for (name, value) in [
            ("XDG_RUNTIME_DIR=", display::RUNTIME_DIR),
            ("WAYLAND_DISPLAY=", &display::socket_path()),
            ("XDG_SESSION_TYPE=", "wayland"),
        ] {
            if !self.configured.iter().any(|s| s.starts_with(name)) {
                self.configured.push(format!("{name}{value}"));
            }
        }
    }

    pub(crate) fn resolve(&mut self, home: &str, tty: bool, control: bool) -> Environments<'_> {
        // Supply guest defaults before applying overrides. An explicit empty
        // value or a request to remove a variable must survive this step.
        for (prefix, value) in [
            ("HOME=", home),
            ("HOSTNAME=", "kakuji"),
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

// A terminal command can have the opposite TTY mode from the main process.
// Preserve the difference between an implicit TERM and an explicit value
// (including TERM=xterm, an empty value or a request to remove it).
#[cfg(any(test, unix))]
pub(crate) fn control_settings(
    image: &[String],
    overrides: &crate::host::environment::GuestEnv,
    stdio: bool,
) -> &'static [u8] {
    let explicit_term = image.iter().any(|entry| entry.starts_with("TERM="))
        || overrides
            .entries()
            .any(|entry| entry == b"TERM" || entry.starts_with(b"TERM="));
    match (stdio, explicit_term) {
        (false, true) => b"",
        (false, false) => b"default-term",
        (true, true) => b"stdio",
        (true, false) => b"stdio-default-term",
    }
}

// NUL-delimited byte strings preserve Unix arguments without shell quoting.
// HOME without '=' requests guest-side account lookup. A bare host override
// has already removed the variable and must not be defaulted again.
pub(crate) fn launch(
    argv: Vec<OsString>,
    env: Vec<String>,
    cwd: String,
    user: String,
    overrides: crate::host::environment::GuestEnv,
    streams: [u8; 3],
    gui: bool,
) -> Vec<u8> {
    let tty = streams == streams::TTY;
    let default_home = !env.iter().any(|x| x.starts_with("HOME="))
        && !overrides
            .entries()
            .any(|x| x == b"HOME" || x.starts_with(b"HOME="));
    let mut config = EnvironmentConfig {
        configured: env,
        overrides,
    };
    if gui {
        config.configure_display();
    }
    let env = config.resolve("", tty, false);
    let mut data = Vec::new();
    let mut push = |s: &[u8]| {
        data.extend_from_slice(s);
        data.push(0);
    };
    push(&streams);
    push(cwd.as_bytes());
    push(user.as_bytes());
    push(argv.len().to_string().as_bytes());
    for arg in argv {
        push(arg.as_encoded_bytes());
    }
    for &entry in env.for_tty(tty) {
        push(if default_home && entry == b"HOME=" {
            b"HOME"
        } else {
            entry
        });
    }
    data
}
