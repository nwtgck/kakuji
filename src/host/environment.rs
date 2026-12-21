use crate::diagnostic::ensure;
use crate::host::HostResult;
use std::env;
use std::ffi::{OsStr, OsString};
#[cfg(unix)]
use std::io::{Read, Write};
use std::path::PathBuf;
#[cfg(unix)]
use std::process::Command;

#[cfg(unix)]
const WORKER_MODE: &str = "KAKUJI_INTERNAL_WORKER";
#[cfg(unix)]
const PARENT_PID: &str = "KAKUJI_PARENT_PID";
#[cfg(not(any(target_os = "macos", windows)))]
const XDG_DATA_HOME: &str = "XDG_DATA_HOME";

// Only explicitly requested entries cross the launcher/worker socket. Never
// put guest variables in the worker's own environment or argument list.
#[derive(Default)]
pub(crate) struct GuestEnv(Vec<u8>);

const MAX_ENV_BYTES: usize = 2 * 1024 * 1024;

impl GuestEnv {
    pub(crate) fn arguments(mut self, entries: Vec<OsString>) -> HostResult<Self> {
        for entry in entries {
            self.push(&entry, false)?;
        }
        Ok(self)
    }

    #[cfg(unix)]
    pub(crate) fn file_entry(&mut self, entry: &str) -> HostResult<()> {
        self.push(OsStr::new(entry), true)
    }

    fn push(&mut self, entry: &OsStr, from_file: bool) -> HostResult<()> {
        let bytes = entry.as_encoded_bytes();
        ensure!(
            !bytes.is_empty() && bytes[0] != b'=',
            "Empty environment variable name"
        );
        ensure!(!bytes.contains(&0), "NUL in environment entry");
        let value = if bytes.contains(&b'=') {
            None
        } else {
            match env::var_os(entry) {
                Some(value) => Some(value),
                // Docker skips unresolved names in a file. A bare CLI name
                // instead removes the corresponding image variable.
                None if from_file => return Ok(()),
                None => None,
            }
        };
        let size = bytes.len() + 1 + value.as_ref().map_or(0, |v| v.len() + 1);
        ensure!(
            self.0.len() + size <= MAX_ENV_BYTES,
            "Guest environment is too large"
        );
        self.0.extend_from_slice(bytes);
        if let Some(value) = value {
            self.0.push(b'=');
            self.0.extend_from_slice(value.as_encoded_bytes());
        }
        self.0.push(0);
        Ok(())
    }

    #[cfg(unix)]
    pub(super) fn send(self, mut writer: impl Write) -> HostResult<()> {
        writer.write_all(&u32::try_from(self.0.len())?.to_le_bytes())?;
        writer.write_all(&self.0)?;
        Ok(())
    }

    #[cfg(unix)]
    pub(super) fn receive(mut reader: impl Read) -> HostResult<Self> {
        let mut len = [0; 4];
        reader.read_exact(&mut len)?;
        let len = u32::from_le_bytes(len) as usize;
        ensure!(len <= MAX_ENV_BYTES, "Guest environment is too large");
        let mut data = vec![0; len];
        reader.read_exact(&mut data)?;
        ensure!(
            data.is_empty() || data.last() == Some(&0),
            "Truncated environment entry"
        );
        Ok(Self(data))
    }

    pub(crate) fn entries(&self) -> impl Iterator<Item = &[u8]> {
        self.0
            .split(|&byte| byte == 0)
            .filter(|entry| !entry.is_empty())
    }
}

#[cfg(unix)]
pub(super) fn home_directory() -> Option<PathBuf> {
    env::home_dir()
}

#[cfg(unix)]
pub(crate) fn use_curl() -> bool {
    env::var_os("KAKUJI_USE_CURL").as_deref() == Some(OsStr::new("1"))
}

#[cfg(unix)]
pub(super) fn for_curl(command: &mut Command) {
    // Only inherit settings used to find curl, the host's trust store and
    // HTTPS proxy. In particular, never inherit TLS session key logging.
    command.env_clear();
    for name in [
        "PATH",
        "CURL_CA_BUNDLE",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ] {
        if let Some(value) = env::var_os(name) {
            command.env(name, value);
        }
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
pub(super) fn xdg_data_home() -> Option<PathBuf> {
    env::var_os(XDG_DATA_HOME).map(PathBuf::from)
}

#[cfg(windows)]
#[allow(dead_code)] // Reserved for the Windows image store.
pub(super) fn local_app_data() -> Option<PathBuf> {
    env::var_os("LOCALAPPDATA").map(PathBuf::from)
}

#[cfg(unix)]
pub(super) fn clear_for_child(command: &mut Command) {
    command
        .env_clear()
        .env(PARENT_PID, std::process::id().to_string());
}

#[cfg(unix)]
pub(super) fn set_worker_mode(command: &mut Command, tty: bool) {
    command.env(WORKER_MODE, if tty { "2" } else { "1" });
    // These switches are for the worker. Never copy host environment
    // values into the guest.
    for name in ["RUST_BACKTRACE", "RUST_LIB_BACKTRACE"] {
        if let Some(value) = env::var_os(name) {
            let level = match value.to_str() {
                Some("0") => "0",
                Some("full") => "full",
                _ => "1",
            };
            command.env(name, level);
        }
    }
}

#[cfg(host_kvm)]
pub(super) fn set_vcpu_mode(command: &mut Command) {
    command.env(WORKER_MODE, "3");
}

#[cfg(host_kvm)]
pub(super) fn is_vcpu() -> bool {
    env::var_os(WORKER_MODE).as_deref() == Some(OsStr::new("3"))
}

#[cfg(unix)]
pub(super) fn worker_mode() -> Option<bool> {
    match env::var(WORKER_MODE).as_deref() {
        Ok("1") => Some(false),
        Ok("2") => Some(true),
        _ => None,
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
pub(crate) fn registry_test_paths() -> anyhow::Result<(PathBuf, PathBuf)> {
    use anyhow::Context as _;
    let images = env::var_os("KAKUJI_TEST_IMAGES")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target/test-images"));
    let cli = env::var_os("KAKUJI_TEST_CLI").context("Set KAKUJI_TEST_CLI to the kakuji binary")?;
    Ok((images.join("alpine.tar"), cli.into()))
}

#[cfg(all(test, not(any(target_os = "macos", windows))))]
pub(crate) fn set_test_data_home(command: &mut Command, directory: &std::path::Path) {
    command.env(XDG_DATA_HOME, directory).env_remove("HOME");
}
