use std::env;
use std::path::PathBuf;
use std::process::Command;

const WORKER_MODE: &str = "KAKUJI_INTERNAL_WORKER";
const PARENT_PID: &str = "KAKUJI_PARENT_PID";
#[cfg(not(any(target_os = "macos", windows)))]
const XDG_DATA_HOME: &str = "XDG_DATA_HOME";

pub(super) fn home_directory() -> Option<PathBuf> {
    env::home_dir()
}

#[cfg(not(any(target_os = "macos", windows)))]
pub(super) fn xdg_data_home() -> Option<PathBuf> {
    env::var_os(XDG_DATA_HOME).map(PathBuf::from)
}

#[cfg(windows)]
pub(super) fn local_app_data() -> Option<PathBuf> {
    env::var_os("LOCALAPPDATA").map(PathBuf::from)
}

pub(super) fn clear_for_child(command: &mut Command) {
    command
        .env_clear()
        .env(PARENT_PID, std::process::id().to_string());
}

pub(super) fn set_worker_mode(command: &mut Command, tty: bool) {
    command.env(WORKER_MODE, if tty { "2" } else { "1" });
}

pub(super) fn worker_mode() -> Option<bool> {
    match env::var(WORKER_MODE).as_deref() {
        Ok("1") => Some(false),
        Ok("2") => Some(true),
        _ => None,
    }
}

#[cfg(test)]
pub(crate) fn test_image() -> Option<PathBuf> {
    env::var_os("KAKUJI_TEST_IMAGE").map(PathBuf::from)
}

#[cfg(test)]
pub(crate) fn test_registry() -> Option<(String, PathBuf)> {
    let endpoint = env::var("KAKUJI_TEST_REGISTRY").ok()?;
    let executable = env::var_os("KAKUJI_TEST_CLI")?;
    Some((endpoint, PathBuf::from(executable)))
}

#[cfg(all(test, not(any(target_os = "macos", windows))))]
pub(crate) fn set_test_data_home(command: &mut Command, directory: &std::path::Path) {
    command.env(XDG_DATA_HOME, directory).env_remove("HOME");
}
