use std::path::PathBuf;

use anyhow::Context as _;

use super::environment;

// Keep Kakuji's persistent data in one per-user directory so users can find,
// back up, or remove it as a unit. On Linux, XDG_DATA_HOME relocates that
// entire tree. We deliberately depart from XDG's config, data, and state
// split. The platform's application-data location keeps the home directory
// free of another top-level dot-directory.
pub(crate) fn persistent() -> anyhow::Result<PathBuf> {
    #[cfg(target_os = "macos")]
    let base = environment::home_directory().map(|home| home.join("Library/Application Support"));
    #[cfg(windows)]
    let base = environment::local_app_data().filter(|path| path.is_absolute());
    #[cfg(not(any(target_os = "macos", windows)))]
    let base = xdg_data_base(environment::xdg_data_home(), environment::home_directory);

    Ok(base
        .context("Locating the per-user Kakuji data directory")?
        .join("kakuji"))
}

#[cfg(any(test, not(any(target_os = "macos", windows))))]
fn xdg_data_base(xdg: Option<PathBuf>, home: impl FnOnce() -> Option<PathBuf>) -> Option<PathBuf> {
    xdg.filter(|path| path.is_absolute())
        .or_else(|| home().map(|path| path.join(".local/share")))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn absolute_xdg_data_home_overrides_the_home_directory() {
        let base = xdg_data_base(Some(PathBuf::from("/sandbox/data")), || None);
        assert_eq!(base, Some(PathBuf::from("/sandbox/data")));
    }

    #[test]
    fn missing_empty_or_relative_xdg_paths_use_the_home_directory() {
        for xdg in [None, Some(PathBuf::new()), Some(PathBuf::from("relative"))] {
            let base = xdg_data_base(xdg, || Some(PathBuf::from("/home/guest")));
            assert_eq!(base, Some(PathBuf::from("/home/guest/.local/share")));
        }
    }
}
