// The standalone kernel translator is built with rustc outside Cargo.
#[cfg(not(kakuji_probe))]
pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");

macro_rules! artifact_path {
    ($file:literal) => {
        concat!(env!("KAKUJI_ARTIFACTS_DIR"), "/", $file)
    };
}

macro_rules! bytes {
    ($file:literal) => {
        include_bytes!($crate::artifacts::artifact_path!($file))
    };
}

pub(crate) use {artifact_path, bytes};

#[cfg(all(test, not(kakuji_probe)))]
pub(crate) const DIRECTORY: &str = env!("KAKUJI_ARTIFACTS_DIR");
