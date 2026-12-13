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

#[cfg(test)]
pub(crate) const DIRECTORY: &str = env!("KAKUJI_ARTIFACTS_DIR");
