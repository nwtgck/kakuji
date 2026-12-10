macro_rules! source {
    ($file:literal) => {
        include!(concat!(env!("KAKUJI_ARTIFACTS_DIR"), "/", $file));
    };
}

macro_rules! bytes {
    ($file:literal) => {
        include_bytes!(concat!(env!("KAKUJI_ARTIFACTS_DIR"), "/", $file))
    };
}

pub(crate) use {bytes, source};

pub(crate) const CPU_HELPER: &str = concat!(env!("KAKUJI_ARTIFACTS_DIR"), "/kakuji-cpu");
