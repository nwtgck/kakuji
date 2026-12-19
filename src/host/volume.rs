use std::fs::File;

pub(crate) enum ImageSource {
    Local {
        file: Option<File>,
        idle: bool,
    },
    #[cfg(unix)]
    Streaming(File),
}

pub(crate) struct Disks {
    pub(crate) raw: Option<&'static str>,
    pub(crate) upper: &'static str,
    pub(crate) mode: DiskMode,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum DiskMode {
    Temporary,
    Persistent,
    Build,
    InPlace,
}
