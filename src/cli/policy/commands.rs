//! Only the command-specific combinations live here. Host permissions
//! are declared independently of CLI syntax in host::policy.
#[cfg(unix)]
use crate::control::Endpoint;
#[cfg(unix)]
use crate::host::policy::{
    AccelerationHostPolicy, GuiListenerHostPolicy, NetworkHostPolicy, StdioHostPolicy,
    images::{
        BuildContextReadHostPolicy, BuildStepHostPolicy, ImageTagPublishHostPolicy,
        NamedImageHostPolicy, RegistryFetchHostPolicy, StoredArchivesReadHostPolicy,
    },
    links::LinksHostPolicy,
    mount::SharesHostPolicy,
    session::{EnvironmentFilesHostPolicy, SessionRegistrationHostPolicy},
    storage::{LocalImageHostPolicy, StorageHostPolicy},
};
use crate::host::policy::{ArchiveReadHostPolicy, ArchiveWriteHostPolicy, EnvironmentHostPolicy};
#[cfg(windows)]
use crate::host::{
    policy::{FileCreateHostPolicy, FileReadHostPolicy},
    volume::UpperFs,
};

#[cfg(unix)]
pub(in crate::cli) enum RunImageHostPolicy {
    Local(LocalImageHostPolicy),
    Stored(NamedImageHostPolicy),
    Empty,
}

#[cfg(unix)]
pub(in crate::cli) enum MainStreamHostPolicy {
    Attached(StdioHostPolicy),
    ControlStream,
    NetworkStream,
    Idle,
}

#[cfg(unix)]
pub(in crate::cli) struct RunHostPolicy {
    pub image: RunImageHostPolicy,
    pub environment: EnvironmentHostPolicy,
    pub streams: MainStreamHostPolicy,
    pub control: Option<Endpoint>,
    pub gui: Option<GuiListenerHostPolicy>,
    pub acceleration: AccelerationHostPolicy,
    pub memory: Option<u64>,
    pub storage: StorageHostPolicy,
    pub shares: SharesHostPolicy,
    pub network: NetworkHostPolicy,
    pub links: Option<LinksHostPolicy>,
}

#[cfg(unix)]
pub(in crate::cli) struct ContainerRunHostPolicy {
    pub image: NamedImageHostPolicy,
    pub registration: SessionRegistrationHostPolicy,
    pub streams: StdioHostPolicy,
    pub files: EnvironmentFilesHostPolicy,
    pub environment: EnvironmentHostPolicy,
    pub shares: SharesHostPolicy,
    pub network: NetworkHostPolicy,
    pub storage: StorageHostPolicy,
}

#[cfg(windows)]
pub(in crate::cli) struct RunHostPolicy {
    pub environment: EnvironmentHostPolicy,
    pub memory: Option<u64>,
    pub disk: Option<u64>,
    pub disk_fs: UpperFs,
    pub event_log: Option<FileCreateHostPolicy>,
    pub profile: Option<FileCreateHostPolicy>,
    pub source: FileReadHostPolicy,
}

pub(in crate::cli) enum PrepareSourceHostPolicy {
    Archive(ArchiveReadHostPolicy),
    #[cfg(unix)]
    Stored(NamedImageHostPolicy),
}

pub(in crate::cli) struct PrepareHostPolicy {
    pub input: PrepareSourceHostPolicy,
    pub output: ArchiveWriteHostPolicy,
}

#[cfg(unix)]
pub(in crate::cli) struct ImageBuildHostPolicy {
    pub context: BuildContextReadHostPolicy,
    pub base: RegistryFetchHostPolicy,
    pub step: BuildStepHostPolicy,
    pub publication: ImageTagPublishHostPolicy,
}

#[cfg(unix)]
pub(in crate::cli) struct ImageExportHostPolicy {
    pub source: StoredArchivesReadHostPolicy,
    pub output: ArchiveWriteHostPolicy,
}

/// Write the built-in specification to stdout without connecting to a guest.
#[cfg(unix)]
pub(in crate::cli) struct ControlSpecHostPolicy;
