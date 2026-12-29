//! Launcher access to the host image store, registries and build inputs.
//! The worker gets selected file descriptors. No guest gets these grants.
use super::{ArchiveReadHostPolicy, FileReadHostPolicy};
use crate::host::disk::DiskFs;
use crate::image::registry::{ImageReference, ImageRemovalTarget, ImageSelector};
use std::path::PathBuf;

/// One reference in the host store. A local archive can rebuild its
/// prepared cache even if access to the registry is disabled.
pub(crate) struct NamedImageHostPolicy {
    pub(crate) reference: ImageReference,
    pub(crate) fetch: RegistryFetchHostPolicy,
}

/// A fetch includes publication under the selected reference. For a build
/// this grant is consumed once, by the first non-scratch base image.
pub(crate) enum RegistryFetchHostPolicy {
    /// Never contact a registry.
    LocalOnly,
    /// Only after successful lookup finds neither a cache nor an archive.
    IfMissing,
    /// Replace the stored image without reading it first.
    Refresh,
}

/// Read the whole local catalog, including config metadata.
pub(crate) struct ImageCatalogReadHostPolicy;

/// Read the local catalog and remove the selected files and empty repositories.
pub(crate) struct ImageRemovalHostPolicy {
    pub(crate) images: Vec<ImageRemovalTarget>,
    /// A unique image ID can remove all its references.
    pub(crate) all_references: bool,
}

/// Read one archive and publish its validated linux/arm64 tags in the store.
pub(crate) struct ImageImportHostPolicy {
    pub(crate) source: ArchiveReadHostPolicy,
}

/// Read only the stored archives selected by tag or repository.
pub(crate) struct StoredArchivesReadHostPolicy {
    pub(crate) images: Vec<ImageSelector>,
}

/// Publish a built image only under these tags, independent of archive input.
pub(crate) struct ImageTagPublishHostPolicy {
    pub(crate) tags: Vec<String>,
}

/// Read build instructions and, for a directory, ignore rules and selected
/// COPY sources beneath the opened root. RUN never receives this directory.
pub(crate) enum BuildContextReadHostPolicy {
    Stdin,
    Directory {
        root: PathBuf,
        dockerfile: DockerfileReadHostPolicy,
    },
}

pub(crate) enum DockerfileReadHostPolicy {
    InContext,
    Stdin,
    /// Explicit host path, which may be outside the context.
    File(FileReadHostPolicy),
}

/// Reusable for each layer. An isolated step has a fresh temporary disk,
/// detached input, diagnostics on stderr and no host shares or network.
/// A different kind of step must be handled by both the preview and launcher.
#[derive(Clone, Copy)]
pub(crate) enum BuildStepHostPolicy {
    Isolated {
        disk_bytes: u64,
        disk_fs: DiskFs,
        memory: Option<u64>,
    },
}
