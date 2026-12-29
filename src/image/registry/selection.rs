//! The only production path from a named lookup to a registry request.
//! A store can read, rebuild and publish local files. A download can fetch
//! exactly one reference. The worker receives neither of these handles.
use super::{ImageReference, ImageStore, client, store::Staged, transfer};
use crate::diagnostic::bail;
use crate::host::policy::images::{NamedImageHostPolicy, RegistryFetchHostPolicy};
use crate::image::{BuildImage, ImageResult};
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

enum LookupDecision<T> {
    Local(T),
    Download,
    NotStored,
}

impl RegistryFetchHostPolicy {
    pub(crate) fn for_image(self, reference: ImageReference) -> NamedImageHostPolicy {
        NamedImageHostPolicy {
            reference,
            fetch: self,
        }
    }
}

// A missing image is a successful lookup. A read or cache repair error
// never grants a network request, even when downloads are conditional.
fn decide<T, E>(
    host_policy: RegistryFetchHostPolicy,
    lookup: impl FnOnce() -> Result<Option<T>, E>,
) -> Result<LookupDecision<T>, E> {
    let absent = match host_policy {
        RegistryFetchHostPolicy::Refresh => return Ok(LookupDecision::Download),
        RegistryFetchHostPolicy::IfMissing => LookupDecision::Download,
        RegistryFetchHostPolicy::LocalOnly => LookupDecision::NotStored,
    };
    match lookup() {
        Err(error) => Err(error),
        Ok(Some(file)) => Ok(LookupDecision::Local(file)),
        Ok(None) => Ok(absent),
    }
}

struct AcquiredImage {
    store: ImageStore,
    image: ImageReference,
    prepared: File,
    digest: Option<String>,
}

fn acquire(
    host_policy: NamedImageHostPolicy,
    executable: &Path,
    progress: &mut dyn Write,
) -> ImageResult<AcquiredImage> {
    let NamedImageHostPolicy {
        reference: image,
        fetch: fetch_host_policy,
    } = host_policy;
    let mut existing = None;
    let decision = decide(fetch_host_policy, || -> ImageResult<_> {
        let Some(store) = ImageStore::existing()? else {
            return Ok(None);
        };
        if let Some(file) = store.lookup(executable, &image)? {
            return Ok(Some((store, file)));
        }
        // Keep the same directory if a miss authorizes publication.
        existing = Some(store);
        Ok(None)
    })?;
    let request = match decision {
        LookupDecision::Local((store, file)) => {
            return Ok(AcquiredImage {
                store,
                image,
                prepared: file,
                digest: None,
            });
        }
        LookupDecision::NotStored => bail!("Image is not stored locally: {image}"),
        LookupDecision::Download => AuthorizedDownload(image),
    };
    let store = match existing {
        Some(store) => store,
        None => ImageStore::create()?,
    };
    let registry = client::Registry::new(&request)?;
    let (digest, prepared) = pull_from(&request, &store, executable, &registry, progress)?;
    Ok(AcquiredImage {
        store,
        image: request.0,
        prepared,
        digest: Some(digest),
    })
}

pub(crate) fn pull(
    host_policy: NamedImageHostPolicy,
    executable: &Path,
    progress: &mut dyn Write,
) -> ImageResult<(ImageReference, Option<String>)> {
    let acquired = acquire(host_policy, executable, progress)?;
    Ok((acquired.image, acquired.digest))
}

pub(crate) fn resolve(
    host_policy: NamedImageHostPolicy,
    executable: &Path,
) -> ImageResult<(ImageReference, File)> {
    let acquired = acquire(host_policy, executable, &mut io::stderr())?;
    Ok((acquired.image, acquired.prepared))
}

pub(crate) fn base(
    host_policy: NamedImageHostPolicy,
    executable: &Path,
    progress: &mut dyn Write,
) -> ImageResult<BuildImage> {
    let AcquiredImage {
        store, image: name, ..
    } = acquire(host_policy, executable, progress)?;
    // A publisher may have replaced the tag since lookup. Pin both
    // files from one committed version, then release the store lock.
    let (archive, prepared) = {
        let _lock = store.lock(false)?;
        if store.marker(&name)? {
            bail!("Incomplete base image update for {name}")
        }
        let Some(archive) = store.archive(&name)? else {
            bail!("No local archive for {name}")
        };
        let Some(prepared) = store.cache(&name)? else {
            bail!("Missing base image cache for {name}")
        };
        (archive, prepared)
    };
    let (source, manifest) = transfer::open_archive(archive)?;
    BuildImage::from_base(source, manifest, prepared)
}

// The client can only be called with a request issued by acquire() after
// the fetch decision. Never pass it the broader store or CLI selection.
pub(super) struct AuthorizedDownload(ImageReference);

impl AuthorizedDownload {
    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn for_test(image: ImageReference) -> Self {
        Self(image)
    }

    pub(super) fn reference(&self) -> &ImageReference {
        &self.0
    }
}

pub(super) fn pull_from(
    request: &AuthorizedDownload,
    store: &ImageStore,
    executable: &Path,
    registry: &client::Registry,
    progress: &mut dyn Write,
) -> ImageResult<(String, File)> {
    let mut staged = Staged::new(&store.root)?;
    let reference = request.reference();
    let _ = writeln!(progress, "Pulling {reference}");
    let digest = registry.download(request, &mut staged.file, progress)?;
    let _ = writeln!(progress, "Preparing image {reference}");
    let prepared = store.install(executable, reference, staged)?;
    Ok((digest, prepared))
}

#[cfg(test)]
mod tests {
    use super::{LookupDecision, RegistryFetchHostPolicy, decide};

    #[test]
    fn forced_download_skips_local_lookup() {
        let action = decide(
            RegistryFetchHostPolicy::Refresh,
            || -> Result<Option<()>, ()> { panic!("refresh inspected the cache") },
        );
        assert!(matches!(action, Ok(LookupDecision::Download)));
    }

    #[test]
    fn only_confirmed_absence_uses_the_miss_action() {
        for fetch_host_policy in [
            RegistryFetchHostPolicy::IfMissing,
            RegistryFetchHostPolicy::LocalOnly,
        ] {
            assert!(matches!(
                decide(fetch_host_policy, || Err::<Option<()>, _>("read error")),
                Err("read error")
            ));
        }
        for fetch_host_policy in [
            RegistryFetchHostPolicy::IfMissing,
            RegistryFetchHostPolicy::LocalOnly,
        ] {
            assert!(matches!(
                decide(fetch_host_policy, || Ok::<_, ()>(Some(42))),
                Ok(LookupDecision::Local(42))
            ));
        }
        let absent = || Ok::<Option<()>, ()>(None);
        assert!(matches!(
            decide(RegistryFetchHostPolicy::IfMissing, absent),
            Ok(LookupDecision::Download)
        ));
        assert!(matches!(
            decide(RegistryFetchHostPolicy::LocalOnly, absent),
            Ok(LookupDecision::NotStored)
        ));
    }
}
