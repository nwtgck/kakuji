//! Enumerate the store from its own archives. Never use a path supplied by
//! archive metadata to decide which local files to remove.
use rustix::fs::{self, AtFlags, FileType};
use rustix::io::Errno;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::str::FromStr;

use super::store::{self, directory, regular};

use super::reference::digest_hex;
use super::transfer::open_archive;
use super::{ImageReference, ImageSelector, ImageStore};
use crate::diagnostic::{bail, ensure};
use crate::host::policy::images::{ImageCatalogReadHostPolicy, ImageRemovalHostPolicy};
use crate::image::{ImageError, ImageResult};

pub(crate) struct LocalImage {
    pub(crate) repository: String,
    pub(crate) tag: Option<String>,
    pub(crate) digest: Option<String>,
    pub(crate) id: String,
    pub(crate) created: Option<String>,
    pub(crate) size: u64,
}

struct Entry {
    name: ImageReference,
    metadata: LocalImage,
}

#[derive(Default)]
struct Catalog {
    entries: Vec<Entry>,
    // A prepared-only store has irreversible filename hashes and no config
    // IDs. An exact user-supplied name can still identify one of those files.
    legacy: BTreeSet<String>,
}

fn hex(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hash(name: &str) -> bool {
    name.len() == 64 && hex(name)
}

fn hashed_file(name: &str, suffix: &str) -> bool {
    name.strip_suffix(suffix).is_some_and(hash)
}

// Only use directory entries as single components under pinned directories.
fn kind(dir: &File, name: &str) -> ImageResult<FileType> {
    let stat = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    Ok(FileType::from_raw_mode(stat.st_mode))
}

pub(super) fn archives(repository: &File) -> ImageResult<Vec<String>> {
    let mut names = Vec::new();
    for item in fs::Dir::read_from(repository)? {
        let item = item?;
        if let Ok(name) = item.file_name().to_str()
            && hashed_file(name, ".tar")
            && kind(repository, name)? == FileType::RegularFile
        {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

// An unqualified hex name may denote either a repository or a unique
// image ID prefix. Keep its spelling, but validate it before opening storage.
#[derive(Clone)]
pub(crate) struct ImageRemovalTarget {
    request: String,
    image: ImageReference,
}

impl FromStr for ImageRemovalTarget {
    type Err = ImageError;

    fn from_str(request: &str) -> ImageResult<Self> {
        Ok(Self {
            request: request.into(),
            image: request.parse()?,
        })
    }
}

impl ImageRemovalTarget {
    pub(crate) fn request(&self) -> &str {
        &self.request
    }

    pub(crate) fn id_prefix(&self) -> Option<&str> {
        let prefix = self
            .request
            .strip_prefix("sha256:")
            .unwrap_or(&self.request);
        hex(prefix).then_some(prefix)
    }
}

pub(crate) fn list(
    _host_policy: ImageCatalogReadHostPolicy,
    filter: Option<&ImageSelector>,
) -> ImageResult<(Vec<LocalImage>, usize)> {
    match ImageStore::existing()? {
        Some(store) => store.list(filter),
        None => Ok((vec![], 0)),
    }
}

pub(crate) fn remove(host_policy: ImageRemovalHostPolicy) -> ImageResult<Vec<String>> {
    let Some(store) = ImageStore::existing()? else {
        bail!("No local images")
    };
    store.remove(host_policy.images, host_policy.all_references)
}

impl ImageStore {
    fn read_entry(dir: &File, repo: &str, leaf: &str) -> ImageResult<Entry> {
        let Some(file) = regular(dir, leaf)? else {
            bail!("Missing image archive {leaf}")
        };
        let size = file.metadata()?.len();
        let valid =
            |image: &ImageReference| image.archive_name() == leaf && image.repository_id() == repo;
        let (mut image, manifest) = open_archive(file)?;
        let created = image.created(&manifest)?;
        // Both pull and load normalize member names. Reading the config above
        // verified the hash against the original configuration bytes.
        let Some(id) = manifest.config.strip_prefix("blobs/sha256/") else {
            bail!("Missing config digest in {leaf}");
        };
        let (name, digest) = if let Some(origin) = manifest.kakuji_pull {
            let name = origin.reference.parse::<ImageReference>()?;
            digest_hex(&origin.digest)?;
            ensure!(
                !name.selector.starts_with("sha256:") || name.selector == origin.digest,
                "Mismatched registry digest"
            );
            (name, Some(origin.digest))
        } else {
            // One archived image can be hard-linked under multiple tags.
            let mut matched = None;
            for tag in manifest.repo_tags.into_iter().flatten() {
                let name = tag.parse::<ImageReference>()?;
                if valid(&name) {
                    matched = Some(name);
                    break;
                }
            }
            let Some(name) = matched else {
                bail!("No matching image tag in {leaf}");
            };
            (name, None)
        };
        ensure!(valid(&name), "Mismatched image reference in {leaf}");
        let metadata = LocalImage {
            repository: name.familiar_name(),
            tag: name.tag().map(|_| name.selector.clone()),
            digest,
            id: id.to_owned(),
            created,
            size,
        };
        Ok(Entry { name, metadata })
    }

    // Called with the publication lock held. Only inspect the two levels
    // of hashed paths written by the store, skipping staging directories.
    fn catalog(&self) -> ImageResult<Catalog> {
        let mut catalog = Catalog::default();
        for entry in fs::Dir::read_from(&self.root)? {
            let entry = entry?;
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            if hashed_file(name, ".kakuji") && kind(&self.root, name)? == FileType::RegularFile {
                catalog.legacy.insert(name.to_owned());
            }
            if !hash(name) || kind(&self.root, name)? != FileType::Directory {
                continue;
            }
            let Some(repo) = directory(&self.root, name)? else {
                bail!("Missing image repository {name}")
            };
            for archive in archives(&repo)? {
                catalog
                    .entries
                    .push(Self::read_entry(&repo, name, &archive)?);
            }
        }
        for item in &catalog.entries {
            catalog.legacy.remove(&item.name.cache_name());
        }
        Ok(catalog)
    }

    fn list(&self, filter: Option<&ImageSelector>) -> ImageResult<(Vec<LocalImage>, usize)> {
        let _lock = self.lock(false)?;
        let catalog = self.catalog()?;
        let mut rows = Vec::new();
        for item in catalog.entries {
            let include = match filter {
                None => true,
                Some(ImageSelector::Tag(name)) => name == &item.name,
                Some(ImageSelector::Repository(name)) => {
                    name.repository == item.name.repository && name.registry == item.name.registry
                }
            };
            if include {
                rows.push(item.metadata);
            }
        }
        rows.sort_by(|a, b| {
            b.created
                .cmp(&a.created)
                .then_with(|| a.repository.cmp(&b.repository))
                .then_with(|| a.tag.cmp(&b.tag))
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok((rows, catalog.legacy.len()))
    }

    fn remove(&self, requests: Vec<ImageRemovalTarget>, force: bool) -> ImageResult<Vec<String>> {
        let _lock = self.lock(true)?;
        let catalog = self.catalog()?;
        let mut selected = BTreeMap::new();
        // Resolve every argument before changing the store. In particular,
        // removing one reference must not make an ambiguous ID unambiguous.
        for selection in requests {
            let name = &selection.image;
            let request = selection.request();
            let path = name.cache_name();
            let exact = catalog.entries.iter().find(|entry| &entry.name == name);
            let prefix = selection.id_prefix();
            let ids: Vec<_> = catalog
                .entries
                .iter()
                .filter(|e| prefix.is_some_and(|p| e.metadata.id.starts_with(p)))
                .collect();
            if let Some(first) = ids.first() {
                ensure!(
                    exact.is_none()
                        && !catalog.legacy.contains(&path)
                        && ids.iter().all(|e| e.metadata.id == first.metadata.id),
                    "Ambiguous image ID {request}"
                );
                ensure!(
                    force || ids.len() == 1,
                    "Image {request} has multiple references. Specify a tag or use --force"
                );
                for entry in ids {
                    selected.insert(
                        entry.name.to_string(),
                        (entry.name.clone(), Some(&entry.metadata.id)),
                    );
                }
            } else if let Some(entry) = exact {
                selected.insert(
                    name.to_string(),
                    (selection.image, Some(&entry.metadata.id)),
                );
            } else {
                ensure!(
                    catalog.legacy.contains(&path) && self.archive(name)?.is_none(),
                    "No such image: {request}"
                );
                selected.insert(name.to_string(), (selection.image, None));
            }
        }
        let mut messages = vec![];
        let mut removed_ids = BTreeSet::new();
        let mut directories = BTreeSet::new();
        for (name, id) in selected.values() {
            store::remove(&self.root, &name.cache_name())?;
            if let Some(id) = id {
                let repo = name.repository_id();
                let Some(dir) = directory(&self.root, &repo)? else {
                    bail!("Missing image repository {repo}")
                };
                fs::unlinkat(&dir, name.archive_name(), AtFlags::empty())?;
                directories.insert(repo);
                removed_ids.insert(id);
            }
            store::remove(&self.root, &name.marker_name())?;
            messages.push(format!("Untagged: {}", name.familiar()));
        }
        for directory in directories {
            match fs::unlinkat(&self.root, directory, AtFlags::REMOVEDIR) {
                Ok(()) | Err(Errno::NOTEMPTY) => {}
                Err(e) => return Err(ImageError::Os(e)),
            }
        }
        for id in removed_ids {
            if !catalog
                .entries
                .iter()
                .any(|e| &e.metadata.id == *id && !selected.contains_key(&e.name.to_string()))
            {
                messages.push(format!("Deleted: sha256:{id}"));
            }
        }
        Ok(messages)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_images_can_only_be_removed_by_the_correct_name() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ImageStore {
            root: File::open(dir.path())?,
        };
        let first = dir
            .path()
            .join("demo:1".parse::<ImageReference>()?.cache_name());
        let second = dir
            .path()
            .join("demo:2".parse::<ImageReference>()?.cache_name());
        std::fs::write(&first, b"KAKUJI\0\x01")?;
        std::fs::write(&second, b"KAKUJI\0\x01")?;
        let (images, unknown) = store.list(None)?;
        assert!(images.is_empty());
        assert_eq!(unknown, 2);
        assert!(store.remove(vec!["demo".parse()?], true).is_err());
        assert_eq!(
            store.remove(vec!["demo:1".parse()?], false)?,
            ["Untagged: demo:1"]
        );
        assert!(!first.exists() && second.is_file());
        Ok(())
    }
}
