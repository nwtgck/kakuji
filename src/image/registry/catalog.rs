//! Enumerate the store from its own archives. Never use a path supplied by
//! archive metadata to decide which local files to remove.
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use super::reference::digest_hex;
use super::transfer::open_archive;
use super::{ImageReference, ImageStore, Selection};
use crate::diagnostic::{bail, ensure};
use crate::image::ImageResult;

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
    legacy: BTreeSet<PathBuf>,
}

fn hex(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hashed_file(path: &Path, extension: &str) -> bool {
    path.extension().is_some_and(|s| s == extension)
        && path
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.len() == 64 && hex(s))
}

pub(super) fn archive_paths(repository: &Path) -> ImageResult<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for item in fs::read_dir(repository)? {
        let item = item?;
        let path = item.path();
        if item.file_type()?.is_file() && hashed_file(&path, "tar") {
            paths.push(path);
        }
    }
    Ok(paths)
}

impl ImageStore {
    fn read_entry(&self, path: &Path) -> ImageResult<Entry> {
        let (mut image, manifest) = open_archive(path)?;
        let created = image.created(&manifest)?;
        // Both pull and load normalize member names. Reading the config above
        // verified the hash against the original configuration bytes.
        let Some(id) = manifest.config.strip_prefix("blobs/sha256/") else {
            bail!("Missing config digest in {}", path.display());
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
                if self.archive(&name) == path {
                    matched = Some(name);
                    break;
                }
            }
            let Some(name) = matched else {
                bail!("No matching image tag in {}", path.display());
            };
            (name, None)
        };
        ensure!(
            self.archive(&name) == path,
            "Mismatched image reference in {}",
            path.display()
        );
        let metadata = LocalImage {
            repository: name.familiar_name(),
            tag: name.tag().map(|_| name.selector.clone()),
            digest,
            id: id.to_owned(),
            created,
            size: path.metadata()?.len(),
        };
        Ok(Entry { name, metadata })
    }

    // Called with the publication lock held. Only inspect the two levels
    // of hashed paths written by the store, skipping staging directories.
    fn catalog(&self) -> ImageResult<Catalog> {
        let mut catalog = Catalog::default();
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let path = entry.path();
            let kind = entry.file_type()?;
            if kind.is_file() && hashed_file(&path, "kakuji") {
                catalog.legacy.insert(path);
            }
            if !kind.is_dir()
                || !entry
                    .file_name()
                    .to_str()
                    .is_some_and(|s| s.len() == 64 && hex(s))
            {
                continue;
            }
            for archive in archive_paths(&entry.path())? {
                catalog.entries.push(self.read_entry(&archive)?);
            }
        }
        for item in &catalog.entries {
            catalog.legacy.remove(&self.path(&item.name));
        }
        Ok(catalog)
    }

    pub(crate) fn list(&self, filter: Option<&Selection>) -> ImageResult<(Vec<LocalImage>, usize)> {
        if !self.directory.try_exists()? {
            return Ok((vec![], 0));
        }
        let lock = fs::File::open(&self.directory)?;
        lock.lock_shared()?;
        let catalog = self.catalog()?;
        let mut rows = Vec::new();
        for item in catalog.entries {
            let include = match filter {
                None => true,
                Some(Selection::Tag(name)) => name == &item.name,
                Some(Selection::Repository(name)) => {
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

    pub(crate) fn remove(&self, requests: &[String], force: bool) -> ImageResult<Vec<String>> {
        ensure!(self.directory.try_exists()?, "No local images");
        let _lock = self.lock()?;
        let catalog = self.catalog()?;
        let mut selected = BTreeMap::new();
        // Resolve every argument before changing the store. In particular,
        // removing one reference must not make an ambiguous ID unambiguous.
        for request in requests {
            let name = request.parse::<ImageReference>()?;
            let path = self.path(&name);
            let exact = catalog.entries.iter().find(|entry| entry.name == name);
            let prefix = request.strip_prefix("sha256:").unwrap_or(request);
            let ids: Vec<_> = catalog
                .entries
                .iter()
                .filter(|e| hex(prefix) && e.metadata.id.starts_with(prefix))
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
                selected.insert(name.to_string(), (name, Some(&entry.metadata.id)));
            } else {
                ensure!(
                    catalog.legacy.contains(&path) && !self.archive(&name).try_exists()?,
                    "No such image: {request}"
                );
                selected.insert(name.to_string(), (name, None));
            }
        }
        let mut messages = vec![];
        let mut removed_ids = BTreeSet::new();
        let mut directories = BTreeSet::new();
        for (name, id) in selected.values() {
            let cache = self.path(name);
            if cache.try_exists()? {
                fs::remove_file(&cache)?;
            }
            if let Some(id) = id {
                let archive = self.archive(name);
                fs::remove_file(&archive)?;
                if let Some(directory) = archive.parent() {
                    directories.insert(directory.to_owned());
                }
                removed_ids.insert(id);
            }
            let marker = cache.with_extension("updating");
            if marker.try_exists()? {
                fs::remove_file(marker)?;
            }
            messages.push(format!("Untagged: {}", name.familiar()));
        }
        for directory in directories {
            match fs::remove_dir(directory) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {}
                Err(e) => return Err(e.into()),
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
            directory: dir.path().to_owned(),
        };
        let first = store.path(&"demo:1".parse()?);
        let second = store.path(&"demo:2".parse()?);
        fs::write(&first, b"KAKUJI\0\x01")?;
        fs::write(&second, b"KAKUJI\0\x01")?;
        let (images, unknown) = store.list(None)?;
        assert!(images.is_empty());
        assert_eq!(unknown, 2);
        assert!(store.remove(&["demo".to_string()], true).is_err());
        assert_eq!(
            store.remove(&["demo:1".to_owned()], false)?,
            ["Untagged: demo:1"]
        );
        assert!(!first.exists() && second.is_file());
        Ok(())
    }
}
