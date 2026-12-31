//! The Docker archive is the durable source. A prepared image is a disposable
//! cache, shared by all named-image commands.
use std::collections::{BTreeMap, HashSet, btree_map::Entry};
use std::fs::File;
use std::io::{self, IsTerminal as _, Seek as _, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::Path;
use std::str::FromStr;

use super::store::{Staged, StagedEntry, create_directory, directory, regular, remove};
use super::{ImageReference, ImageStore};
use crate::diagnostic::{DiagnosticError, bail, ensure};
use crate::host::files;
use crate::host::policy::ArchiveReadHostPolicy;
use crate::host::policy::images::{
    ImageImportHostPolicy, ImageTagPublishHostPolicy, StoredArchivesReadHostPolicy,
};
use crate::host::process::{PrepareOutput, PrepareSource, prepare_worker, stage_archive};
use crate::image::archive::{Image, MAX_IMAGES, Manifest, Writer};
use crate::image::rootfs::MAX_CONTENT_BYTES;
use crate::image::{ImageError, ImageResult, prepared};

// Images can share compressed blobs but expand into separate root filesystems.
// Bound both the number of preparations and the sum of staged output bytes.
const MAX_TAGS: usize = 256;
// A stream can outlive the store lock. Keep a small set of archives open
// for the common case, independent of the number of tags for each file.
pub(crate) const MAX_OPEN_ARCHIVES: usize = 16;
const MAX_STAGED_BYTES: u64 = 2 * MAX_CONTENT_BYTES;

#[derive(Clone)]
pub(crate) enum ImageSelector {
    Tag(ImageReference),
    Repository(ImageReference),
}

fn tagged(name: &str) -> bool {
    name.rsplit('/').next().is_some_and(|s| s.contains(':'))
}

impl FromStr for ImageSelector {
    type Err = ImageError;

    fn from_str(name: &str) -> ImageResult<Self> {
        let image: ImageReference = name.parse()?;
        ensure!(!name.contains('@'), "Expected a repository name or tag");
        Ok(if tagged(name) {
            Self::Tag(image)
        } else {
            Self::Repository(image)
        })
    }
}

// Only finished entries can be linked or published. Preserve the format
// when adding a tag, and choose the destination name from that format.
struct StagedArchive<'a> {
    entry: StagedEntry<'a>,
}

struct StagedPreparedImage<'a> {
    entry: StagedEntry<'a>,
}

impl StagedArchive<'_> {
    fn link(&self) -> ImageResult<Self> {
        Ok(Self {
            entry: self.entry.link()?,
        })
    }

    fn publish(self, repository: &File, name: &ImageReference) -> ImageResult<()> {
        self.entry.publish(repository, &name.archive_name())
    }
}

impl StagedPreparedImage<'_> {
    fn link(&self) -> ImageResult<Self> {
        Ok(Self {
            entry: self.entry.link()?,
        })
    }

    fn reader(&self) -> ImageResult<File> {
        self.entry.reader()
    }

    fn publish(self, store: &ImageStore, name: &ImageReference) -> ImageResult<()> {
        self.entry.publish(&store.root, &name.cache_name())?;
        remove(&store.root, &name.marker_name())
    }
}

// Prepare everything before replacing any stored image. All temporary files
// live under the already-open store; tags share bytes through hard links.
struct Pending<'a> {
    tar: StagedArchive<'a>,
    cache: StagedPreparedImage<'a>,
    name: ImageReference,
}

impl<'a> Pending<'a> {
    fn prepare(
        executable: &Path,
        store: &'a ImageStore,
        tar: Staged<'a>,
        name: ImageReference,
    ) -> ImageResult<Self> {
        let tar = StagedArchive {
            entry: tar.finish()?,
        };
        let cache = prepare(executable, store, tar.entry.reader()?)?;
        Ok(Self { tar, cache, name })
    }

    fn alias(&self, name: ImageReference) -> ImageResult<Self> {
        Ok(Self {
            tar: self.tar.link()?,
            cache: self.cache.link()?,
            name,
        })
    }

    fn size(&self) -> ImageResult<u64> {
        Ok(self.tar.entry.size()? + self.cache.entry.size()?)
    }

    fn check(&self) -> ImageResult<()> {
        self.tar.entry.check()?;
        self.cache.entry.check()
    }

    fn publish(self, store: &ImageStore) -> ImageResult<()> {
        let dir = create_directory(&store.root, &self.name.repository_id())?;
        // On interruption an update marker makes the next reader
        // regenerate the cache from the surviving archive.
        store.mark(&self.name)?;
        self.tar.publish(&dir, &self.name)?;
        self.cache.publish(store, &self.name)
    }
}

fn prepare<'a>(
    executable: &Path,
    store: &'a ImageStore,
    source: File,
) -> ImageResult<StagedPreparedImage<'a>> {
    let cache = Staged::new(&store.root)?;
    let status = prepare_worker(
        executable,
        PrepareSource::Tar(source),
        PrepareOutput::Stream(cache.file.try_clone()?),
    )
    .map_err(ImageError::Host)?;
    ensure!(
        status.is_success(),
        "Image preparation failed with status {status}"
    );
    Ok(StagedPreparedImage {
        entry: cache.finish()?,
    })
}

pub(super) fn open_archive(archive: File) -> ImageResult<(Image, Manifest)> {
    let mut source = Image::open(archive)?;
    let Ok([manifest]) = <[Manifest; 1]>::try_from(source.manifests()?) else {
        bail!("Expected one image in the stored archive");
    };
    Ok((source, manifest))
}

pub(crate) fn load(
    host_policy: ImageImportHostPolicy,
    executable: &Path,
    progress: &mut dyn Write,
) -> ImageResult<Vec<String>> {
    match host_policy.source {
        ArchiveReadHostPolicy::File(file_host_policy) => {
            let archive = files::open(&file_host_policy)?;
            ImageStore::create()?.load(executable, archive, progress, Import::Archive)
        }
        ArchiveReadHostPolicy::Stdin => {
            let stdin = io::stdin().lock();
            ensure!(
                !stdin.is_terminal(),
                "Use -i FILE or pipe a Docker image archive to standard input"
            );
            ImageStore::create()?.load(executable, stdin, progress, Import::Archive)
        }
    }
}

pub(crate) fn publish(
    host_policy: ImageTagPublishHostPolicy,
    executable: &Path,
    archive: File,
    progress: &mut dyn Write,
) -> ImageResult<Vec<String>> {
    ImageStore::create()?.load(
        executable,
        archive,
        progress,
        Import::Build(&host_policy.tags),
    )
}

// Loading an archive explicitly delegates tag selection to its metadata.
// A build is narrower: only the caller's --tag values may be published.
enum Import<'a> {
    Archive,
    Build(&'a [String]),
}

impl Import<'_> {
    fn check(&self, tags: &[String]) -> ImageResult<()> {
        match self {
            Self::Archive => {}
            Self::Build(expected) => {
                ensure!(tags == *expected, "Built image tags differ from --tag")
            }
        }
        Ok(())
    }
}

#[cold]
#[track_caller]
fn missing_archive(name: impl std::fmt::Display) -> ImageError {
    ImageError::Diagnostic(DiagnosticError::new(format!(
        "No local archive for {name}. Pull or load it first"
    )))
}

type ArchiveId = (u64, u64);

fn archive_id(file: &File) -> io::Result<ArchiveId> {
    let stat = file.metadata()?;
    Ok((stat.dev(), stat.ino()))
}

// A process may have fewer available descriptors than our usual budget.
// Retry the lookup once without pins, still under the same store lock.
fn lookup_for_save<T>(
    pinned: &mut Option<BTreeMap<ArchiveId, File>>,
    read: impl Fn() -> ImageResult<T>,
) -> ImageResult<T> {
    match read() {
        Err(ImageError::Os(rustix::io::Errno::MFILE))
            if pinned.as_ref().is_some_and(|files| !files.is_empty()) =>
        {
            *pinned = None;
            read()
        }
        result => result,
    }
}

pub(crate) enum SaveOutput<'a> {
    Staged(&'a mut File),
    Stream(File),
}

fn export(
    output: &mut File,
    images: impl Iterator<Item = ImageResult<(Option<String>, File)>>,
) -> ImageResult<()> {
    let mut writer = Writer::new(output);
    for pair in images {
        let (tag, archive) = pair?;
        let (mut source, mut image) = open_archive(archive)?;
        image.repo_tags = tag.map(|tag| vec![tag]);
        writer.add(&mut source, image)?;
    }
    writer.finish()
}

pub(crate) fn save(
    host_policy: StoredArchivesReadHostPolicy,
    output: SaveOutput<'_>,
) -> ImageResult<()> {
    let Some(store) = ImageStore::existing()? else {
        // As in an empty store, report the first requested image without
        // creating any directories just to look it up.
        let Some(first) = host_policy.images.first() else {
            bail!("Expected at least one image to save")
        };
        return Err(match first {
            ImageSelector::Tag(name) => missing_archive(name),
            ImageSelector::Repository(repo) => missing_archive(repo.qualified_repository()),
        });
    };
    store.save(&host_policy.images, output)
}

enum Cache {
    Ready(File),
    Absent,
    Rebuild,
}

impl ImageStore {
    pub(super) fn install(
        &self,
        executable: &Path,
        name: &ImageReference,
        tar: Staged<'_>,
    ) -> ImageResult<File> {
        let staged = Pending::prepare(executable, self, tar, name.clone())?;
        let prepared = staged.cache.reader()?;
        let _lock = self.lock(true)?;
        staged.publish(self)?;
        Ok(prepared)
    }

    fn cache_state(&self, name: &ImageReference) -> ImageResult<Cache> {
        if self.marker(name)? {
            return Ok(Cache::Rebuild);
        }
        let Some(file) = self.cache(name)? else {
            return Ok(if self.archive(name)?.is_some() {
                Cache::Rebuild
            } else {
                Cache::Absent
            });
        };
        let mut signature = [0; prepared::MAGIC.len()];
        file.read_exact_at(&mut signature, 0)?;
        if signature == prepared::MAGIC {
            return Ok(Cache::Ready(file));
        }
        ensure!(
            signature[..7] == prepared::MAGIC[..7],
            "Invalid cached Kakuji image"
        );
        Ok(Cache::Rebuild)
    }

    // Return the open file whose header we checked. A malformed cache or
    // a failed lookup is never evidence of absence for --pull missing.
    pub(super) fn lookup(
        &self,
        executable: &Path,
        name: &ImageReference,
    ) -> ImageResult<Option<File>> {
        match self.cache_state(name)? {
            Cache::Ready(file) => return Ok(Some(file)),
            Cache::Absent => return Ok(None),
            Cache::Rebuild => {}
        }
        // Publication or another refresh may already have finished.
        let _lock = self.lock(true)?;
        match self.cache_state(name)? {
            Cache::Ready(file) => Ok(Some(file)),
            Cache::Absent => Ok(None),
            Cache::Rebuild => {
                let Some(source) = self.archive(name)? else {
                    // A first publication may stop after creating its marker
                    // but before publishing either file. Only an exclusive
                    // lock and confirmed absence of both make that a miss.
                    if self.marker(name)? && self.cache(name)?.is_none() {
                        remove(&self.root, &name.marker_name())?;
                        return Ok(None);
                    }
                    bail!(
                        "Unsupported Kakuji image format. Prepare or pull the image again with this version of Kakuji."
                    )
                };
                let staged = prepare(executable, self, source)?;
                let file = staged.reader()?;
                staged.publish(self, name)?;
                Ok(Some(file))
            }
        }
    }

    fn load(
        &self,
        executable: &Path,
        input: impl AsFd,
        progress: &mut dyn Write,
        import: Import<'_>,
    ) -> ImageResult<Vec<String>> {
        let staged = Staged::new(&self.root)?;
        // The decompressor needs only the descriptor. Unlink its scratch
        // file before starting it so cancellation does not keep the archive.
        let input_file = staged.file.try_clone()?;
        drop(staged);
        let archive = stage_archive(executable, input, input_file).map_err(ImageError::Host)?;
        let mut source = Image::open(archive)?;
        let mut pending = Vec::new();
        let mut staged_bytes = 0;
        let mut staged_images = 0;
        let mut tags = Vec::new();
        let mut seen = HashSet::new();
        for manifest in source.manifests()? {
            if !source.is_arm64(&manifest)? {
                continue;
            }
            ensure!(staged_images < MAX_IMAGES, "Too many images in the archive");
            let mut names = Vec::new();
            for tag in manifest.repo_tags.iter().flatten() {
                ensure!(tags.len() < MAX_TAGS, "Too many tags in the archive");
                let name = tag.parse::<ImageReference>()?;
                ensure!(tagged(tag), "Expected an image tag in RepoTags");
                ensure!(seen.insert(name.to_string()), "Duplicate image tag {tag}");
                let Some(tag) = name.tag() else {
                    bail!("Expected an image tag in RepoTags");
                };
                tags.push(tag);
                names.push(name);
            }
            let Some(last) = names.pop() else {
                bail!("Expected a tagged image in the Docker archive")
            };
            let _ = writeln!(
                progress,
                "Preparing image {}",
                names.first().unwrap_or(&last)
            );
            let mut tar = Staged::new(&self.root)?;
            let mut writer = Writer::new(&mut tar.file);
            writer.add(&mut source, manifest)?;
            writer.finish()?;
            let staged = Pending::prepare(executable, self, tar, last)?;
            staged_images += 1;
            staged_bytes += staged.size()?;
            ensure!(
                staged_bytes <= MAX_STAGED_BYTES,
                "Staged images exceed 32 GiB"
            );
            // Make every private link before renaming any of them. That
            // preserves existing tags on link failure and avoids intermittent
            // ENOENT from interleaving linkat and renameat on virtiofs.
            for name in names {
                pending.push(staged.alias(name)?);
            }
            pending.push(staged);
        }
        ensure!(
            !pending.is_empty(),
            "The archive does not contain a linux/arm64 image"
        );
        import.check(&tags)?;
        let _lock = self.lock(true)?;
        // Check the entire set before changing any published tag. Individual
        // entries are checked again immediately before rename.
        for staged in &pending {
            staged.check()?;
        }
        for staged in pending {
            staged.publish(self)?;
        }
        Ok(tags)
    }

    fn tags(&self, repository: &ImageReference) -> ImageResult<Vec<ImageReference>> {
        let repository_id = repository.repository_id();
        let mut tags = Vec::new();
        if let Some(dir) = directory(&self.root, &repository_id)? {
            for leaf in super::catalog::archives(&dir)? {
                let Some(file) = regular(&dir, &leaf)? else {
                    bail!("Missing stored archive")
                };
                let (_, image) = open_archive(file)?;
                for tag in image.repo_tags.into_iter().flatten() {
                    let name = tag.parse::<ImageReference>()?;
                    if !tag.contains('@')
                        && name.repository_id() == repository_id
                        && name.archive_name() == leaf
                    {
                        ensure!(
                            tags.len() < MAX_TAGS,
                            "Too many tags to save. Specify individual tags"
                        );
                        tags.push(name);
                    }
                }
            }
        }
        if tags.is_empty() {
            return Err(missing_archive(repository.qualified_repository()));
        }
        Ok(tags)
    }

    fn save(&self, images: &[ImageSelector], mut output: SaveOutput<'_>) -> ImageResult<()> {
        let lock = self.lock(false)?;
        let open = |name: &ImageReference| self.archive(name)?.ok_or_else(|| missing_archive(name));

        // Check names in argument order, then emit tags in canonical order.
        // A hard link needs no additional descriptor. Once we run out of
        // space, release all pins and keep the lock to assemble the tar.
        let mut names = BTreeMap::new();
        let mut pinned = Some(BTreeMap::new());
        for selection in images {
            let tags;
            let selected = match selection {
                ImageSelector::Tag(name) => std::slice::from_ref(name),
                ImageSelector::Repository(repo) => {
                    tags = lookup_for_save(&mut pinned, || self.tags(repo))?;
                    &tags
                }
            };
            for name in selected {
                let Entry::Vacant(entry) = names.entry(name.to_string()) else {
                    continue;
                };
                let file = lookup_for_save(&mut pinned, || open(name))?;
                let id = archive_id(&file)?;
                if let Some(files) = &mut pinned {
                    files.entry(id).or_insert(file);
                    if files.len() > MAX_OPEN_ARCHIVES {
                        pinned = None;
                    }
                }
                entry.insert((name.clone(), id));
                ensure!(names.len() <= MAX_TAGS, "Too many tags to save");
            }
        }
        if let Some(files) = pinned {
            drop(lock);
            let output: &mut File = match &mut output {
                SaveOutput::Staged(file) => file,
                SaveOutput::Stream(file) => file,
            };
            return export(
                output,
                names
                    .into_values()
                    .map(|(name, id)| Ok((name.tag(), files[&id].try_clone()?))),
            );
        }

        // More independent files than we can pin. Build a consistent tar
        // under the same shared lock, opening just one archive at a time.
        // For -o the destination already has a private staging file.
        let write = |output: &mut File| {
            export(
                output,
                names.values().map(|(name, id)| {
                    let file = open(name)?;
                    ensure!(
                        archive_id(&file)? == *id,
                        "Stored archive changed for {name}"
                    );
                    Ok((name.tag(), file))
                }),
            )
        };
        match output {
            SaveOutput::Staged(file) => write(file),
            SaveOutput::Stream(mut stream) => {
                let mut tar = tempfile::tempfile()?;
                write(&mut tar)?;
                drop(lock);
                tar.rewind()?;
                io::copy(&mut tar, &mut stream)?;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context as _;
    use std::fs;

    #[test]
    fn aliases_publish_the_archive_and_prepared_image_to_their_own_locations() -> anyhow::Result<()>
    {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        let store = ImageStore::at(root)?.context("missing store")?;
        let mut tar = Staged::new(&store.root)?;
        tar.file.write_all(b"archive")?;
        let mut cache = Staged::new(&store.root)?;
        cache.file.write_all(b"prepared image")?;
        let original = "app:one".parse::<ImageReference>()?;
        let alias = "other:two".parse::<ImageReference>()?;
        let staged = Pending {
            tar: StagedArchive {
                entry: tar.finish()?,
            },
            cache: StagedPreparedImage {
                entry: cache.finish()?,
            },
            name: original.clone(),
        };
        let linked = staged.alias(alias.clone())?;
        staged.publish(&store)?;
        linked.publish(&store)?;
        for name in [original, alias] {
            let archive = root.join(name.repository_id()).join(name.archive_name());
            assert_eq!(fs::read(archive)?, b"archive");
            assert_eq!(fs::read(root.join(name.cache_name()))?, b"prepared image");
            assert!(!store.marker(&name)?);
        }
        Ok(())
    }

    #[test]
    fn failed_alias_preparation_keeps_old_tags_and_cleans_private_links() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        let store = ImageStore::at(root)?.context("missing store")?;
        let old = "app:old".parse::<ImageReference>()?;
        let repo = root.join(old.repository_id());
        let archive = repo.join(old.archive_name());
        let cache = root.join(old.cache_name());
        {
            let staged = Staged::new(&store.root)?.finish()?;
            let source = fs::read_dir(root)?
                .next()
                .context("missing staged cache")??
                .path();
            fs::create_dir(&repo)?;
            fs::write(&archive, b"old archive")?;
            fs::write(&cache, b"old cache")?;
            let image = Pending {
                tar: StagedArchive {
                    entry: Staged::new(&store.root)?.finish()?,
                },
                cache: StagedPreparedImage { entry: staged },
                name: "app:new".parse()?,
            };
            let _pending = image.alias(old)?;
            // The next alias can still link its tar, but not its cache.
            fs::remove_file(source)?;
            assert!(image.alias("app:extra".parse()?).is_err());
        }
        assert_eq!(fs::read(archive)?, b"old archive");
        assert_eq!(fs::read(cache)?, b"old cache");
        assert_eq!(fs::read_dir(repo)?.count(), 1);
        assert_eq!(fs::read_dir(root)?.count(), 2);
        Ok(())
    }

    #[test]
    fn build_cannot_publish_an_unrequested_archive_tag() -> anyhow::Result<()> {
        let tags = ["team/app:dev".to_owned(), "team/app:latest".to_owned()];
        Import::Archive.check(&tags)?;
        Import::Build(&tags).check(&tags)?;
        assert!(Import::Build(&tags[..1]).check(&tags).is_err());
        assert!(Import::Build(&tags).check(&tags[..1]).is_err());
        assert!(Import::Build(&tags[..1]).check(&tags[1..]).is_err());
        Ok(())
    }

    #[test]
    fn only_an_absent_cache_and_archive_are_a_miss() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let store = ImageStore::at(dir)?.context("missing store")?;
        let image = "example:1".parse::<ImageReference>()?;
        assert!(matches!(store.cache_state(&image)?, Cache::Absent));
        let cache = dir.join(image.cache_name());
        for invalid in [b"broken!!".as_slice(), b"short"] {
            fs::write(&cache, invalid)?;
            assert!(store.cache_state(&image).is_err());
        }
        fs::write(&cache, prepared::MAGIC)?;
        assert!(matches!(store.cache_state(&image)?, Cache::Ready(_)));
        fs::write(&cache, b"KAKUJI\0\x01")?;
        assert!(matches!(store.cache_state(&image)?, Cache::Rebuild));
        fs::remove_file(&cache)?;
        fs::write(dir.join(image.marker_name()), [])?;
        assert!(matches!(store.cache_state(&image)?, Cache::Rebuild));
        fs::remove_file(dir.join(image.marker_name()))?;
        let repo = dir.join(image.repository_id());
        fs::create_dir(&repo)?;
        fs::write(repo.join(image.archive_name()), b"archive")?;
        assert!(matches!(store.cache_state(&image)?, Cache::Rebuild));
        Ok(())
    }

    #[test]
    fn interrupted_first_publication_recovers_only_when_both_files_are_absent() -> anyhow::Result<()>
    {
        let tmp = tempfile::tempdir()?;
        let store = ImageStore::at(tmp.path())?.context("missing store")?;
        let image = "example:1".parse::<ImageReference>()?;
        let worker = tmp.path().join("no-worker");
        let cache = tmp.path().join(image.cache_name());
        store.mark(&image)?;
        assert!(store.lookup(&worker, &image)?.is_none());
        assert!(!store.marker(&image)?);

        // An interrupted update of a legacy cache must not authorize a fetch.
        store.mark(&image)?;
        fs::write(&cache, b"broken!!")?;
        assert!(store.lookup(&worker, &image).is_err());
        assert!(store.marker(&image)?);
        assert_eq!(fs::read(&cache)?, b"broken!!");
        fs::remove_file(&cache)?;
        std::os::unix::fs::symlink("absent", &cache)?;
        assert!(store.lookup(&worker, &image).is_err());
        assert!(store.marker(&image)?);
        Ok(())
    }

    #[test]
    fn selection_distinguishes_tags_from_registry_ports() -> anyhow::Result<()> {
        for name in ["alpine", "localhost:5000/team/a", "[::1]:1234/app"] {
            assert!(matches!(name.parse()?, ImageSelector::Repository(_)));
            assert!(matches!(
                format!("{name}:1").parse()?,
                ImageSelector::Tag(_)
            ));
        }
        let digest = format!("app@sha256:{}", "ab".repeat(32));
        assert!(digest.parse::<ImageSelector>().is_err());
        Ok(())
    }
}
