//! The Docker archive is the durable source. A prepared image is a disposable
//! cache, shared by all named-image commands.
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use flate2::read::MultiGzDecoder;
use tempfile::TempDir;

use super::{ImageReference, ImageStore};
use crate::diagnostic::{bail, ensure};
use crate::host::process::{PrepareOutput, PrepareSource, prepare_worker};
use crate::image::archive::{Image, MAX_ARCHIVE_BYTES, MAX_IMAGES, Manifest, Writer};
use crate::image::rootfs::MAX_CONTENT_BYTES;
use crate::image::{ImageError, ImageResult, prepared, sha256::Sha256};

// Images can share compressed blobs but expand into separate root filesystems.
// Bound both the number of preparations and the sum of staged output bytes.
const MAX_TAGS: usize = 256;
const MAX_STAGED_BYTES: u64 = 2 * MAX_CONTENT_BYTES;

#[derive(Clone)]
pub(crate) enum Selection {
    Tag(ImageReference),
    Repository(ImageReference),
}

fn tagged(name: &str) -> bool {
    name.rsplit('/').next().is_some_and(|s| s.contains(':'))
}

impl FromStr for Selection {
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

// Prepare everything before replacing any stored image. The temporary
// directory and store share a filesystem so publication only renames files.
struct Pending {
    directory: TempDir,
    names: Vec<ImageReference>,
}

impl Pending {
    fn prepare(&self, executable: &Path) -> ImageResult<u64> {
        let source = self.directory.path().join("source.tar");
        let image = self.directory.path().join("image.kakuji");
        prepare(executable, &source, &image)?;
        Ok(source.metadata()?.len() + image.metadata()?.len())
    }

    fn publish(self, store: &ImageStore) -> ImageResult<()> {
        let source = self.directory.path().join("source.tar");
        let image = self.directory.path().join("image.kakuji");
        for (i, name) in self.names.iter().enumerate() {
            let archive = store.archive(name);
            let cache = store.path(name);
            fs::create_dir_all(store.repository(name))?;
            let next_archive = self.directory.path().join("next.tar");
            let next_cache = self.directory.path().join("next.kakuji");
            // Multiple tags on one image share both files. A later pull
            // replaces a tag by renaming, never by writing through a link.
            if i + 1 == self.names.len() {
                fs::rename(&source, &next_archive)?;
                fs::rename(&image, &next_cache)?;
            } else {
                fs::hard_link(&source, &next_archive)?;
                fs::hard_link(&image, &next_cache)?;
            }
            // Readers must always be able to open the old or new cache. An
            // interrupted publication leaves a marker to rebuild from the
            // surviving archive before using the cache again.
            let updating = cache.with_extension("updating");
            if !updating.try_exists()? {
                File::create_new(&updating)?;
            }
            fs::rename(next_archive, archive)?;
            fs::rename(next_cache, cache)?;
            fs::remove_file(updating)?;
        }
        Ok(())
    }
}

fn prepare(executable: &Path, source: &Path, output: &Path) -> ImageResult<()> {
    let status = prepare_worker(
        executable,
        PrepareSource::Tar(source.to_owned()),
        PrepareOutput::Path(output.to_owned()),
    )
    .map_err(ImageError::Host)?;
    ensure!(status == 0, "Image preparation failed with status {status}");
    Ok(())
}

fn read_archive(input: impl Read, directory: &Path) -> ImageResult<Image> {
    let mut prefix = [0; 2];
    let mut input = input.take(MAX_ARCHIVE_BYTES + 1);
    input.read_exact(&mut prefix)?;
    let mut input = prefix.as_slice().chain(input);
    let mut staged = tempfile::tempfile_in(directory)?;
    let size = if prefix == [0x1f, 0x8b] {
        io::copy(
            &mut MultiGzDecoder::new(input).take(MAX_ARCHIVE_BYTES + 1),
            &mut staged,
        )?
    } else {
        io::copy(&mut input, &mut staged)?
    };
    ensure!(
        size <= MAX_ARCHIVE_BYTES,
        "Expected an image tar of at most 1 GiB"
    );
    Image::open(staged)
}

pub(super) fn open_archive(path: &Path) -> ImageResult<(Image, Manifest)> {
    let mut source = Image::open(File::open(path)?)?;
    let Ok([manifest]) = <[Manifest; 1]>::try_from(source.manifests()?) else {
        bail!("Expected one image in the stored archive");
    };
    Ok((source, manifest))
}

impl ImageStore {
    fn repository(&self, reference: &ImageReference) -> PathBuf {
        let name = format!("{}/{}", reference.registry, reference.repository);
        self.directory.join(Sha256::hex(name.as_bytes()))
    }

    pub(super) fn archive(&self, reference: &ImageReference) -> PathBuf {
        let key = Sha256::hex(reference.to_string().as_bytes());
        self.repository(reference).join(format!("{key}.tar"))
    }

    pub(super) fn lock(&self) -> ImageResult<File> {
        let lock = File::open(&self.directory)?;
        lock.lock()?;
        Ok(lock)
    }

    pub(super) fn install(
        &self,
        executable: &Path,
        name: &ImageReference,
        tar: tempfile::NamedTempFile,
    ) -> ImageResult<()> {
        let staged = Pending {
            directory: tempfile::tempdir_in(&self.directory)?,
            names: vec![name.clone()],
        };
        tar.persist(staged.directory.path().join("source.tar"))
            .map_err(|e| e.error)?;
        staged.prepare(executable)?;
        let _lock = self.lock()?;
        staged.publish(self)
    }

    // Ordinary runs need no lock. Rebuild missing caches and previous
    // formats. Let the regular reader report corruption and I/O errors.
    pub(crate) fn refresh_cache(
        &self,
        executable: &Path,
        name: &ImageReference,
    ) -> ImageResult<()> {
        let cache = self.path(name);
        let updating = cache.with_extension("updating");
        let source = self.archive(name);
        let ready = || -> ImageResult<bool> {
            if updating.try_exists()? {
                return Ok(false);
            }
            if !source.try_exists()? {
                return Ok(true);
            }
            let mut file = match File::options()
                .read(true)
                .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
                .open(&cache)
            {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
                Err(e) => return Err(ImageError::Io(e)),
            };
            let mut signature = [0; prepared::MAGIC.len()];
            file.read_exact(&mut signature)?;
            Ok(signature == prepared::MAGIC || signature[..7] != prepared::MAGIC[..7])
        };
        if ready()? {
            return Ok(());
        }
        // Publication or another cache refresh may already have finished.
        let _lock = self.lock()?;
        if !ready()? {
            if source.try_exists()? {
                prepare(executable, &source, &cache)?;
            }
            if updating.try_exists()? {
                fs::remove_file(updating)?;
            }
        }
        Ok(())
    }

    pub(crate) fn load(
        &self,
        executable: &Path,
        input: impl Read,
        progress: &mut dyn Write,
    ) -> ImageResult<Vec<String>> {
        fs::create_dir_all(&self.directory)?;
        let mut source = read_archive(input, &self.directory)?;
        let mut pending = Vec::new();
        let mut staged_bytes = 0;
        let mut tags = Vec::new();
        let mut seen = HashSet::new();
        for manifest in source.manifests()? {
            if !source.is_arm64(&manifest)? {
                continue;
            }
            ensure!(pending.len() < MAX_IMAGES, "Too many images in the archive");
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
            ensure!(
                !names.is_empty(),
                "Expected a tagged image in the Docker archive"
            );
            let _ = writeln!(progress, "Preparing image {}", names[0]);
            let staged = Pending {
                directory: tempfile::tempdir_in(&self.directory)?,
                names,
            };
            let mut writer = Writer::new(
                File::options()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(staged.directory.path().join("source.tar"))?,
            );
            writer.add(&mut source, manifest)?;
            writer.finish()?;
            staged_bytes += staged.prepare(executable)?;
            ensure!(
                staged_bytes <= MAX_STAGED_BYTES,
                "Staged images exceed 4 GiB"
            );
            pending.push(staged);
        }
        ensure!(
            !pending.is_empty(),
            "The archive does not contain a linux/arm64 image"
        );
        let _lock = self.lock()?;
        for staged in pending {
            staged.publish(self)?;
        }
        Ok(tags)
    }

    fn tags(&self, repository: &ImageReference) -> ImageResult<Vec<ImageReference>> {
        let directory = self.repository(repository);
        let mut tags = Vec::new();
        if directory.try_exists()? {
            for path in super::catalog::archive_paths(&directory)? {
                let (_, image) = open_archive(&path)?;
                for tag in image.repo_tags.into_iter().flatten() {
                    let name = tag.parse::<ImageReference>()?;
                    if !tag.contains('@') && self.archive(&name) == path {
                        ensure!(
                            tags.len() < MAX_TAGS,
                            "Too many tags to save. Specify individual tags"
                        );
                        tags.push(name);
                    }
                }
            }
        }
        ensure!(
            !tags.is_empty(),
            "No local archive for {}/{}. Pull or load it first",
            repository.registry,
            repository.repository
        );
        Ok(tags)
    }

    pub(crate) fn save(&self, images: &[Selection], output: impl Write) -> ImageResult<()> {
        let mut names = BTreeMap::new();
        for selection in images {
            match selection {
                Selection::Tag(name) => {
                    ensure!(
                        self.archive(name).try_exists()?,
                        "No local archive for {name}. Pull or load it first"
                    );
                    names.insert(name.to_string(), name.clone());
                }
                Selection::Repository(repo) => {
                    for name in self.tags(repo)? {
                        names.insert(name.to_string(), name);
                    }
                }
            }
        }
        ensure!(names.len() <= MAX_TAGS, "Too many tags to save");
        let mut writer = Writer::new(output);
        for name in names.into_values() {
            let (mut source, mut image) = open_archive(&self.archive(&name))?;
            image.repo_tags = name.tag().map(|tag| vec![tag]);
            writer.add(&mut source, image)?;
        }
        writer.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::archive::append;
    use flate2::{Compression, write::GzEncoder};

    #[test]
    fn gzip_magic_can_arrive_in_separate_reads() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let gzip = GzEncoder::new(Vec::new(), Compression::fast());
        let mut tar = tar::Builder::new(gzip);
        append(&mut tar, "manifest.json", 2, b"[]".as_slice())?;
        let bytes = tar.into_inner()?.finish()?;
        let input = bytes[..1].chain(&bytes[1..]);
        let mut image = read_archive(input, dir.path())?;
        assert!(image.manifests()?.is_empty());
        Ok(())
    }

    #[test]
    fn selection_distinguishes_tags_from_registry_ports() -> anyhow::Result<()> {
        for name in ["alpine", "localhost:5000/team/a", "[::1]:1234/app"] {
            assert!(matches!(name.parse()?, Selection::Repository(_)));
            assert!(matches!(format!("{name}:1").parse()?, Selection::Tag(_)));
        }
        let digest = format!("app@sha256:{}", "ab".repeat(32));
        assert!(digest.parse::<Selection>().is_err());
        Ok(())
    }
}
