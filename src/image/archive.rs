use crate::diagnostic::ensure;
use crate::image::{ImageError, ImageResult};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom, Take};

use crate::image::sha256::Sha256;
use anyhow::Context as _;
use serde::{Deserialize, Serialize};

use super::launch::ImageConfig;
use super::rootfs::{ImageRootfs, Rootfs, guest_path};

pub(crate) const MAX_ARCHIVE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_ARCHIVE_MEMBERS: usize = 8192;
pub(super) const MAX_JSON_BYTES: u64 = 1024 * 1024;
pub(super) const MAX_LAYERS: usize = 64;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct Manifest {
    pub(super) config: String,
    pub(super) layers: Vec<String>,
}

#[derive(Deserialize)]
pub(super) struct Config {
    pub(super) architecture: String,
    pub(super) os: String,
    config: ImageConfig,
}

#[derive(Clone, Copy)]
struct Member {
    offset: u64,
    len: u64,
}

struct MemberReader<'a> {
    body: Take<&'a mut File>,
    hash: Option<Sha256>,
}

impl Read for MemberReader<'_> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        let count = self.body.read(output)?;
        if let Some(hash) = &mut self.hash {
            hash.update(&output[..count]);
        }
        Ok(count)
    }
}

pub(crate) struct Image {
    archive: File,
    members: BTreeMap<Vec<u8>, Member>,
}

impl Image {
    pub(crate) fn open(mut archive: File) -> ImageResult<Self> {
        let size = super::regular_file_size(&archive)?;
        ensure!(
            size <= MAX_ARCHIVE_BYTES,
            "Expected an image tar of at most 1 GiB"
        );
        archive.seek(SeekFrom::Start(257))?;
        let mut magic = [0; 6];
        archive
            .read_exact(&mut magic)
            .context("Reading Docker tar signature")
            .map_err(ImageError::Anyhow)?;
        ensure!(
            matches!(&magic, b"ustar\0" | b"ustar "),
            "Expected a Docker image tar"
        );
        archive.rewind()?;
        let mut tar = tar::Archive::new(&mut archive);
        let mut members = BTreeMap::new();
        for (index, entry) in tar.entries_with_seek()?.enumerate() {
            ensure!(
                index < MAX_ARCHIVE_MEMBERS,
                "Image tar contains too many members"
            );
            let entry = entry
                .context("Reading image tar header")
                .map_err(ImageError::Anyhow)?;
            if entry.header().entry_type().is_dir() {
                continue;
            }
            ensure!(
                entry.header().entry_type().is_file(),
                "Expected a regular image tar member"
            );
            let path = guest_path(&entry.path_bytes())?;
            let member = Member {
                offset: entry.raw_file_position(),
                len: entry.size(),
            };
            ensure!(
                member
                    .offset
                    .checked_add(member.len)
                    .is_some_and(|end| end <= size),
                "Truncated image tar member"
            );
            ensure!(
                members.insert(path, member).is_none(),
                "Duplicate member in image tar"
            );
        }
        Ok(Self { archive, members })
    }

    pub(super) fn extract(self, spool: File) -> ImageResult<(ImageConfig, ImageRootfs)> {
        self.extract_with(spool, |_| Ok(()))
    }

    pub(super) fn extract_with(
        mut self,
        spool: File,
        launch: impl FnOnce(&ImageConfig) -> ImageResult<()>,
    ) -> ImageResult<(ImageConfig, ImageRootfs)> {
        let manifest: Vec<Manifest> = self.json("manifest.json")?;
        let [image] = manifest.as_slice() else {
            crate::diagnostic::bail!("Expected exactly one saved image in the tar");
        };
        let config: Config = self.json(&image.config)?;
        ensure!(
            (config.os.as_str(), config.architecture.as_str()) == ("linux", "arm64"),
            "Expected a linux/arm64 image"
        );
        ensure!(
            image.layers.len() <= MAX_LAYERS,
            "Image has too many layers"
        );
        launch(&config.config)?;
        let mut rootfs = Rootfs::new(spool);
        for name in &image.layers {
            self.with_member(name, |body| rootfs.apply_layer(body))
                .with_context(|| format!("Reading layer {name}"))
                .map_err(ImageError::Anyhow)?;
        }
        Ok((config.config, rootfs.finish()?))
    }

    fn member(&self, name: &str) -> ImageResult<Member> {
        self.members
            .get(&guest_path(name.as_bytes())?)
            .copied()
            .with_context(|| format!("Missing image member {name}"))
            .map_err(ImageError::Anyhow)
    }

    fn json<T: serde::de::DeserializeOwned>(&mut self, name: &str) -> ImageResult<T> {
        ensure!(
            self.member(name)?.len <= MAX_JSON_BYTES,
            "Image JSON is too large"
        );
        self.with_member(name, |body| {
            Ok(serde_json::from_reader(BufReader::new(body))?)
        })
        .with_context(|| format!("Reading image JSON {name}"))
        .map_err(ImageError::Anyhow)
    }

    fn with_member<T>(
        &mut self,
        name: &str,
        decode: impl FnOnce(&mut dyn Read) -> ImageResult<T>,
    ) -> ImageResult<T> {
        let member = self.member(name)?;
        let expected = name.strip_prefix("blobs/sha256/");
        if let Some(digest) = expected {
            ensure!(
                digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "Invalid image digest"
            );
        }
        self.archive.seek(SeekFrom::Start(member.offset))?;
        let mut reader = MemberReader {
            body: self.archive.by_ref().take(member.len),
            hash: expected.map(|_| Sha256::new()),
        };
        let decoded = decode(&mut reader)?;
        std::io::copy(&mut reader, &mut std::io::sink())?;
        ensure!(reader.body.limit() == 0, "Truncated image member {name}");
        if let (Some(hash), Some(expected)) = (reader.hash, expected) {
            ensure!(
                hash.finish_hex() == expected,
                "Image digest mismatch for {name}"
            );
        }
        Ok(decoded)
    }
}
