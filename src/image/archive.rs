mod ahead;
#[cfg(unix)]
pub(in crate::image) mod transfer;
use crate::diagnostic::ensure;
use crate::host::FileExt as _;
use crate::image::{ImageError, ImageResult};
#[cfg(unix)]
pub(crate) use ahead::inflate;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Take};
#[cfg(unix)]
pub(super) use transfer::Writer;

use crate::image::sha256::Sha256;
use anyhow::Context as _;
use serde::{Deserialize, Serialize};

use super::launch::ImageConfig;
use super::path::archive_path;
use super::rootfs::ImageRootfs;

pub(super) const MAX_ARCHIVE_BYTES: u64 = 8 << 30;
const MAX_ARCHIVE_MEMBERS: usize = 8192;
pub(super) const MAX_JSON_BYTES: u64 = 1024 * 1024;
pub(super) const MAX_LAYERS: usize = 64;
#[cfg(unix)]
pub(super) const MAX_IMAGES: usize = 64;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct Manifest {
    // Only locally pulled archives have a verified registry origin. Never
    // retain this extension on load or export it in a Docker archive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) kakuji_pull: Option<PullOrigin>,
    pub(super) config: String,
    pub(super) repo_tags: Option<Vec<String>>,
    pub(super) layers: Vec<String>,
}

#[derive(Deserialize, Serialize)]
pub(super) struct PullOrigin {
    pub(super) reference: String,
    pub(super) digest: String,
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

pub(super) fn check_signature(archive: &File) -> io::Result<()> {
    let mut magic = [0; 6];
    archive.read_exact_at(&mut magic, 257)?;
    if matches!(&magic, b"ustar\0" | b"ustar ") {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Expected a Docker image tar",
        ))
    }
}

impl Image {
    pub(crate) fn open(mut archive: File) -> ImageResult<Self> {
        let size = super::regular_file_size(&archive)?;
        ensure!(
            size <= MAX_ARCHIVE_BYTES,
            "Expected an image tar of at most 8 GiB"
        );
        check_signature(&archive)
            .context("Reading Docker tar signature")
            .map_err(ImageError::Anyhow)?;
        archive.rewind()?;
        let headers = super::headers::Headers::default();
        let mut tar = tar::Archive::new(headers.reader(&mut archive));
        let mut members = BTreeMap::new();
        for (index, entry) in headers.entries(tar.entries_with_seek()?).enumerate() {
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
            let path = archive_path(&entry.path_bytes())?;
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
        self.extract_with(spool, None, |_| Ok(()))
    }

    pub(super) fn extract_with(
        mut self,
        spool: File,
        ahead: Option<[File; 2]>,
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
        let rootfs = self.apply_layers(&image.layers, spool, ahead)?;
        Ok((config.config, rootfs))
    }

    fn member(&self, name: &str) -> ImageResult<Member> {
        self.members
            .get(&archive_path(name.as_bytes())?)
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

#[cfg(unix)]
pub(super) fn member_size(size: u64) -> u64 {
    512 + size.div_ceil(512) * 512
}

#[cfg(unix)]
pub(super) fn append(
    archive: &mut tar::Builder<impl io::Write>,
    path: &str,
    size: u64,
    input: impl Read,
) -> io::Result<()> {
    let mut header = tar::Header::new_ustar();
    header.set_mode(0o644);
    header.set_size(size);
    archive.append_data(&mut header, path, input)
}
