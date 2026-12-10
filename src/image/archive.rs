use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Take};

use anyhow::{Context as _, ensure};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use super::launch::{ImageConfig, Launch};
use super::rootfs::{Rootfs, guest_path};

const MAX_ARCHIVE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_ARCHIVE_MEMBERS: usize = 8192;
const MAX_JSON_BYTES: u64 = 1024 * 1024;
const MAX_LAYERS: usize = 64;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Manifest {
    config: String,
    layers: Vec<String>,
}

#[derive(Deserialize)]
struct Config {
    architecture: String,
    os: String,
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
    pub(crate) fn open(mut archive: File) -> anyhow::Result<Self> {
        let metadata = rustix::fs::fstat(&archive)?;
        let size = u64::try_from(metadata.st_size)?;
        ensure!(
            rustix::fs::FileType::from_raw_mode(metadata.st_mode)
                == rustix::fs::FileType::RegularFile
                && size <= MAX_ARCHIVE_BYTES,
            "Expected a regular image tar of at most 1 GiB"
        );
        archive.rewind()?;
        let mut tar = tar::Archive::new(&mut archive);
        let mut members = BTreeMap::new();
        for (index, entry) in tar.entries_with_seek()?.enumerate() {
            ensure!(
                index < MAX_ARCHIVE_MEMBERS,
                "Image tar contains too many members"
            );
            let entry = entry.context("Reading image tar header")?;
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

    pub(crate) fn prepare(
        mut self,
        command: Option<Vec<OsString>>,
        init: &[u8],
        spool: File,
        initrd: File,
    ) -> anyhow::Result<(Launch, File)> {
        let manifest: Vec<Manifest> = self.json("manifest.json")?;
        let [image] = manifest.as_slice() else {
            anyhow::bail!("Expected exactly one saved image in the tar");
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
        let launch = config.config.launch(command)?;
        let mut rootfs = Rootfs::new(spool);
        for name in &image.layers {
            self.with_member(name, |body| rootfs.apply_layer(body))
                .with_context(|| format!("Reading layer {name}"))?;
        }
        let initrd = rootfs.finish(init, initrd)?;
        Ok((launch, initrd))
    }

    fn member(&self, name: &str) -> anyhow::Result<Member> {
        self.members
            .get(&guest_path(name.as_bytes())?)
            .copied()
            .with_context(|| format!("Missing image member {name}"))
    }

    fn json<T: serde::de::DeserializeOwned>(&mut self, name: &str) -> anyhow::Result<T> {
        ensure!(
            self.member(name)?.len <= MAX_JSON_BYTES,
            "Image JSON is too large"
        );
        self.with_member(name, |body| Ok(serde_json::from_reader(body)?))
            .with_context(|| format!("Reading image JSON {name}"))
    }

    fn with_member<T>(
        &mut self,
        name: &str,
        decode: impl FnOnce(&mut dyn Read) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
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
                format!("{:x}", hash.finalize()) == expected,
                "Image digest mismatch for {name}"
            );
        }
        Ok(decoded)
    }
}
