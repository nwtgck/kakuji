//! Copy the original config and layer bytes. A prepared rootfs has already
//! applied whiteouts and discarded information needed by Docker.
pub(in crate::image) mod build;
use super::{
    Image, MAX_ARCHIVE_BYTES, MAX_IMAGES, MAX_JSON_BYTES, MAX_LAYERS, Manifest, append, member_size,
};
use crate::diagnostic::ensure;
use crate::image::{ImageResult, sha256::Sha256};
use serde::Deserialize;
use std::collections::HashSet;
use std::io::Write;

impl Image {
    pub(in crate::image) fn manifests(&mut self) -> ImageResult<Vec<Manifest>> {
        self.json("manifest.json")
    }

    pub(in crate::image) fn is_arm64(&mut self, image: &Manifest) -> ImageResult<bool> {
        #[derive(Deserialize)]
        struct Platform {
            architecture: String,
            os: String,
        }
        let config: Platform = self.json(&image.config)?;
        Ok(config.os == "linux" && config.architecture == "arm64")
    }

    pub(in crate::image) fn created(&mut self, manifest: &Manifest) -> ImageResult<Option<String>> {
        #[derive(Deserialize)]
        struct Details {
            created: Option<String>,
        }
        let info: Details = self.json(&manifest.config)?;
        Ok(info.created)
    }

    fn blob_name(&mut self, name: &str) -> ImageResult<String> {
        if name.starts_with("blobs/sha256/") {
            // with_member checks the digest while copying.
            return Ok(name.to_owned());
        }
        // Legacy tar members may have arbitrary names, even the same name
        // for different blobs in two archives. Never use them as output paths.
        let mut hash = Sha256::new();
        self.with_member(name, |body| {
            let mut buf = [0; 32 * 1024];
            loop {
                let n = body.read(&mut buf)?;
                if n == 0 {
                    return Ok(());
                }
                hash.update(&buf[..n]);
            }
        })?;
        Ok(format!("blobs/sha256/{}", hash.finish_hex()))
    }
}

pub(in crate::image) struct Writer<W: Write> {
    tar: tar::Builder<W>,
    blobs: HashSet<String>,
    manifests: Vec<Manifest>,
    size: u64,
}

impl<W: Write> Writer<W> {
    pub(in crate::image) fn new(output: W) -> Self {
        Self {
            tar: tar::Builder::new(output),
            blobs: HashSet::new(),
            manifests: vec![],
            size: 1024,
        }
    }

    fn copy(&mut self, source: &mut Image, name: &str) -> ImageResult<String> {
        let path = source.blob_name(name)?;
        if self.blobs.insert(path.clone()) {
            let size = source.member(name)?.len;
            self.size += member_size(size);
            ensure!(
                self.size <= MAX_ARCHIVE_BYTES,
                "Image archive exceeds 8 GiB"
            );
            source.with_member(name, |body| {
                append(&mut self.tar, &path, size, body)?;
                Ok(())
            })?;
        }
        Ok(path)
    }

    pub(in crate::image) fn add(&mut self, source: &mut Image, image: Manifest) -> ImageResult<()> {
        ensure!(
            image.layers.len() <= MAX_LAYERS,
            "Image has too many layers"
        );
        let config = self.copy(source, &image.config)?;
        let mut layers = Vec::with_capacity(image.layers.len());
        for name in &image.layers {
            layers.push(self.copy(source, name)?);
        }
        if let Some(same) = self
            .manifests
            .iter_mut()
            .find(|m| m.config == config && m.layers == layers)
        {
            if let Some(tags) = image.repo_tags {
                same.repo_tags.get_or_insert_default().extend(tags);
            }
        } else {
            ensure!(self.manifests.len() < MAX_IMAGES, "Too many images to save");
            self.manifests.push(Manifest {
                kakuji_pull: None,
                config,
                layers,
                repo_tags: image.repo_tags,
            });
        }
        Ok(())
    }

    pub(in crate::image) fn finish(mut self) -> ImageResult<()> {
        let manifest = serde_json::to_vec(&self.manifests)?;
        let size = manifest.len() as u64;
        ensure!(size <= MAX_JSON_BYTES, "Image JSON is too large");
        ensure!(
            self.size + member_size(size) <= MAX_ARCHIVE_BYTES,
            "Image archive exceeds 8 GiB"
        );
        append(&mut self.tar, "manifest.json", size, manifest.as_slice())?;
        self.tar.into_inner()?.flush()?;
        Ok(())
    }
}
