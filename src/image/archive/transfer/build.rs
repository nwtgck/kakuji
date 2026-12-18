//! The builder never materializes the guest tree on the host. Keep immutable
//! base blobs, spool each new layer once, and use the same archive writer for
//! intermediate RUN inputs and publication via the normal load path.
mod tree;

use super::*;
use crate::diagnostic::bail;
use crate::image::{prepared, rootfs};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek};
use std::path::PathBuf;

struct Base {
    source: Image,
    layers: Vec<String>,
    prepared: File,
}

pub(crate) struct BuildImage {
    base: Option<Base>,
    layers: Vec<(String, File)>,
    diff_ids: Vec<String>,
    pub(crate) config: Map<String, Value>,
    nodes: BTreeMap<PathBuf, tree::Node>,
}

impl BuildImage {
    pub(crate) const MAX_ENTRIES: usize = rootfs::MAX_ENTRIES;
    pub(crate) const MAX_BYTES: u64 = MAX_ARCHIVE_BYTES;

    pub(crate) fn scratch() -> Self {
        Self {
            base: None,
            layers: vec![],
            diff_ids: vec![],
            config: Map::new(),
            nodes: BTreeMap::new(),
        }
    }

    pub(in crate::image) fn from_base(
        mut source: Image,
        manifest: Manifest,
        mut prepared: File,
    ) -> ImageResult<Self> {
        ensure!(source.is_arm64(&manifest)?, "Expected a linux/arm64 base");
        let mut data: Value = source.json(&manifest.config)?;
        let Some(Value::Object(config)) = data.get_mut("config").map(Value::take) else {
            bail!("Expected a base image configuration");
        };
        let Some(ids) = data.pointer_mut("/rootfs/diff_ids") else {
            bail!("Missing base layer digests")
        };
        let diff_ids: Vec<String> = serde_json::from_value(ids.take())?;
        ensure!(
            diff_ids.len() == manifest.layers.len(),
            "Base image layer count mismatch"
        );
        ensure!(
            config
                .get("OnBuild")
                .is_none_or(|v| v.is_null() || v.as_array().is_some_and(Vec::is_empty)),
            "ONBUILD triggers are not supported"
        );
        ensure!(
            crate::image::has_prepared_signature(&mut prepared)?,
            "Invalid base image cache"
        );
        let size = prepared.metadata()?.len();
        let (_, tree) = prepared::read(prepared, size)?;
        let (nodes, prepared) = tree::from_base(tree);
        Ok(Self {
            base: Some(Base {
                source,
                layers: manifest.layers,
                prepared,
            }),
            layers: vec![],
            diff_ids,
            config,
            nodes,
        })
    }

    pub(crate) fn push(&mut self, mut layer: File) -> ImageResult<()> {
        ensure!(
            self.diff_ids.len() < MAX_LAYERS,
            "Too many layers in built image"
        );
        layer.rewind()?;
        let mut hash = Sha256::new();
        let mut buffer = [0; 32 * 1024];
        loop {
            let n = layer.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
        // New layers are uncompressed in docker-save archives.
        let digest = hash.finish_hex();
        self.diff_ids.push(format!("sha256:{digest}"));
        self.layers.push((digest, layer));
        Ok(())
    }

    pub(crate) fn write(
        &mut self,
        output: &mut File,
        config: &Map<String, Value>,
        tags: &[String],
    ) -> ImageResult<()> {
        let mut writer = Writer::new(output);
        let mut layers = Vec::new();
        if let Some(base) = &mut self.base {
            for name in &base.layers {
                layers.push(writer.copy(&mut base.source, name)?);
            }
        }
        for (digest, layer) in &mut self.layers {
            layer.rewind()?;
            layers.push(writer.add_blob(digest, layer.metadata()?.len(), layer)?);
        }
        let data = serde_json::to_vec(&json!({
            "os":"linux", "architecture":"arm64", "config": config,
            "rootfs":{"type":"layers","diff_ids":self.diff_ids},
        }))?;
        ensure!(
            data.len() as u64 <= MAX_JSON_BYTES,
            "Image configuration is too large"
        );
        let config = writer.add_blob(&Sha256::hex(&data), data.len() as u64, data.as_slice())?;
        writer.manifests.push(Manifest {
            kakuji_pull: None,
            config,
            layers,
            repo_tags: Some(tags.to_vec()),
        });
        writer.finish()
    }
}

impl<W: Write> Writer<W> {
    fn add_blob(&mut self, digest: &str, size: u64, input: impl Read) -> ImageResult<String> {
        let path = format!("blobs/sha256/{digest}");
        if self.blobs.insert(path.clone()) {
            self.size += member_size(size);
            ensure!(
                self.size <= MAX_ARCHIVE_BYTES,
                "Built image archive is too large"
            );
            append(&mut self.tar, &path, size, input)?;
        }
        Ok(path)
    }
}
