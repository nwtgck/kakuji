use crate::diagnostic::{bail, ensure};
use crate::image::{ImageError, ImageResult};
use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use ureq::Agent;
use ureq::config::RedirectAuthHeaders;
use ureq::tls::TlsConfig;

use super::super::archive::{Config, MAX_ARCHIVE_BYTES, MAX_JSON_BYTES, MAX_LAYERS, Manifest};
use super::reference::{ImageReference, digest_hex};

const MANIFEST_TYPES: &str = concat!(
    "application/vnd.oci.image.index.v1+json, ",
    "application/vnd.docker.distribution.manifest.list.v2+json, ",
    "application/vnd.oci.image.manifest.v1+json, ",
    "application/vnd.docker.distribution.manifest.v2+json"
);

pub(super) struct Registry<'a> {
    agent: Agent,
    endpoint: &'a str,
    token_endpoint: Option<&'a str>,
}

#[derive(Deserialize)]
struct Token {
    token: Option<String>,
    access_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Document {
    schema_version: u32,
    #[serde(flatten)]
    content: ManifestContent,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ManifestContent {
    Index { manifests: Vec<PlatformManifest> },
    Image { config: Blob, layers: Vec<Blob> },
}

#[derive(Deserialize)]
struct PlatformManifest {
    #[serde(flatten)]
    blob: Blob,
    platform: Option<Platform>,
}

#[derive(Deserialize)]
struct Platform {
    os: String,
    architecture: String,
    variant: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Blob {
    digest: String,
    size: u64,
    media_type: String,
}

impl Blob {
    fn archive_path(&self) -> ImageResult<String> {
        Ok(format!("blobs/sha256/{}", digest_hex(&self.digest)?))
    }
}

impl Registry<'_> {
    #[allow(deprecated, reason = "Use ring to keep the TLS build small")]
    pub(super) fn docker_hub() -> Registry<'static> {
        let tls = TlsConfig::builder()
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .build();
        let agent = Agent::config_builder()
            .https_only(true)
            .redirect_auth_headers(RedirectAuthHeaders::Never)
            .timeout_connect(Some(Duration::from_secs(20)))
            .timeout_global(Some(Duration::from_secs(600)))
            .tls_config(tls)
            .build()
            .new_agent();
        Registry {
            agent,
            endpoint: "https://registry-1.docker.io",
            token_endpoint: Some("https://auth.docker.io/token"),
        }
    }

    pub(super) fn download(
        &self,
        reference: &ImageReference,
        output: impl Write,
        progress: &mut dyn Write,
    ) -> ImageResult<String> {
        let token = self.anonymous_token(&reference.repository)?;
        let repository = Repository {
            registry: self,
            name: &reference.repository,
            authorization: token.map(|token| format!("Bearer {token}")),
        };
        let (content, digest) = repository.manifest(&reference.selector, None)?;
        let content = match content {
            ManifestContent::Image { .. } => content,
            ManifestContent::Index { manifests } => {
                let descriptor = manifests
                    .into_iter()
                    .find_map(|entry| {
                        entry
                            .platform
                            .is_some_and(|platform| {
                                platform.os == "linux"
                                    && platform.architecture == "arm64"
                                    && matches!(platform.variant.as_deref(), None | Some("v8"))
                            })
                            .then_some(entry.blob)
                    })
                    .context("The image index does not contain linux/arm64")
                    .map_err(ImageError::Anyhow)?;
                digest_hex(&descriptor.digest)?;
                repository
                    .manifest(&descriptor.digest, Some(descriptor.size))?
                    .0
            }
        };
        let ManifestContent::Image { config, layers } = content else {
            bail!("Expected an image manifest for linux/arm64");
        };
        repository.write_archive(&config, &layers, output, progress)?;
        Ok(digest)
    }

    fn anonymous_token(&self, repository: &str) -> ImageResult<Option<String>> {
        let Some(endpoint) = self.token_endpoint else {
            return Ok(None);
        };
        let token = self
            .agent
            .get(endpoint)
            .query("service", "registry.docker.io")
            .query("scope", format!("repository:{repository}:pull"))
            .call()
            .context("Requesting an anonymous Docker Hub token")
            .map_err(ImageError::Anyhow)?;
        let token: Token = serde_json::from_slice(&read_json(token.into_body().into_reader())?)
            .context("Reading the anonymous Docker Hub token")
            .map_err(ImageError::Anyhow)?;
        let token = token
            .token
            .or(token.access_token)
            .filter(|value| !value.is_empty())
            .context("Docker Hub returned an empty token")
            .map_err(ImageError::Anyhow)?;
        Ok(Some(token))
    }
}

#[cfg(test)]
impl<'a> Registry<'a> {
    pub(super) fn local_test(endpoint: &'a str) -> Self {
        let agent = Agent::config_builder()
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(15)))
            .build()
            .new_agent();
        Self {
            agent,
            endpoint,
            token_endpoint: None,
        }
    }
}

struct Repository<'a> {
    registry: &'a Registry<'a>,
    name: &'a str,
    authorization: Option<String>,
}

impl Repository<'_> {
    fn get(&self, kind: &str, name: &str) -> ImageResult<ureq::Body> {
        let url = format!("{}/v2/{}/{kind}/{name}", self.registry.endpoint, self.name);
        let mut request = self.registry.agent.get(&url);
        if kind == "manifests" {
            request = request.header("Accept", MANIFEST_TYPES);
        }
        if let Some(authorization) = &self.authorization {
            request = request.header("Authorization", authorization);
        }
        Ok(request
            .call()
            .context("Fetching image from the registry")
            .map_err(ImageError::Anyhow)?
            .into_body())
    }

    fn manifest(
        &self,
        selector: &str,
        size: Option<u64>,
    ) -> ImageResult<(ManifestContent, String)> {
        let raw = read_json(self.get("manifests", selector)?.into_reader())?;
        if let Some(size) = size {
            ensure!(
                raw.len() as u64 == size,
                "Image manifest size does not match its descriptor"
            );
        }
        let digest = format!("sha256:{:x}", Sha256::digest(&raw));
        if selector.starts_with("sha256:") {
            ensure!(digest == selector, "Image manifest digest mismatch");
        }
        let document: Document = serde_json::from_slice(&raw)
            .context("Reading the registry image manifest")
            .map_err(ImageError::Anyhow)?;
        ensure!(
            document.schema_version == 2,
            "Unsupported registry manifest schema"
        );
        Ok((document.content, digest))
    }

    fn write_archive(
        &self,
        config: &Blob,
        layers: &[Blob],
        output: impl Write,
        progress: &mut dyn Write,
    ) -> ImageResult<()> {
        ensure!(
            config.size <= MAX_JSON_BYTES,
            "Image configuration is too large"
        );
        ensure!(layers.len() <= MAX_LAYERS, "Image has too many layers");
        let config_path = config.archive_path()?;
        let mut paths = Vec::with_capacity(layers.len());
        for layer in layers {
            ensure!(
                matches!(
                    layer.media_type.as_str(),
                    "application/vnd.oci.image.layer.v1.tar"
                        | "application/vnd.oci.image.layer.v1.tar+gzip"
                        | "application/vnd.docker.image.rootfs.diff.tar"
                        | "application/vnd.docker.image.rootfs.diff.tar.gzip"
                ),
                "Unsupported image layer type: {}",
                layer.media_type
            );
            paths.push(layer.archive_path()?);
        }
        let manifest = serde_json::to_vec(&[Manifest {
            config: config_path.clone(),
            layers: paths.clone(),
        }])?;
        let mut size = 1024 + member_size(manifest.len() as u64);
        for blob in std::iter::once(config).chain(layers) {
            ensure!(blob.size <= MAX_ARCHIVE_BYTES, "Image blob is too large");
            size += member_size(blob.size);
        }
        ensure!(size <= MAX_ARCHIVE_BYTES, "Image archive exceeds 1 GiB");

        let mut config_body = self.blob(config)?;
        let mut config_bytes = Vec::new();
        config_body.read_to_end(&mut config_bytes)?;
        config_body.verify(config)?;
        let metadata: Config = serde_json::from_slice(&config_bytes)
            .context("Reading the registry image configuration")
            .map_err(ImageError::Anyhow)?;
        ensure!(
            (metadata.os.as_str(), metadata.architecture.as_str()) == ("linux", "arm64"),
            "Expected a linux/arm64 image"
        );

        let mut archive = tar::Builder::new(output);
        append(
            &mut archive,
            &config_path,
            config.size,
            config_bytes.as_slice(),
        )?;
        let mut added = HashSet::from([config_path]);
        for (index, (blob, path)) in layers.iter().zip(paths).enumerate() {
            if added.insert(path.clone()) {
                let _ = writeln!(
                    progress,
                    "Downloading layer {}/{} ({:.1} MiB)",
                    index + 1,
                    layers.len(),
                    blob.size as f64 / 1_048_576.0
                );
                let mut body = self.blob(blob)?;
                append(&mut archive, &path, blob.size, &mut body)?;
                body.verify(blob)?;
            }
        }
        append(
            &mut archive,
            "manifest.json",
            manifest.len() as u64,
            manifest.as_slice(),
        )?;
        archive.into_inner()?.flush()?;
        Ok(())
    }

    fn blob(&self, blob: &Blob) -> ImageResult<VerifiedBody<impl Read>> {
        digest_hex(&blob.digest)?;
        let body = self
            .get("blobs", &blob.digest)?
            .into_reader()
            .take(blob.size);
        Ok(VerifiedBody {
            body,
            hash: Sha256::new(),
        })
    }
}

fn read_json(body: impl Read) -> ImageResult<Vec<u8>> {
    let mut bytes = Vec::new();
    body.take(MAX_JSON_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_JSON_BYTES,
        "Registry JSON is too large"
    );
    Ok(bytes)
}

fn member_size(size: u64) -> u64 {
    512 + size.div_ceil(512) * 512
}

fn append(
    archive: &mut tar::Builder<impl Write>,
    path: &str,
    size: u64,
    input: impl Read,
) -> io::Result<()> {
    let mut header = tar::Header::new_ustar();
    header.set_mode(0o644);
    header.set_size(size);
    archive.append_data(&mut header, path, input)
}

struct VerifiedBody<R> {
    body: io::Take<R>,
    hash: Sha256,
}

impl<R: Read> Read for VerifiedBody<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let n = self.body.read(output)?;
        self.hash.update(&output[..n]);
        Ok(n)
    }
}

impl<R: Read> VerifiedBody<R> {
    fn verify(mut self, blob: &Blob) -> ImageResult<()> {
        ensure!(
            self.body.limit() == 0 && self.body.get_mut().read(&mut [0])? == 0,
            "Image blob size mismatch: {}",
            blob.digest
        );
        ensure!(
            format!("sha256:{:x}", self.hash.finalize()) == blob.digest,
            "Image blob digest mismatch: {}",
            blob.digest
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_tokens_may_include_both_fields() -> anyhow::Result<()> {
        let token: Token =
            serde_json::from_str(r#"{"token":"anonymous","access_token":"anonymous"}"#)?;
        assert_eq!(token.token.as_deref(), Some("anonymous"));
        Ok(())
    }

    #[test]
    fn downloaded_blobs_must_match_size_and_digest() -> anyhow::Result<()> {
        let data = b"layer";
        let digest = format!("sha256:{:x}", Sha256::digest(data));
        for (size, expected, valid) in [
            (5, digest.clone(), true),
            (4, digest.clone(), false),
            (6, digest.clone(), false),
            (5, format!("sha256:{:x}", Sha256::digest(b"other")), false),
        ] {
            let blob = Blob {
                digest: expected,
                size,
                media_type: String::new(),
            };
            let mut reader = VerifiedBody {
                body: data.as_slice().take(size),
                hash: Sha256::new(),
            };
            io::copy(&mut reader, &mut io::sink())?;
            assert_eq!(reader.verify(&blob).is_ok(), valid);
        }
        Ok(())
    }
}
