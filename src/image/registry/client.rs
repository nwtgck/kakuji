use crate::diagnostic::{bail, ensure};
use crate::image::{ImageError, ImageResult};
use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::Duration;

use crate::image::sha256::Sha256;
use anyhow::Context as _;
use serde::Deserialize;
use ureq::Agent;
use ureq::config::RedirectAuthHeaders;
use ureq::http::StatusCode;
use ureq::tls::TlsConfig;

use super::super::archive::{
    Config, MAX_ARCHIVE_BYTES, MAX_JSON_BYTES, MAX_LAYERS, Manifest, PullOrigin, append,
    member_size,
};
use super::challenge::Bearer;
use super::reference::{DOCKER_HUB, ImageReference, digest_hex};

mod curl;

const MANIFEST_TYPES: &str = concat!(
    "application/vnd.oci.image.index.v1+json, ",
    "application/vnd.docker.distribution.manifest.list.v2+json, ",
    "application/vnd.oci.image.manifest.v1+json, ",
    "application/vnd.docker.distribution.manifest.v2+json"
);

pub(super) struct Registry {
    agent: Agent,
    endpoint: String,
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

impl Registry {
    pub(super) fn new(reference: &ImageReference) -> ImageResult<Self> {
        Self::with_transport(
            reference,
            graviola::util::is_cpu_supported(),
            crate::host::environment::use_curl(),
        )
    }

    fn with_transport(
        reference: &ImageReference,
        cpu_supported: bool,
        use_curl: bool,
    ) -> ImageResult<Self> {
        // Select once, before any network activity. A failed request or TLS
        // verification must never cause a retry through a different client.
        let builder = Agent::config_builder()
            .https_only(true)
            .redirect_auth_headers(RedirectAuthHeaders::Never)
            .timeout_connect(Some(Duration::from_secs(20)))
            .timeout_global(Some(Duration::from_secs(600)));
        let builder = if use_curl {
            builder.middleware(curl::get)
        } else if cpu_supported {
            let tls = TlsConfig::builder()
                .unversioned_rustls_crypto_provider(Arc::new(rustls_graviola::default_provider()))
                .build();
            builder.tls_config(tls)
        } else {
            bail!(
                "This CPU does not support built-in registry TLS. Set KAKUJI_USE_CURL=1 to use the host curl command for image pulls."
            );
        };
        let host = match reference.registry.as_str() {
            DOCKER_HUB => "registry-1.docker.io",
            host => host,
        };
        Ok(Self {
            agent: builder.build().new_agent(),
            endpoint: format!("https://{host}"),
        })
    }

    pub(super) fn download(
        &self,
        reference: &ImageReference,
        output: impl Write,
        progress: &mut dyn Write,
    ) -> ImageResult<String> {
        let mut repository = Repository {
            registry: self,
            name: &reference.repository,
            authorization: None,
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
        repository.write_archive(reference, &digest, &config, &layers, output, progress)?;
        Ok(digest)
    }

    fn anonymous_token(&self, challenge: Bearer, repository: &str) -> ImageResult<String> {
        let mut request = self.agent.get(challenge.realm);
        if let Some(service) = challenge.service {
            request = request.query("service", service);
        }
        // Ask only for pull access to the requested repository, regardless of
        // any additional scopes advertised in the challenge.
        let token = request
            .query("scope", format!("repository:{repository}:pull"))
            .call()
            .context("Requesting an anonymous registry token")
            .map_err(ImageError::Anyhow)?;
        ensure!(
            token.status().is_success(),
            "Token request failed with HTTP {}",
            token.status()
        );
        let token: Token = serde_json::from_slice(&read_json(token.into_body().into_reader())?)
            .context("Reading the anonymous registry token")
            .map_err(ImageError::Anyhow)?;
        token
            .token
            .filter(|value| !value.is_empty())
            .or(token.access_token)
            .filter(|value| !value.is_empty())
            .context("The registry returned an empty token")
            .map_err(ImageError::Anyhow)
    }
}

#[cfg(test)]
impl Registry {
    pub(super) fn local_test(endpoint: &str) -> Self {
        let agent = Agent::config_builder()
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(15)))
            .build()
            .new_agent();
        Self {
            agent,
            endpoint: endpoint.to_owned(),
        }
    }
}

struct Repository<'a> {
    registry: &'a Registry,
    name: &'a str,
    authorization: Option<String>,
}

impl Repository<'_> {
    fn get(&mut self, kind: &str, name: &str) -> ImageResult<ureq::Body> {
        let url = format!("{}/v2/{}/{kind}/{name}", self.registry.endpoint, self.name);
        let send = |authorization: Option<&str>| {
            let mut request = self.registry.agent.get(&url);
            if kind == "manifests" {
                request = request.header("Accept", MANIFEST_TYPES);
            }
            if let Some(authorization) = authorization {
                request = request.header("Authorization", authorization);
            }
            request
                .config()
                .http_status_as_error(false)
                .build()
                .call()
                .with_context(|| format!("Fetching {url}"))
                .map_err(ImageError::Anyhow)
        };
        let mut response = send(self.authorization.as_deref())?;
        // Some registries serve public content directly. Others challenge
        // anonymous clients. Retry once, and never act on a redirect's challenge.
        if response.status() == StatusCode::UNAUTHORIZED && curl::can_challenge(&response, &url) {
            let challenge = Bearer::from_headers(response.headers())?;
            drop(response);
            let token = self.registry.anonymous_token(challenge, self.name)?;
            self.authorization = Some(format!("Bearer {token}"));
            response = send(self.authorization.as_deref())?;
        }
        let status = response.status();
        ensure!(
            status.is_success(),
            "Fetching {url} failed with HTTP {status}"
        );
        Ok(response.into_body())
    }

    fn manifest(
        &mut self,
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
        let digest = format!("sha256:{}", Sha256::hex(&raw));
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
        &mut self,
        reference: &ImageReference,
        digest: &str,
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
            kakuji_pull: Some(PullOrigin {
                reference: reference.to_string(),
                digest: digest.to_owned(),
            }),
            config: config_path.clone(),
            repo_tags: reference.tag().map(|tag| vec![tag]),
            layers: paths.clone(),
        }])?;
        let mut size = 1024 + member_size(manifest.len() as u64);
        for blob in std::iter::once(config).chain(layers) {
            ensure!(blob.size <= MAX_ARCHIVE_BYTES, "Image blob is too large");
            size += member_size(blob.size);
        }
        ensure!(size <= MAX_ARCHIVE_BYTES, "Image archive exceeds 8 GiB");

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

    fn blob(&mut self, blob: &Blob) -> ImageResult<VerifiedBody<ureq::BodyReader<'static>>> {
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
            format!("sha256:{}", self.hash.finish_hex()) == blob.digest,
            "Image blob digest mismatch: {}",
            blob.digest
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    #[test]
    fn curl_is_selected_only_by_explicit_request_on_any_cpu() -> anyhow::Result<()> {
        let reference = "alpine".parse()?;
        let Err(error) = Registry::with_transport(&reference, false, false) else {
            panic!("Unsupported CPU silently selected a transport");
        };
        assert!(error.to_string().contains("KAKUJI_USE_CURL=1"));
        for (cpu_supported, use_curl) in [(true, true), (true, false), (false, true)] {
            let registry = Registry::with_transport(&reference, cpu_supported, use_curl)?;
            let tls = registry.agent.config().tls_config();
            assert_eq!(
                tls.unversioned_rustls_crypto_provider().is_some(),
                !use_curl
            );
        }
        Ok(())
    }

    #[test]
    fn registry_endpoints_use_https_and_route_short_names_to_hub() -> anyhow::Result<()> {
        for (name, endpoint) in [
            ("alpine", "https://registry-1.docker.io"),
            (
                "mcr.microsoft.com/devcontainers/base:trixie",
                "https://mcr.microsoft.com",
            ),
            ("registry.test:5000/org/app", "https://registry.test:5000"),
            ("[::1]:5000/app:2", "https://[::1]:5000"),
        ] {
            let registry = Registry::with_transport(&name.parse()?, true, false)?;
            assert_eq!(registry.endpoint, endpoint);
            assert!(registry.agent.config().https_only());
            assert!(matches!(
                registry.agent.config().redirect_auth_headers(),
                RedirectAuthHeaders::Never
            ));
        }
        Ok(())
    }

    fn reply(listener: &TcpListener, status_and_headers: &str, body: &str) -> io::Result<String> {
        let (mut stream, _) = listener.accept()?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        let mut reader = BufReader::new(&stream);
        let mut request = String::new();
        while !request.ends_with("\r\n\r\n") {
            if reader.read_line(&mut request)? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
        // Send the complete redirect together. The client can close the
        // connection as soon as it has read the headers.
        let response = format!(
            "HTTP/1.1 {status_and_headers}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes())?;
        Ok(request)
    }

    #[test]
    fn anonymous_token_is_requested_on_challenge_and_reused_only_at_the_registry()
    -> anyhow::Result<()> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let endpoint = format!("http://{}", listener.local_addr()?);
        let registry = Registry::local_test(&endpoint);
        let server = std::thread::spawn(move || -> io::Result<_> {
            let challenge = format!(
                "401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"{endpoint}/token\",service=\"mirror\",scope=\"repository:org/app:pull,push\""
            );
            let redirect = format!("307 Temporary Redirect\r\nLocation: {endpoint}/storage");
            Ok([
                reply(&listener, &challenge, "")?,
                reply(&listener, "200 OK", r#"{"access_token":"public"}"#)?,
                reply(&listener, "200 OK", "manifest")?,
                reply(&listener, &redirect, "")?,
                reply(&listener, "200 OK", "layer")?,
            ])
        });
        let mut repository = Repository {
            registry: &registry,
            name: "org/app",
            authorization: None,
        };
        assert_eq!(
            repository.get("manifests", "v1")?.read_to_string()?,
            "manifest"
        );
        assert_eq!(repository.get("blobs", "blob")?.read_to_string()?, "layer");
        let [first, token, retry, blob, redirected] = server.join().unwrap()?;
        assert!(first.starts_with("GET /v2/org/app/manifests/v1 "));
        assert!(
            token.starts_with("GET /token?service=mirror&scope=repository%3Aorg%2Fapp%3Apull "),
            "{token}"
        );
        assert_eq!(first.lines().next(), retry.lines().next());
        assert!(blob.starts_with("GET /v2/org/app/blobs/blob "));
        assert!(redirected.starts_with("GET /storage "));
        for request in [first, token, redirected] {
            assert!(!request.to_ascii_lowercase().contains("authorization:"));
        }
        for request in [retry, blob] {
            assert!(
                request
                    .lines()
                    .any(|line| line.eq_ignore_ascii_case("Authorization: Bearer public"))
            );
        }
        Ok(())
    }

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
        let digest = format!("sha256:{}", Sha256::hex(data));
        for (size, expected, valid) in [
            (5, digest.clone(), true),
            (4, digest.clone(), false),
            (6, digest.clone(), false),
            (5, format!("sha256:{}", Sha256::hex(b"other")), false),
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
