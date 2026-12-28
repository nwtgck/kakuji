use crate::diagnostic::{bail, ensure};
use crate::image::{ImageError, ImageResult};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU16;
use std::str::FromStr;

pub(super) const DOCKER_HUB: &str = "docker.io";

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct ImageReference {
    pub(super) registry: String,
    pub(super) repository: String,
    pub(super) selector: String,
}

impl ImageReference {
    pub(crate) fn endpoint(&self) -> &str {
        match self.registry.as_str() {
            DOCKER_HUB => "registry-1.docker.io",
            host => host,
        }
    }

    pub(crate) fn repository(&self) -> &str {
        &self.repository
    }

    pub(crate) fn selector(&self) -> &str {
        &self.selector
    }

    pub(crate) fn qualified_repository(&self) -> String {
        format!("{}/{}", self.registry, self.repository)
    }

    // Docker archive tags use familiar names. Storage keys always include
    // the registry and the full repository path.
    pub(super) fn familiar_name(&self) -> String {
        // Omitting the registry must not turn a repository component into
        // a different registry when the saved tag is loaded again.
        if self.registry == DOCKER_HUB
            && !self
                .repository
                .split_once('/')
                .is_some_and(|(name, _)| registry_host(name))
        {
            let name = self
                .repository
                .strip_prefix("library/")
                .filter(|s| !s.contains('/'))
                .unwrap_or(&self.repository);
            name.to_owned()
        } else {
            format!("{}/{}", self.registry, self.repository)
        }
    }

    pub(super) fn tag(&self) -> Option<String> {
        (!self.selector.starts_with("sha256:"))
            .then(|| format!("{}:{}", self.familiar_name(), self.selector))
    }

    pub(crate) fn familiar(&self) -> String {
        self.tag()
            .unwrap_or_else(|| format!("{}@{}", self.familiar_name(), self.selector))
    }
}

impl fmt::Display for ImageReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let separator = if self.selector.starts_with("sha256:") {
            '@'
        } else {
            ':'
        };
        write!(
            f,
            "{}/{}{separator}{}",
            self.registry, self.repository, self.selector
        )
    }
}

impl FromStr for ImageReference {
    type Err = ImageError;

    fn from_str(input: &str) -> ImageResult<Self> {
        let (name, digest) = if let Some((name, digest)) = input.split_once('@') {
            digest_hex(digest)?;
            (name, Some(digest))
        } else {
            (input, None)
        };
        // Isolate the registry first so a port or IPv6 address cannot become a tag.
        // A bare name such as "alpine:3" always refers to a Docker Hub repository.
        let (registry, path) = match name.split_once('/') {
            Some((host, path)) if registry_host(host) => (parse_registry(host)?, path),
            _ => (DOCKER_HUB.to_owned(), name),
        };
        let (name, tag) = path.rsplit_once(':').unwrap_or((path, "latest"));
        ensure!(valid_tag(tag), "Invalid image tag");
        let repository = if registry == DOCKER_HUB && !name.contains('/') {
            format!("library/{name}")
        } else {
            name.to_owned()
        };
        ensure!(
            repository.len() <= 255 && repository.split('/').all(valid_component),
            "Invalid image repository"
        );
        Ok(Self {
            registry,
            repository,
            // A digest pins the manifest even when a tag is also supplied.
            selector: digest.unwrap_or(tag).to_owned(),
        })
    }
}

fn registry_host(value: &str) -> bool {
    value.contains(['.', ':']) || value.eq_ignore_ascii_case("localhost")
}

fn parse_registry(authority: &str) -> ImageResult<String> {
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !authority.ends_with(']') => {
            ensure!(
                port.bytes().all(|c| c.is_ascii_digit()),
                "Invalid registry port"
            );
            let Ok(port) = port.parse::<NonZeroU16>() else {
                bail!("Invalid registry port");
            };
            (host, Some(port))
        }
        _ => (authority, None),
    };
    let host = if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let Ok(address) = ip.parse::<Ipv6Addr>() else {
            bail!("Invalid IPv6 registry address");
        };
        format!("[{address}]")
    } else {
        ensure!(valid_host(host), "Invalid registry host");
        host.to_ascii_lowercase()
    };
    Ok(match port {
        Some(port) => format!("{host}:{port}"),
        None if host == "index.docker.io" => DOCKER_HUB.to_owned(),
        None => host,
    })
}

fn valid_host(host: &str) -> bool {
    if host.bytes().all(|c| c.is_ascii_digit() || c == b'.') {
        return host.parse::<Ipv4Addr>().is_ok();
    }
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

pub(super) fn digest_hex(digest: &str) -> ImageResult<&str> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        bail!("Expected a sha256 image digest");
    };
    ensure!(
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
        "Invalid sha256 image digest"
    );
    Ok(hex)
}

fn valid_tag(tag: &str) -> bool {
    let mut bytes = tag.bytes();
    tag.len() <= 128
        && bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn valid_component(name: &str) -> bool {
    let alphanumeric = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let mut bytes = name.bytes().peekable();
    loop {
        if !bytes.next().is_some_and(alphanumeric) {
            return false;
        }
        while bytes.next_if(|&byte| alphanumeric(byte)).is_some() {}
        match bytes.next() {
            None => return true,
            Some(b'.') => {}
            Some(b'_') => {
                bytes.next_if_eq(&b'_');
            }
            Some(b'-') => while bytes.next_if_eq(&b'-').is_some() {},
            _ => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_hub_references_have_one_canonical_store_key() -> anyhow::Result<()> {
        for name in [
            "alpine",
            "docker.io/alpine",
            "Docker.IO/alpine",
            "index.docker.io/alpine",
            "library/alpine:latest",
            "docker.io/library/alpine:latest",
        ] {
            assert_eq!(
                name.parse::<ImageReference>()?.to_string(),
                "docker.io/library/alpine:latest"
            );
        }
        assert_eq!(
            "team/alpine:3".parse::<ImageReference>()?.to_string(),
            "docker.io/team/alpine:3"
        );
        Ok(())
    }

    #[test]
    fn registry_ports_and_ipv6_are_separate_from_tags() -> anyhow::Result<()> {
        for (input, canonical) in [
            (
                "MCR.Microsoft.com/devcontainers/base:trixie",
                "mcr.microsoft.com/devcontainers/base:trixie",
            ),
            ("ghcr.io/example", "ghcr.io/example:latest"),
            ("LOCALHOST/alpine", "localhost/alpine:latest"),
            ("localhost:5000/alpine:3", "localhost:5000/alpine:3"),
            ("Mirror:05000/alpine", "mirror:5000/alpine:latest"),
            ("127.0.0.1:443/test", "127.0.0.1:443/test:latest"),
            ("[::1]/alpine", "[::1]/alpine:latest"),
            (
                "[2001:DB8:0:0::1]:5000/org/app:RC",
                "[2001:db8::1]:5000/org/app:RC",
            ),
        ] {
            let image = input.parse::<ImageReference>()?;
            assert_eq!(image.to_string(), canonical);
            assert_eq!(canonical.parse::<ImageReference>()?.to_string(), canonical);
        }
        Ok(())
    }

    #[test]
    fn saved_tags_keep_their_registry_and_repository() -> anyhow::Result<()> {
        for name in [
            "docker.io/library/busybox",
            "docker.io/library/nested/demo",
            "docker.io/localhost/demo",
            "docker.io/example.org/test:1",
            "example.org/guest:v2",
        ] {
            let image: ImageReference = name.parse()?;
            let tag = image.tag().expect("tagged input");
            assert_eq!(
                tag.parse::<ImageReference>()?.to_string(),
                image.to_string()
            );
        }
        Ok(())
    }

    #[test]
    fn digest_selects_the_manifest_even_with_a_tag() -> anyhow::Result<()> {
        let digest = format!("sha256:{}", "ab".repeat(32));
        for tag in ["", ":3"] {
            let input = format!("registry.test:5000/alpine{tag}@{digest}");
            let image = input.parse::<ImageReference>()?;
            assert_eq!(image.registry, "registry.test:5000");
            assert_eq!(image.repository, "alpine");
            assert_eq!(image.selector, digest);
            assert_eq!(
                image.to_string(),
                format!("registry.test:5000/alpine@{digest}")
            );
        }
        assert!(format!("app:!@{digest}").parse::<ImageReference>().is_err());
        Ok(())
    }

    #[test]
    fn rejects_invalid_registry_names_and_image_components() {
        for name in [
            "",
            "../alpine",
            "alpine/..",
            "a?b",
            "alpine@sha256:abcd",
            "https://registry.example/alpine",
            "user@registry.example/alpine",
            "registry.example/",
            "registry.example//alpine",
            "registry.example/../alpine",
            "registry.example/Alpine",
            "registry.example/alpine:",
            "registry.example/alpine?a=b",
            "registry.example#fragment/alpine",
            "registry..example/alpine",
            "registry-.example/alpine",
            "bad name.example/alpine",
            "127.0.0.256/alpine",
            ":5000/alpine",
            "localhost:/alpine",
            "localhost:+80/alpine",
            "localhost:0/alpine",
            "localhost:65536/alpine",
            "localhost:port/alpine",
            "::1/alpine",
            "[not:ipv6]/alpine",
            "[::1/alpine",
            "[::1]x:80/alpine",
            "registry.example/alpine@sha256:abc",
        ] {
            assert!(name.parse::<ImageReference>().is_err(), "Accepted {name}");
        }
    }
}
