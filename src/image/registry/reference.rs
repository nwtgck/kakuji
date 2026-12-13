use crate::diagnostic::{bail, ensure};
use crate::image::{ImageError, ImageResult};
use std::fmt;
use std::str::FromStr;

#[derive(Clone)]
pub(crate) struct ImageReference {
    pub(super) repository: String,
    pub(super) selector: String,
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
            "docker.io/{}{separator}{}",
            self.repository, self.selector
        )
    }
}

impl FromStr for ImageReference {
    type Err = ImageError;

    fn from_str(input: &str) -> ImageResult<Self> {
        let (name, selector) = if let Some((name, digest)) = input.split_once('@') {
            digest_hex(digest)?;
            (name, digest)
        } else {
            let (name, tag) = input.rsplit_once(':').unwrap_or((input, "latest"));
            ensure!(valid_tag(tag), "Invalid image tag");
            (name, tag)
        };
        let name = match name.split_once('/') {
            Some(("docker.io", repository)) => repository,
            Some((host, _)) if host.contains(['.', ':']) || host == "localhost" => {
                bail!("Expected a Docker Hub image reference");
            }
            _ => name,
        };
        let repository = if name.contains('/') {
            name.to_owned()
        } else {
            format!("library/{name}")
        };
        ensure!(
            repository.len() <= 255 && repository.split('/').all(valid_component),
            "Invalid image repository"
        );
        Ok(Self {
            repository,
            selector: selector.to_owned(),
        })
    }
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
            "library/alpine:latest",
            "docker.io/library/alpine:latest",
        ] {
            assert_eq!(
                name.parse::<ImageReference>()?.to_string(),
                "docker.io/library/alpine:latest"
            );
        }
        for name in [
            "../alpine",
            "alpine/..",
            "a?b",
            "registry.example/alpine",
            "alpine@sha256:abcd",
        ] {
            assert!(name.parse::<ImageReference>().is_err(), "Accepted {name}");
        }
        Ok(())
    }
}
