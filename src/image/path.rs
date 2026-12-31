use super::ImageResult;
use super::rootfs::MAX_PATH;
use crate::diagnostic::{bail, ensure};
use std::borrow::Borrow;

fn check_path(path: &[u8]) -> ImageResult<()> {
    ensure!(
        path.len() <= MAX_PATH && !path.starts_with(b"/") && !path.contains(&0),
        "Invalid archive path"
    );
    Ok(())
}

// Both the outer Docker tar and its layers permit redundant separators
// and dot components. Only layer entries become guest filesystem names.
pub(super) fn archive_path(path: &[u8]) -> ImageResult<Vec<u8>> {
    check_path(path)?;
    let mut normalized = Vec::with_capacity(path.len());
    for component in path.split(|&byte| byte == b'/') {
        match component {
            b"." | b"" => {}
            b".." => bail!("Parent directory in archive path"),
            part => {
                if !normalized.is_empty() {
                    normalized.push(b'/');
                }
                normalized.extend_from_slice(part);
            }
        }
    }
    if normalized.is_empty() {
        normalized.push(b'.');
    }
    normalized.shrink_to_fit();
    Ok(normalized)
}

/// A canonical root-relative name for a filesystem entry or hard link.
/// A symlink target is file content and can contain absolute or parent paths.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct ImageEntryPath(Vec<u8>);

impl ImageEntryPath {
    pub(super) fn root() -> Self {
        Self(b".".to_vec())
    }

    pub(super) fn from_tar(path: &[u8]) -> ImageResult<Self> {
        archive_path(path).map(Self)
    }

    pub(super) fn from_prepared(path: Vec<u8>) -> ImageResult<Self> {
        // Prepared metadata must already be canonical. Check the received
        // buffer in place, without allocating a second copy of each path.
        check_path(&path)?;
        let mut canonical = true;
        for component in path.split(|&byte| byte == b'/') {
            match component {
                b"." | b"" => canonical = false,
                b".." => bail!("Parent directory in archive path"),
                _ => {}
            }
        }
        ensure!(canonical || path == b".", "Invalid prepared rootfs path");
        Ok(Self(path))
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        let Self(path) = self;
        path
    }

    #[cfg(unix)]
    pub(super) fn into_bytes(self) -> Vec<u8> {
        let Self(path) = self;
        path
    }

    pub(super) fn parent_and_name(&self) -> (&[u8], &[u8]) {
        split_name(self.as_bytes())
    }

    // Root is checked once for the entire tree. Every other parent is a
    // canonical prefix, so it need not be normalized or revalidated.
    pub(super) fn non_root_parents(&self) -> impl Iterator<Item = ImageParent<'_>> {
        let mut path = self.as_bytes();
        std::iter::from_fn(move || {
            let (parent, _) = split_name(path);
            path = parent;
            (parent != b".").then_some(ImageParent(parent))
        })
    }
}

// The byte ordering of the table also supports borrowed lookups and
// whiteout ranges whose trailing separator isn't an entry name.
impl Borrow<[u8]> for ImageEntryPath {
    fn borrow(&self) -> &[u8] {
        self.as_bytes()
    }
}

pub(super) struct ImageParent<'a>(&'a [u8]);

impl ImageParent<'_> {
    pub(super) fn as_bytes(&self) -> &[u8] {
        let Self(path) = self;
        path
    }

    pub(super) fn to_entry(&self) -> ImageEntryPath {
        ImageEntryPath(self.as_bytes().to_vec())
    }
}

fn split_name(path: &[u8]) -> (&[u8], &[u8]) {
    path.iter()
        .rposition(|&byte| byte == b'/')
        .map_or((b".".as_slice(), path), |index| {
            (&path[..index], &path[index + 1..])
        })
}

#[cfg(test)]
mod test {
    use super::{ImageEntryPath, MAX_PATH};

    #[test]
    fn tar_normalizes_entries_and_prepared_images_require_the_canonical_form() -> anyhow::Result<()>
    {
        for (raw, expected) in [
            (&b""[..], &b"."[..]),
            (b".", b"."),
            (b"./", b"."),
            (b"a/b", b"a/b"),
            (b"./a//./b/", b"a/b"),
            (b".hidden/\xff", b".hidden/\xff"),
        ] {
            let path = ImageEntryPath::from_tar(raw)?;
            assert_eq!(path.as_bytes(), expected);
            assert_eq!(ImageEntryPath::from_prepared(expected.to_vec())?, path);
            if raw != expected {
                assert!(ImageEntryPath::from_prepared(raw.to_vec()).is_err());
            }
        }
        for raw in [
            &b"/absolute"[..],
            b"../a",
            b"a/../b",
            b"a/..",
            b"a\0b",
            &[b'x'; MAX_PATH + 1],
        ] {
            assert!(ImageEntryPath::from_tar(raw).is_err());
            assert!(ImageEntryPath::from_prepared(raw.to_vec()).is_err());
        }
        Ok(())
    }
}
