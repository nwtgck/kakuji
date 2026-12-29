//! The Dockerfile never chooses a host path. Walk the explicitly supplied
//! context one component at a time, with no symlink traversal at any step.
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{self, AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use super::{
    dockerfile,
    ignore::Ignore,
    layer::{self, Layer},
};
use crate::diagnostic::{bail, ensure};
use crate::guest::layer as wire;
use crate::host::files;
use crate::host::policy::images::{BuildContextReadHostPolicy, DockerfileReadHostPolicy};
use crate::image::ImageResult;

fn text(input: impl Read) -> ImageResult<String> {
    let mut source = String::new();
    input
        .take(dockerfile::LIMIT as u64 + 1)
        .read_to_string(&mut source)?;
    ensure!(
        source.len() <= dockerfile::LIMIT,
        "Build text exceeds 2 MiB"
    );
    Ok(source)
}

pub(super) fn read<R: Read>(
    host_policy: BuildContextReadHostPolicy,
    stdin: impl FnOnce() -> R,
) -> ImageResult<(String, Option<Context>)> {
    let (path, dockerfile_host_policy) = match host_policy {
        BuildContextReadHostPolicy::Stdin => return Ok((text(stdin())?, None)),
        BuildContextReadHostPolicy::Directory { root, dockerfile } => (root, dockerfile),
    };
    // No separate path argument can override the selected context. Beneath
    // its descriptor each component is opened with NOFOLLOW.
    let root = File::from(fs::open(
        &path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let rules = match specific_rules(&root, &path, &dockerfile_host_policy)? {
        Some(rules) => rules,
        None => ignore_file(&root, OsStr::new(".dockerignore"))?.unwrap_or_default(),
    };
    let source = match dockerfile_host_policy {
        DockerfileReadHostPolicy::InContext => text(regular(&root, OsStr::new("Dockerfile"))?)?,
        DockerfileReadHostPolicy::Stdin => text(stdin())?,
        DockerfileReadHostPolicy::File(file_host_policy) => text(files::open(&file_host_policy)?)?,
    };
    Ok((source, Some(Context { root, rules })))
}

pub(super) struct Context {
    root: File,
    rules: Ignore,
}

const READ: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY);

fn directory(parent: &File, name: &OsStr) -> ImageResult<File> {
    Ok(fs::openat(parent, name, READ | OFlags::DIRECTORY, Mode::empty())?.into())
}

fn regular(parent: &File, name: &OsStr) -> ImageResult<File> {
    let file = File::from(fs::openat(parent, name, READ, Mode::empty())?);
    ensure!(
        file.metadata()?.is_file(),
        "Not a regular build input: {name:?}"
    );
    Ok(file)
}

fn ignore_file(dir: &File, name: &OsStr) -> ImageResult<Option<Ignore>> {
    match fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e.into()),
        Ok(_) => Ok(Some(Ignore::parse(&text(regular(dir, name)?)?)?)),
    }
}

// An explicitly supplied Dockerfile can live outside the context. Only
// discover adjacent ignore files when the directory is inside the context.
fn specific_rules(
    root: &File,
    path: &Path,
    dockerfile_host_policy: &DockerfileReadHostPolicy,
) -> ImageResult<Option<Ignore>> {
    let file = match dockerfile_host_policy {
        DockerfileReadHostPolicy::InContext => {
            return ignore_file(root, OsStr::new("Dockerfile.dockerignore"));
        }
        DockerfileReadHostPolicy::Stdin => return Ok(None),
        DockerfileReadHostPolicy::File(file_host_policy) => {
            file_host_policy.path().canonicalize()?
        }
    };
    let root_path = path.canonicalize()?;
    let Ok(relative) = file.strip_prefix(root_path) else {
        return Ok(None);
    };
    let (Some(parent), Some(base)) = (relative.parent(), relative.file_name()) else {
        return Ok(None);
    };
    let mut dir = root.try_clone()?;
    for component in parent.iter() {
        dir = directory(&dir, component)?;
    }
    let mut name = base.to_owned();
    name.push(".dockerignore");
    ignore_file(&dir, &name)
}

impl Context {
    pub(super) fn copy(
        &self,
        layer: &mut Layer<'_>,
        name: &str,
        target: &Path,
        into_dir: bool,
        mode: Option<u32>,
    ) -> ImageResult<()> {
        ensure!(
            !name.is_empty() && !name.contains(['*', '?', '[']),
            "Expected a literal COPY source, got {name:?}"
        );
        let mut path = PathBuf::new();
        for component in Path::new(name).components() {
            match component {
                Component::CurDir | Component::RootDir => {}
                Component::Normal(piece) => path.push(piece),
                _ => bail!("Unsafe COPY source {name:?}"),
            }
        }
        let mut parent = self.root.try_clone()?;
        if let Some(ancestor) = path.parent() {
            for component in ancestor.iter() {
                parent = directory(&parent, component)?;
            }
        }
        let basename = path.file_name().unwrap_or(OsStr::new("."));
        ensure!(
            self.rules.include(&path),
            "COPY source excluded by .dockerignore: {name:?}"
        );
        let kind = fs::statat(&parent, basename, AtFlags::SYMLINK_NOFOLLOW)?;
        let kind = FileType::from_raw_mode(kind.st_mode);
        let name = (kind != FileType::Directory).then_some(basename);
        let target = layer.copy_target(target, name, into_dir)?;
        self.visit(layer, &parent, &path, &target, mode, 0)
    }

    fn visit(
        &self,
        layer: &mut Layer<'_>,
        parent: &File,
        path: &Path,
        target: &Path,
        mode: Option<u32>,
        depth: usize,
    ) -> ImageResult<()> {
        ensure!(depth <= 128, "Build context is nested too deeply");
        let name = path.file_name().unwrap_or(OsStr::new("."));
        let include = self.rules.include(path);
        if !include && !self.rules.has_exceptions() {
            return Ok(());
        }
        let stat = fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                let dir = directory(parent, name)?;
                if include {
                    layer.directory(target, mode.unwrap_or(dir.metadata()?.mode() & 0o777))?;
                }
                for entry in fs::Dir::read_from(&dir)? {
                    let entry = entry?;
                    let bytes = entry.file_name().to_bytes();
                    if matches!(bytes, b"." | b"..") {
                        continue;
                    }
                    let name = OsStr::from_bytes(bytes);
                    self.visit(
                        layer,
                        &dir,
                        &path.join(name),
                        &target.join(name),
                        mode,
                        depth + 1,
                    )?;
                }
            }
            _ if !include => {}
            FileType::RegularFile => {
                let file = regular(parent, name)?;
                let meta = file.metadata()?;
                let mut h = layer::header(mode.unwrap_or(meta.mode() & 0o777), meta.len());
                h.set_mtime(meta.mtime().max(0) as u64);
                layer.copy_file(target, wire::FILE, h, file)?;
            }
            FileType::Symlink if depth != 0 => {
                let link = fs::readlinkat(parent, name, Vec::new())?;
                let bytes = link.as_bytes();
                layer.copy_file(
                    target,
                    wire::SYMLINK,
                    layer::header(0o777, bytes.len() as u64),
                    bytes,
                )?;
            }
            FileType::Symlink => bail!("Cannot follow a COPY source symlink: {path:?}"),
            _ => bail!("Unsupported file in build context: {path:?}"),
        }
        Ok(())
    }
}
