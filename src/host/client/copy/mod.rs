//! Copy between the caller's filesystem and a running container. Only the
//! client opens host paths. Control receives guest paths and file contents.
mod guest;
mod guest_path;
mod local;
#[cfg(test)]
mod test;

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use crate::ExecutionPermit;
use crate::diagnostic::{bail, ensure};
use crate::host::policy::session::SessionCopyHostPolicy;
use crate::host::{HostResult, sessions};
use guest::Guest;
use guest_path::GuestCopyPath;
pub(crate) use guest_path::GuestCopyPathBuf;
use local::{Anchor, CopyRoot, Destination, Local, Source};

pub(crate) fn transfer(
    execution: &ExecutionPermit,
    host_policy: SessionCopyHostPolicy<'_>,
    guest_path: &GuestCopyPathBuf,
) -> HostResult<()> {
    let socket = sessions::connect(host_policy.session, execution)?;
    let mut guest = Guest::new(socket)?;
    match local::open(host_policy.host)? {
        CopyRoot::Source(source) => upload(&mut guest, source, guest_path),
        CopyRoot::Destination(destination) => download(&mut guest, destination, guest_path),
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Node {
    File(u16),
    Directory(u16),
}

impl Node {
    fn from_mode(mode: u32) -> HostResult<Self> {
        // Never transfer setuid, setgid or sticky bits between systems.
        let permissions = (mode & 0o777) as u16;
        match mode & 0o170000 {
            0o100000 => Ok(Self::File(permissions)),
            0o040000 => Ok(Self::Directory(permissions)),
            0o120000 => bail!("Cannot copy through a symbolic link"),
            _ => bail!("Only regular files and directories can be copied"),
        }
    }
}

// Preserve the caller's trailing slash and /. semantics separately. In
// particular a trailing slash must not cause lstat to follow a final link.
struct Argument<'a> {
    name: Option<&'a OsStr>,
    directory: bool,
    contents: bool,
}

impl<'a> Argument<'a> {
    fn split(path: &'a Path) -> (&'a Path, Self) {
        let mut bytes = path.as_os_str().as_bytes();
        let name = path.file_name();
        let mut contents = name.is_none();
        while bytes.len() > 1 {
            if let Some(rest) = bytes.strip_suffix(b"/") {
                bytes = rest;
            } else if let Some(rest) = bytes.strip_suffix(b"/.") {
                contents = true;
                bytes = if rest.is_empty() { b"/" } else { rest };
            } else {
                break;
            }
        }
        let argument = Self {
            name,
            directory: contents || bytes.len() != path.as_os_str().len(),
            contents,
        };
        (Path::new(OsStr::from_bytes(bytes)), argument)
    }
}

fn child_name<'a>(
    source: &Argument<'a>,
    destination: &Argument<'_>,
    from: Node,
    to: Option<Node>,
) -> HostResult<Option<&'a OsStr>> {
    if matches!(from, Node::File(_)) {
        ensure!(!source.directory, "Source is not a directory");
        ensure!(
            !destination.directory || matches!(to, Some(Node::Directory(_))),
            "Destination directory must exist"
        );
    }
    if !source.contents && matches!(to, Some(Node::Directory(_))) {
        return Ok(source.name);
    }
    Ok(None)
}

fn upload(
    guest: &mut Guest,
    anchor: Anchor<'_, Source>,
    guest_path: &GuestCopyPathBuf,
) -> HostResult<()> {
    let (path, remote) = guest_path.argument();
    let entry = anchor.entry();
    let Some(from) = entry.stat()? else {
        bail!("Local source does not exist");
    };
    let container = guest.stat(path)?;
    match child_name(&anchor.argument, &remote, from, container)? {
        Some(child) => {
            let dest = path.child(child);
            let to = guest.stat(dest.as_path())?;
            upload_entry(guest, entry, from, dest.as_path(), to, 0)
        }
        None => upload_entry(guest, entry, from, path, container, 0),
    }
}

fn download(
    guest: &mut Guest,
    anchor: Anchor<'_, Destination>,
    guest_path: &GuestCopyPathBuf,
) -> HostResult<()> {
    let (path, remote) = guest_path.argument();
    let entry = anchor.entry();
    let host = entry.stat()?;
    let Some(from) = guest.stat(path)? else {
        bail!("Container source does not exist");
    };
    match child_name(&remote, &anchor.argument, from, host)? {
        Some(child) => {
            let dir = entry.open_directory()?;
            let dest = dir.child(child)?;
            download_entry(guest, path, from, dest, dest.stat()?, 0, 0)
        }
        None => download_entry(guest, path, from, entry, host, 0, 0),
    }
}

fn temporary_name() -> HostResult<String> {
    let suffix = getrandom::u64().map_err(std::io::Error::other)?;
    Ok(format!(".kakuji-cp-{suffix:016x}"))
}

// Each level holds a directory descriptor. Bound nesting even on cyclic
// bind mounts and limit simultaneously buffered guest directory listings.
const MAX_DEPTH: usize = 128;
const MAX_NAMES: usize = 16 * 1024 * 1024;

fn upload_entry(
    guest: &mut Guest,
    source: Local<'_, Source>,
    from: Node,
    destination: GuestCopyPath<'_>,
    to: Option<Node>,
    depth: usize,
) -> HostResult<()> {
    ensure!(depth <= MAX_DEPTH, "Copy directory tree is too deep");
    match (from, to) {
        (Node::File(mode), None | Some(Node::File(_))) => {
            guest.upload(destination, source.open_file()?, mode)
        }
        (Node::Directory(mode), None | Some(Node::Directory(_))) => {
            let dir = source.open_directory()?;
            if to.is_none() {
                guest.mkdir(destination)?;
            }
            for entry in dir.entries()? {
                let entry = entry?;
                let name = entry.file_name().to_bytes();
                if matches!(name, b"." | b"..") {
                    continue;
                }
                let name = OsStr::from_bytes(name);
                let child = dir.child(name)?;
                let Some(from) = child.stat()? else {
                    bail!("Local source disappeared");
                };
                let dest = destination.child(name);
                let to = guest.stat(dest.as_path())?;
                upload_entry(guest, child, from, dest.as_path(), to, depth + 1)?;
            }
            if to.is_none() {
                guest.chmod(destination, mode)?;
            }
            Ok(())
        }
        _ => bail!("File and directory types do not match at {destination:?}"),
    }
}

fn download_entry(
    guest: &mut Guest,
    source: GuestCopyPath<'_>,
    from: Node,
    destination: Local<'_, Destination>,
    to: Option<Node>,
    depth: usize,
    buffered: usize,
) -> HostResult<()> {
    ensure!(depth <= MAX_DEPTH, "Copy directory tree is too deep");
    match (from, to) {
        (Node::File(mode), None | Some(Node::File(_))) => {
            destination.replace(mode, |file| guest.download(source, file))
        }
        (Node::Directory(mode), None | Some(Node::Directory(_))) => {
            let listing = guest.list(source, MAX_NAMES - buffered)?;
            if to.is_none() {
                destination.mkdir()?;
            }
            let dir = destination.open_directory()?;
            for record in listing.split_inclusive(|&b| b == 0) {
                let dest = dir.listed(record)?;
                let child = source.child(dest.name());
                let Some(from) = guest.stat(child.as_path())? else {
                    bail!("Container source disappeared");
                };
                download_entry(
                    guest,
                    child.as_path(),
                    from,
                    dest,
                    dest.stat()?,
                    depth + 1,
                    buffered + listing.len(),
                )?;
            }
            if to.is_none() {
                dir.chmod(mode)?;
            }
            Ok(())
        }
        _ => bail!("File and directory types do not match for {source:?}"),
    }
}
