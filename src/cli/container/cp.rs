//! Copy between the caller's filesystem and a running container. Only the
//! client opens host paths. Control receives guest paths and file contents.
mod guest;
mod local;
#[cfg(test)]
mod test;

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use crate::cli::CliResult;
use crate::diagnostic::{bail, ensure};
use clap::Args;
use guest::Guest;
use local::Local;

#[derive(Args)]
pub(super) struct CpArgs {
    /// Local path or CONTAINER:PATH. End a directory with /. to copy its contents.
    #[arg(value_name = "SRC")]
    source: PathBuf,
    /// Destination on the other side. Its parent directory must exist.
    #[arg(value_name = "DEST")]
    destination: PathBuf,
}

enum Operand<'a> {
    Local(&'a Path),
    Container(&'a str, PathBuf),
}

fn operand(path: &Path) -> CliResult<Operand<'_>> {
    let bytes = path.as_os_str().as_bytes();
    ensure!(!bytes.is_empty(), "Expected a copy path");
    // An explicit ./ or / disambiguates a local name containing a colon.
    if let Some(index) = bytes.iter().position(|&b| b == b':' || b == b'/')
        && bytes[index] == b':'
    {
        let (name, rest) = bytes.split_at(index);
        ensure!(
            !name.is_empty() && rest.len() > 1,
            "Expected CONTAINER:PATH"
        );
        let Ok(name) = std::str::from_utf8(name) else {
            bail!("Invalid container name");
        };
        let path = Path::new("/").join(OsStr::from_bytes(&rest[1..]));
        return Ok(Operand::Container(name, path));
    }
    ensure!(bytes != b"-", "Copying tar streams is not supported");
    Ok(Operand::Local(path))
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Node {
    File(u16),
    Directory(u16),
}

impl Node {
    fn from_mode(mode: u32) -> CliResult<Self> {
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
    path: &'a Path,
    directory: bool,
    contents: bool,
}

impl<'a> Argument<'a> {
    fn new(path: &'a Path) -> Self {
        let mut bytes = path.as_os_str().as_bytes();
        let mut contents = path.file_name().is_none();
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
        Self {
            path: Path::new(OsStr::from_bytes(bytes)),
            directory: contents || bytes.len() != path.as_os_str().len(),
            contents,
        }
    }
}

fn child_name<'a>(
    source: &Argument<'a>,
    destination: &Argument<'_>,
    from: Node,
    to: Option<Node>,
) -> CliResult<Option<&'a OsStr>> {
    if matches!(from, Node::File(_)) {
        ensure!(!source.directory, "Source is not a directory");
        ensure!(
            !destination.directory || matches!(to, Some(Node::Directory(_))),
            "Destination directory must exist"
        );
    }
    if !source.contents && matches!(to, Some(Node::Directory(_))) {
        return Ok(source.path.file_name());
    }
    Ok(None)
}

pub(super) fn cp(args: CpArgs) -> CliResult<u8> {
    let source = operand(&args.source)?;
    let destination = operand(&args.destination)?;
    let (name, local, remote, upload) = match (&source, &destination) {
        (Operand::Local(local), Operand::Container(name, remote)) => (name, local, remote, true),
        (Operand::Container(name, remote), Operand::Local(local)) => (name, local, remote, false),
        _ => bail!("Specify one local path and one CONTAINER:PATH"),
    };

    let mut guest = Guest::new(super::sessions::connect(name)?)?;
    let local = Argument::new(local);
    let remote = Argument::new(remote);
    let (parent, name) = local::anchor(local.path)?;
    let entry = Local::new(&parent, name);
    let host = entry.stat()?;
    let container = guest.stat(remote.path)?;
    if upload {
        let Some(from) = host else {
            bail!("Local source does not exist");
        };
        match child_name(&local, &remote, from, container)? {
            Some(child) => {
                let dest = remote.path.join(child);
                let to = guest.stat(&dest)?;
                upload_entry(&mut guest, entry, from, &dest, to, 0)?;
            }
            None => upload_entry(&mut guest, entry, from, remote.path, container, 0)?,
        }
    } else {
        let Some(from) = container else {
            bail!("Container source does not exist");
        };
        match child_name(&remote, &local, from, host)? {
            Some(child) => {
                let dir = entry.open_directory()?;
                let dest = Local::new(&dir, child);
                download_entry(&mut guest, remote.path, from, dest, dest.stat()?, 0, 0)?;
            }
            None => download_entry(&mut guest, remote.path, from, entry, host, 0, 0)?,
        }
    }
    Ok(0)
}

fn temporary_name() -> CliResult<String> {
    let suffix = getrandom::u64().map_err(std::io::Error::other)?;
    Ok(format!(".kakuji-cp-{suffix:016x}"))
}

// Each level holds a directory descriptor. Bound nesting even on cyclic
// bind mounts and limit simultaneously buffered guest directory listings.
const MAX_DEPTH: usize = 128;
const MAX_NAMES: usize = 16 * 1024 * 1024;

fn upload_entry(
    guest: &mut Guest,
    source: Local<'_>,
    from: Node,
    destination: &Path,
    to: Option<Node>,
    depth: usize,
) -> CliResult<()> {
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
            for entry in rustix::fs::Dir::read_from(&dir)? {
                let entry = entry?;
                let name = entry.file_name().to_bytes();
                if matches!(name, b"." | b"..") {
                    continue;
                }
                let name = OsStr::from_bytes(name);
                let child = Local::new(&dir, name);
                let Some(from) = child.stat()? else {
                    bail!("Local source disappeared");
                };
                let dest = destination.join(name);
                let to = guest.stat(&dest)?;
                upload_entry(guest, child, from, &dest, to, depth + 1)?;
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
    source: &Path,
    from: Node,
    destination: Local<'_>,
    to: Option<Node>,
    depth: usize,
    buffered: usize,
) -> CliResult<()> {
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
            for name in listing.split_inclusive(|&b| b == 0) {
                let name = local::entry_name(name)?;
                let child = source.join(name);
                let Some(from) = guest.stat(&child)? else {
                    bail!("Container source disappeared");
                };
                let dest = Local::new(&dir, name);
                download_entry(
                    guest,
                    &child,
                    from,
                    dest,
                    dest.stat()?,
                    depth + 1,
                    buffered + listing.len(),
                )?;
            }
            if to.is_none() {
                local::chmod(&dir, mode)?;
            }
            Ok(())
        }
        _ => bail!("File and directory types do not match for {source:?}"),
    }
}
