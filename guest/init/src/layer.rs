//! Export a successful RUN's private OverlayFS upper. No application
//! processes remain, and none of the image's mount points are traversed.
use super::layer_format::*;
use rustix::fs::lgetxattr;
use rustix::io::Errno;
use std::collections::HashMap;
use std::fs::{self, File, Metadata};
use std::io::{self, BufWriter, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

// A directory with xwhiteouts may have opaque=x, which does not hide
// the lower directory. Only opaque=y means Docker's .wh..wh..opq.
fn attribute(path: &Path, name: &str) -> io::Result<Option<u8>> {
    let mut byte = [0];
    match lgetxattr(path, name, &mut byte[..]) {
        Ok(_) => Ok(Some(byte[0])),
        Err(Errno::NODATA) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

struct Layer {
    out: BufWriter<File>,
    buffer: [u8; 16384],
    remaining: u64,
    links: HashMap<(u64, u64), PathBuf>,
}

impl Layer {
    fn header(&mut self, tag: u8, path: &Path, meta: &Metadata, payload: u64) -> io::Result<()> {
        let bytes = path.as_os_str().as_bytes();
        let len = u32::try_from(bytes.len()).map_err(|_| io::ErrorKind::InvalidData)?;
        let mtime = u64::try_from(meta.mtime()).map_err(|_| io::ErrorKind::InvalidData)?;
        self.remaining = self
            .remaining
            .checked_sub((1 + HEADER + bytes.len()) as u64)
            .and_then(|n| n.checked_sub(payload))
            .ok_or_else(|| io::Error::other("RUN layer is too large"))?;
        self.out.write_all(&[tag])?;
        self.out.write_all(&len.to_le_bytes())?;
        self.out.write_all(&(meta.mode() & 0o7777).to_le_bytes())?;
        self.out.write_all(&meta.uid().to_le_bytes())?;
        self.out.write_all(&meta.gid().to_le_bytes())?;
        self.out.write_all(&mtime.to_le_bytes())?;
        self.out.write_all(&payload.to_le_bytes())?;
        self.out
            .write_all(&(meta.mtime_nsec() as u32).to_le_bytes())?;
        self.out.write_all(bytes)
    }

    fn link(&mut self, tag: u8, path: &Path, meta: &Metadata, target: &Path) -> io::Result<()> {
        let data = target.as_os_str().as_bytes();
        self.header(tag, path, meta, data.len() as u64)?;
        self.out.write_all(data)
    }

    fn entry(&mut self, path: &Path, name: &Path, meta: &Metadata) -> io::Result<()> {
        let kind = meta.file_type();
        if kind.is_dir() {
            self.header(DIR, name, meta, 0)?;
            if attribute(path, "trusted.overlay.opaque")? == Some(b'y') {
                self.header(OPAQUE, name, meta, 0)?;
            }
        } else if (kind.is_char_device() && meta.rdev() == 0)
            || (kind.is_file()
                && meta.len() == 0
                && attribute(path, "trusted.overlay.whiteout")?.is_some())
        {
            self.header(WHITEOUT, name, meta, 0)?;
        } else if kind.is_symlink() {
            self.link(SYMLINK, name, meta, &fs::read_link(path)?)?;
        } else if kind.is_file() {
            if meta.nlink() > 1 {
                let id = (meta.dev(), meta.ino());
                if let Some(first) = self.links.get(&id).cloned() {
                    return self.link(HARDLINK, name, meta, &first);
                }
                self.links.insert(id, name.to_owned());
            }
            self.header(FILE, name, meta, meta.len())?;
            // io::copy can splice pages directly to the virtio port. It
            // accepts ordinary writes, not scatter/gather page chains.
            let mut file = File::open(path)?;
            let mut remaining = meta.len();
            while remaining > 0 {
                let len = remaining.min(self.buffer.len() as u64) as usize;
                file.read_exact(&mut self.buffer[..len])?;
                self.out.write_all(&self.buffer[..len])?;
                remaining -= len as u64;
            }
        } else {
            return Err(io::Error::other(format!(
                "Unsupported file in RUN layer: {name:?}"
            )));
        }
        Ok(())
    }
}

pub(super) fn write(output: File) -> io::Result<()> {
    let root = Path::new("/changes/upper");
    let mut layer = Layer {
        out: BufWriter::with_capacity(16384, output),
        buffer: [0; 16384],
        remaining: (8 << 30) - 1,
        links: HashMap::new(),
    };
    layer.header(DIR, Path::new("."), &fs::metadata(root)?, 0)?;
    // Walk iteratively. Deep trees must not consume PID 1's call stack.
    let mut dirs = vec![fs::read_dir(root)?];
    while let Some(dir) = dirs.last_mut() {
        let Some(entry) = dir.next() else {
            dirs.pop();
            continue;
        };
        let path = entry?.path();
        let name = path
            .strip_prefix(root)
            .map_err(|_| io::ErrorKind::InvalidData)?;
        // The launcher creates these mount points even in an empty image.
        if matches!(name.as_os_str().as_bytes(), b"dev" | b"sys" | b"proc") {
            continue;
        }
        let meta = fs::symlink_metadata(&path)?;
        layer.entry(&path, name, &meta)?;
        if meta.is_dir() {
            dirs.push(fs::read_dir(path)?);
        }
    }
    layer.out.write_all(&[END])?;
    layer.out.flush()
}
