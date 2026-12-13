//! Bind mounts use a private launcher/worker channel. Only the launcher
//! resolves host names. Open regular files are transferred once, so reads
//! and writes do not copy their payloads through the launcher.
use crate::host::HostResult;
mod server;

use super::channel::Control;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::FileExt as _;
use std::path::PathBuf;
use std::rc::Rc;

use rustix::fs::Timespec;

pub(crate) use server::Sources;
pub(super) use server::serve;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Binding {
    pub(crate) source: PathBuf,
    pub(crate) destination: Vec<u8>,
    pub(crate) writable: bool,
}

const INODE_MASK: u64 = (1 << 56) - 1;
const MAX_PATH: usize = 4096;
const MAX_REPLY: usize = 8 << 20;
const LOOKUP: u8 = 1;
const LIST: u8 = 2;
const OPEN: u8 = 3;
const CREATE: u8 = 4;
const MKDIR: u8 = 5;
const REMOVE: u8 = 6;
const RMDIR: u8 = 7;
const RENAME: u8 = 8;
const TRUNCATE: u8 = 9;
const CLOSE: u8 = 10;
const SYMLINK: u8 = 11;
const CHMOD: u8 = 12;
const TIMES: u8 = 13;
const SYNC: u8 = 14;
const READ: u64 = 1;
const WRITE: u64 = 2;
const TRUNC: u64 = 4;
const EIO: i32 = 5;
const EROFS: i32 = 30;

fn reply() -> Result<Vec<u8>, i32> {
    let mut header = [0; 4];
    Control.read_exact(&mut header).map_err(|_| EIO)?;
    let len = i32::from_le_bytes(header);
    if len < 0 {
        return Err(len.checked_neg().unwrap_or(EIO));
    }
    if len as usize > MAX_REPLY {
        return Err(EIO);
    }
    let mut data = vec![0; len as usize];
    Control.read_exact(&mut data).map_err(|_| EIO)?;
    Ok(data)
}

pub(crate) struct Mount {
    index: u8,
    pub(crate) target: Vec<u8>,
    pub(crate) writable: bool,
    pub(crate) directory: bool,
    pub(crate) root_inode: u64,
}

pub(crate) fn receive() -> HostResult<Vec<Rc<Mount>>> {
    let data = reply().map_err(io::Error::from_raw_os_error)?;
    let targets: Vec<(Vec<u8>, bool, bool, u64)> = serde_json::from_slice(&data)?;
    targets
        .into_iter()
        .enumerate()
        .map(|(i, (target, writable, directory, root_inode))| {
            Ok(Rc::new(Mount {
                index: i.try_into()?,
                target,
                writable,
                directory,
                root_inode,
            }))
        })
        .collect()
}

#[derive(Clone)]
pub(crate) struct Entry {
    pub(crate) mount: Rc<Mount>,
    pub(crate) path: Vec<u8>,
}

pub(crate) struct Metadata {
    pub(crate) inode: u64,
    pub(crate) mode: u16,
    pub(crate) size: u64,
    pub(crate) modified: Timespec,
    pub(crate) link: Option<Vec<u8>>,
}

type WireMetadata = (u64, u16, u64, i64, i64, Option<Vec<u8>>);
pub(crate) type Child = (Vec<u8>, u64, u16);

impl From<WireMetadata> for Metadata {
    fn from((inode, mode, size, tv_sec, tv_nsec, link): WireMetadata) -> Self {
        Self {
            inode,
            mode,
            size,
            modified: Timespec { tv_sec, tv_nsec },
            link,
        }
    }
}

impl Mount {
    // Launcher indices are u8. Keep low guest mount IDs for built-in filesystems.
    pub(crate) fn mount_id(&self) -> u64 {
        256 + u64::from(self.index)
    }

    pub(crate) fn inode(&self, local: u64) -> u64 {
        (1 << 62) | (u64::from(self.index) << 56) | (local & INODE_MASK)
    }
}

impl Entry {
    pub(crate) fn check_write(&self) -> Result<(), i32> {
        if self.mount.writable {
            Ok(())
        } else {
            Err(EROFS)
        }
    }

    fn request(&self, op: u8, parameter: u64, extra: &[u8]) -> Result<Vec<u8>, i32> {
        if self.path.len() > MAX_PATH || extra.len() > MAX_PATH {
            return Err(36);
        }
        let mut frame = Vec::with_capacity(14 + self.path.len() + extra.len());
        frame.extend([op, self.mount.index]);
        frame.extend(parameter.to_le_bytes());
        frame.extend((self.path.len() as u16).to_le_bytes());
        frame.extend((extra.len() as u16).to_le_bytes());
        frame.extend(&self.path);
        frame.extend(extra);
        Control.write_all(&frame).map_err(|_| EIO)?;
        reply()
    }

    pub(crate) fn guest_path(&self) -> Vec<u8> {
        let mut path = vec![b'/'];
        path.extend(&self.mount.target);
        if !self.path.is_empty() {
            path.push(b'/');
            path.extend(&self.path);
        }
        path
    }

    pub(crate) fn metadata(&self) -> Result<Metadata, i32> {
        let bytes = self.request(LOOKUP, 0, &[])?;
        serde_json::from_slice::<WireMetadata>(&bytes)
            .map(Into::into)
            .map_err(|_| EIO)
    }

    pub(crate) fn list(&self, inode: u64) -> Result<Vec<Child>, i32> {
        serde_json::from_slice(&self.request(LIST, inode & INODE_MASK, &[])?).map_err(|_| EIO)
    }

    pub(crate) fn open(
        &self,
        read: bool,
        write: bool,
        truncate: bool,
        create: Option<u16>,
    ) -> Result<Opened, i32> {
        if (write || truncate || create.is_some()) && !self.mount.writable {
            return Err(EROFS);
        }
        let flags = u64::from(read) * READ | u64::from(write) * WRITE | u64::from(truncate) * TRUNC;
        let op = if create.is_some() { CREATE } else { OPEN };
        let bytes = self.request(op, flags | u64::from(create.unwrap_or_default()) << 16, &[])?;
        let id = u64::from_le_bytes(bytes.try_into().map_err(|_| EIO)?);
        let [file] = super::process::receive_files(b'M').map_err(|_| EIO)?;
        Ok(Opened {
            entry: self.clone(),
            file,
            id,
        })
    }

    pub(crate) fn chmod(&self, file: Option<&Opened>, mode: u16) -> Result<(), i32> {
        self.check_write()?;
        self.attributes(file, CHMOD, &mode.to_le_bytes())
    }

    pub(crate) fn times(
        &self,
        file: Option<&Opened>,
        times: [Option<Timespec>; 2],
    ) -> Result<(), i32> {
        self.check_write()?;
        let values = times.map(|t| t.map(|t| (t.tv_sec, t.tv_nsec)));
        self.attributes(file, TIMES, &serde_json::to_vec(&values).map_err(|_| EIO)?)
    }

    pub(crate) fn sync(&self, file: Option<&Opened>) -> Result<(), i32> {
        if !self.mount.writable {
            return Ok(());
        }
        self.attributes(file, SYNC, &[])
    }

    fn attributes(&self, file: Option<&Opened>, op: u8, data: &[u8]) -> Result<(), i32> {
        self.request(op, file.map_or(0, |file| file.id), data)
            .map(drop)
    }

    pub(crate) fn mkdir(&self, mode: u16) -> Result<(), i32> {
        self.request(MKDIR, u64::from(mode), &[]).map(drop)
    }
    pub(crate) fn symlink(&self, target: &[u8]) -> Result<(), i32> {
        self.request(SYMLINK, 0, target).map(drop)
    }
    pub(crate) fn remove(&self, directory: bool) -> Result<(), i32> {
        self.request(if directory { RMDIR } else { REMOVE }, 0, &[])
            .map(drop)
    }
    pub(crate) fn rename(&self, to: &Self) -> Result<(), i32> {
        if self.mount.index != to.mount.index {
            return Err(18);
        }
        self.request(RENAME, 0, &to.path).map(drop)
    }
}

pub(crate) struct Opened {
    entry: Entry,
    file: File,
    id: u64,
}

impl Drop for Opened {
    fn drop(&mut self) {
        if self.id != 0 {
            let _ = self.entry.request(CLOSE, self.id, &[]);
        }
    }
}

impl Opened {
    pub(crate) fn read(&self, offset: u64, out: &mut [u8]) -> Result<usize, i32> {
        self.file.read_at(out, offset).map_err(server::errno)
    }
    pub(crate) fn write(&self, offset: u64, data: &[u8]) -> Result<usize, i32> {
        // A second write may fail after the first one reached a host limit.
        // Return the first count so the guest advances its file position.
        self.file.write_at(data, offset).map_err(server::errno)
    }
    pub(crate) fn size(&self) -> Result<u64, i32> {
        let metadata =
            rustix::fs::fstat(&self.file).map_err(|error| server::errno(error.into()))?;
        u64::try_from(metadata.st_size).map_err(|_| 75) // EOVERFLOW
    }
    pub(crate) fn metadata(&self) -> Result<Metadata, i32> {
        server::file_metadata(&self.file)
            .map(Into::into)
            .map_err(server::errno)
    }
    pub(crate) fn truncate(&self, size: u64) -> Result<(), i32> {
        if self.id == 0 {
            return Err(9);
        }
        self.entry
            .request(TRUNCATE, self.id, &size.to_le_bytes())
            .map(drop)
    }
}

#[cfg(target_os = "linux")]
#[test]
fn mounted_file_reports_the_first_host_write_count() -> anyhow::Result<()> {
    use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};

    let file = File::from(memfd_create(
        c"kakuji-mounted-write",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?);
    let size = 64 * 1024;
    file.set_len(size)?;
    fcntl_add_seals(&file, SealFlags::GROW)?;
    let entry = Entry {
        mount: Rc::new(Mount {
            index: 0,
            target: b"/test".to_vec(),
            writable: true,
            directory: false,
            root_inode: 1,
        }),
        path: Vec::new(),
    };
    let opened = Opened { entry, file, id: 0 };
    // Use the same kernel's pwrite as the oracle. A growing write may
    // transfer the part before the seal or reject the request outright.
    let data = vec![1; 2 * size as usize];
    let expected = opened.file.write_at(&data, 0).map_err(server::errno);
    assert_eq!(opened.write(0, &data), expected);
    assert_eq!(opened.write(size, b"x"), Err(1)); // EPERM
    assert_eq!(opened.write(0, b"x"), Ok(1));
    let mut byte = [0];
    assert_eq!(opened.read(0, &mut byte), Ok(1));
    assert_eq!(byte, [b'x']);
    Ok(())
}
