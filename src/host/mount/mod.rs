//! Bind mounts use a private launcher/worker channel. Only the launcher
//! resolves host names. Open regular files are transferred once, so reads
//! and writes do not copy their payloads through the launcher.
use crate::host::HostResult;
use crate::host::policy::mount::ShareModeHostPolicy;
mod server;
mod target;

use super::channel::Control;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::FileExt as _;
use std::rc::Rc;

use rustix::fs::Timespec;

pub(super) use server::serve;
pub(crate) use server::{Sources, prepare};
pub(crate) use target::GuestMountTarget;

const INODE_MASK: u64 = (1 << 56) - 1;
const MAX_PATH: usize = 4096;
const MAX_REPLY: usize = 8 << 20;
const DIRECTORY_BATCH: usize = 256;
const LOOKUP: u8 = 1;
const OPEN_DIR: u8 = 2;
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
const STATFS: u8 = 15;
const READ_DIR: u8 = 16;
const CLOSE_DIR: u8 = 17;
const SYNC_DIR: u8 = 18;
const STAT_DIR: u8 = 19;
const WATCH_ADD: u8 = 20;
const WATCH_DEL: u8 = 21;
const WATCH_READ: u8 = 22;
const WATCH_BARRIER: u8 = 23;
const WATCH_RESET: u8 = 24;
const READ: u64 = 1;
const WRITE: u64 = 2;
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
    pub(crate) handle_limit: usize,
    pub(crate) target: Vec<u8>,
    pub(crate) host_policy: ShareModeHostPolicy,
    pub(crate) directory: bool,
    pub(crate) root_inode: u64,
}

pub(crate) fn receive() -> HostResult<Vec<Rc<Mount>>> {
    let data = reply().map_err(io::Error::from_raw_os_error)?;
    decode_mounts(&data)
}

fn decode_mounts(data: &[u8]) -> HostResult<Vec<Rc<Mount>>> {
    let (handle_limit, targets): (usize, Vec<(Vec<u8>, bool, bool, u64)>) =
        serde_json::from_slice(data)?;
    targets
        .into_iter()
        .enumerate()
        .map(|(i, (target, writable, directory, root_inode))| {
            Ok(Rc::new(Mount {
                index: i.try_into()?,
                handle_limit,
                target,
                host_policy: if writable {
                    ShareModeHostPolicy::ReadWrite
                } else {
                    ShareModeHostPolicy::ReadOnly
                },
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
    // The identity supplied when Linux looked up this name. Recheck it
    // before using a new host descriptor on behalf of that guest inode.
    pub(crate) owner: GuestOwner,
}

// The two little-endian u32 fields from the guest's FUSE header. These
// bytes are opaque to the host. Only guest Linux interprets the IDs.
pub(crate) type GuestOwner = [u8; 8];
pub(crate) const ROOT_OWNER: GuestOwner = [0; 8];

pub(crate) struct Metadata {
    pub(crate) inode: u64,
    pub(crate) mode: u16,
    pub(crate) size: u64,
    pub(crate) modified: Timespec,
    pub(crate) link: Option<Vec<u8>>,
    pub(crate) owner: GuestOwner,
}

type WireMetadata = (u64, u16, u64, i64, i64, Option<Vec<u8>>, GuestOwner);
pub(crate) type Child = (Vec<u8>, u64, u16);

impl From<WireMetadata> for Metadata {
    fn from((inode, mode, size, tv_sec, tv_nsec, link, owner): WireMetadata) -> Self {
        Self {
            inode,
            mode,
            size,
            modified: Timespec { tv_sec, tv_nsec },
            link,
            owner,
        }
    }
}

impl Mount {
    pub(crate) fn changes(self: &Rc<Self>, reset: bool) -> Result<Vec<u8>, i32> {
        Entry {
            mount: self.clone(),
            path: Vec::new(),
            owner: ROOT_OWNER,
        }
        .request(if reset { WATCH_RESET } else { WATCH_READ }, 0, &[])
    }

    pub(crate) fn statfs(self: &Rc<Self>) -> Result<[u64; 8], i32> {
        let root = Entry {
            mount: self.clone(),
            path: Vec::new(),
            owner: ROOT_OWNER,
        };
        serde_json::from_slice(&root.request(STATFS, 0, &[])?).map_err(|_| EIO)
    }

    pub(crate) fn inode(&self, local: u64) -> u64 {
        (1 << 62) | (u64::from(self.index) << 56) | (local & INODE_MASK)
    }
}

mod watch_token {
    /// Guest Linux issues a fresh token for each registration, even on the same node.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    #[repr(transparent)]
    pub(crate) struct WatchToken(u64);

    impl WatchToken {
        pub(crate) fn from_raw(value: u64) -> Self {
            Self(value)
        }

        pub(super) fn as_raw(self) -> u64 {
            let Self(raw) = self;
            raw
        }
    }
}
pub(crate) use watch_token::WatchToken;

impl Entry {
    pub(crate) fn watch(
        &self,
        node: u64,
        token: WatchToken,
        add: bool,
    ) -> Result<Option<File>, i32> {
        let response = self.request(
            if add { WATCH_ADD } else { WATCH_DEL },
            token.as_raw(),
            &node.to_le_bytes(),
        )?;
        match response.as_slice() {
            [] => Ok(None),
            [1] if add => {
                let [file] = super::process::receive_files(b'M').map_err(|_| EIO)?;
                Ok(Some(file))
            }
            _ => Err(EIO),
        }
    }

    pub(crate) fn watch_barrier(&self, mask: u32, dest: &[u8]) {
        // Observation failure cannot turn a committed write into a failed one.
        let _ = self.request(WATCH_BARRIER, u64::from(mask), dest);
    }

    pub(crate) fn check_write(&self) -> Result<(), i32> {
        if self.mount.host_policy.allows_write() {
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

    pub(crate) fn metadata(&self) -> Result<Metadata, i32> {
        let bytes = self.request(LOOKUP, 0, &[])?;
        serde_json::from_slice::<WireMetadata>(&bytes)
            .map(Into::into)
            .map_err(|_| EIO)
    }

    pub(crate) fn open_dir(&self, inode: u64) -> Result<Directory, i32> {
        let bytes = self.request(OPEN_DIR, inode & INODE_MASK, &self.owner)?;
        Ok(Directory {
            entry: Self {
                mount: self.mount.clone(),
                path: Vec::new(),
                owner: self.owner,
            },
            id: u64::from_le_bytes(bytes.try_into().map_err(|_| EIO)?),
            first: 0,
            children: Vec::new(),
        })
    }

    pub(crate) fn open(
        &self,
        read: bool,
        write: bool,
        create: Option<(u16, GuestOwner)>,
    ) -> Result<Opened, i32> {
        if (write || create.is_some()) && !self.mount.host_policy.allows_write() {
            return Err(EROFS);
        }
        let flags = u64::from(read) * READ | u64::from(write) * WRITE;
        let (op, mode, owner) = match create {
            Some((mode, creator)) => (CREATE, mode, creator),
            None => (OPEN, 0, self.owner),
        };
        let bytes = self.request(op, flags | u64::from(mode) << 16, &owner)?;
        let mut entry = self.clone();
        let bytes = if op == CREATE {
            let (id, assigned) = bytes.split_at_checked(8).ok_or(EIO)?;
            entry.owner = assigned.try_into().map_err(|_| EIO)?;
            id
        } else {
            &bytes
        };
        let id = u64::from_le_bytes(bytes.try_into().map_err(|_| EIO)?);
        let [file] = super::process::receive_files(b'M').map_err(|_| EIO)?;
        Ok(Opened { entry, file, id })
    }

    pub(crate) fn chmod(&self, node: u64, file: Option<&Opened>, mode: u16) -> Result<(), i32> {
        self.check_write()?;
        self.attributes(node, file, CHMOD, &mode.to_le_bytes())
    }

    pub(crate) fn times(
        &self,
        node: u64,
        file: Option<&Opened>,
        times: [Option<Timespec>; 2],
    ) -> Result<(), i32> {
        self.check_write()?;
        let values = times.map(|t| t.map(|t| (t.tv_sec, t.tv_nsec)));
        self.attributes(
            node,
            file,
            TIMES,
            &serde_json::to_vec(&values).map_err(|_| EIO)?,
        )
    }

    fn attributes(&self, node: u64, file: Option<&Opened>, op: u8, data: &[u8]) -> Result<(), i32> {
        if let Some(file) = file {
            return self.request(op, file.id, data).map(drop);
        }
        let mut extra = (node & INODE_MASK).to_le_bytes().to_vec();
        extra.extend(self.owner);
        extra.extend_from_slice(data);
        self.request(op, 0, &extra).map(drop)
    }

    pub(crate) fn mkdir(&self, mode: u16, creator: GuestOwner) -> Result<(), i32> {
        self.request(MKDIR, u64::from(mode), &creator).map(drop)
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

// Keep at most one batch per stream. A FUSE response can end partway
// through the batch, and the guest may seek back to a previous cookie.
pub(crate) struct Directory {
    entry: Entry,
    id: u64,
    first: u64,
    children: Vec<Child>,
}

impl Directory {
    pub(crate) fn metadata(&self) -> Result<Metadata, i32> {
        let bytes = self.entry.request(STAT_DIR, self.id, &[])?;
        serde_json::from_slice::<WireMetadata>(&bytes)
            .map(Into::into)
            .map_err(|_| EIO)
    }

    pub(crate) fn entries(&mut self, offset: u64) -> Result<&[Child], i32> {
        if offset != 0 && offset >= self.first {
            let index = offset - self.first;
            if index < self.children.len() as u64 {
                return Ok(&self.children[index as usize..]);
            }
        }
        let bytes = self
            .entry
            .request(READ_DIR, self.id, &offset.to_le_bytes())?;
        self.children = serde_json::from_slice(&bytes).map_err(|_| EIO)?;
        for (_, ino, _) in &mut self.children {
            *ino = self.entry.mount.inode(*ino);
        }
        self.first = offset;
        Ok(&self.children)
    }

    pub(crate) fn sync(&self) -> Result<(), i32> {
        if self.entry.mount.host_policy.allows_write() {
            self.entry.request(SYNC_DIR, self.id, &[])?;
        }
        Ok(())
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = self.entry.request(CLOSE_DIR, self.id, &[]);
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
        // The launcher has already checked this route's host policy.
        // A read-only share can only hand us a read-only descriptor.
        // A second write may fail after the first one reached a host limit.
        // Return the first count so the guest advances its file position.
        self.file.write_at(data, offset).map_err(server::errno)
    }
    pub(crate) fn sync(&self) -> Result<(), i32> {
        if self.id != 0 {
            self.entry.request(SYNC, self.id, &[])?;
        }
        Ok(())
    }
    pub(crate) fn metadata(&self) -> Result<Metadata, i32> {
        server::file_metadata(&self.file, self.entry.owner)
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
        owner: ROOT_OWNER,
        mount: Rc::new(Mount {
            index: 0,
            handle_limit: 1,
            target: b"/test".to_vec(),
            host_policy: ShareModeHostPolicy::ReadWrite,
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
