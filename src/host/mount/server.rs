use crate::diagnostic::ensure;
#[cfg(test)]
use crate::host::policy::mount::ShareRouteHostPolicy;
use crate::host::policy::mount::{SharedPathHostPolicy, SharesHostPolicy};
use crate::host::{HostError, HostResult};
use std::collections::BTreeMap;
use std::os::fd::AsFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixStream;

use rustix::fs::{self, AtFlags, Dir, Mode, OFlags};
use rustix::io::Errno;

use super::*;

mod owner;

#[cfg(any(target_os = "macos", all(target_os = "linux", test)))]
mod macos_watch;
#[cfg(target_os = "macos")]
use macos_watch as watch;
#[cfg(target_os = "linux")]
mod watch;

fn watch_registration(param: u64, extra: &[u8]) -> io::Result<(u64, WatchToken)> {
    let node = u64::from_le_bytes(extra.try_into().map_err(|_| Errno::INVAL)?);
    Ok((node, WatchToken::from_raw(param)))
}

// struct kakuji_change in kernel/overlay/fs/fuse/kakuji_watch.c.
const WATCH_RECORD_SIZE: usize = 280;

fn watch_record(
    node: u64,
    token: WatchToken,
    flags: u32,
    cookie: u32,
    name: &[u8],
) -> [u8; WATCH_RECORD_SIZE] {
    let mut record = [0; WATCH_RECORD_SIZE];
    record[..8].copy_from_slice(&node.to_le_bytes());
    record[8..16].copy_from_slice(&token.as_raw().to_le_bytes());
    record[16..20].copy_from_slice(&flags.to_le_bytes());
    record[20..24].copy_from_slice(&cookie.to_le_bytes());
    record[24..24 + name.len()].copy_from_slice(name);
    record
}

fn matches_watch(record: &[u8; WATCH_RECORD_SIZE], node: u64, token: WatchToken) -> bool {
    record[..8] == node.to_le_bytes() && record[8..16] == token.as_raw().to_le_bytes()
}

// A writable open pins one descriptor in each process. Budget for both
// before handing descriptors across the socket, leaving room for the rest
// of the guest (including its network relay) under a low RLIMIT_NOFILE.
fn handle_limit(nofile: Option<u64>) -> usize {
    const MAX_HANDLES: u64 = 8192;
    nofile.map_or(MAX_HANDLES, |soft| (soft - soft / 4).min(MAX_HANDLES)) as usize
}

struct Source {
    root: File,
    directory: bool,
    host_policy: ShareModeHostPolicy,
    guest: GuestMountTarget,
}

#[derive(Default)]
pub(crate) struct Sources(Vec<Source>);

fn open_root(host_policy: SharedPathHostPolicy) -> HostResult<(File, ShareModeHostPolicy)> {
    let source = host_policy.host();
    let meta = source.metadata().map_err(|e| {
        HostError::Io(e).context(format!("Reading mount source {}", source.display()))
    })?;
    ensure!(
        meta.is_file() || meta.is_dir(),
        "Expected a regular file or directory as mount source"
    );
    let mut flags = OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY;
    flags |= if meta.is_dir() {
        OFlags::DIRECTORY | OFlags::RDONLY
    } else if host_policy.mode().allows_write() {
        OFlags::RDWR
    } else {
        OFlags::RDONLY
    };
    // The pinned descriptor and its mode replace the original host path.
    // Every subsequent guest lookup starts from this descriptor.
    let root = fs::open(source, flags, Mode::empty()).map_err(|e| {
        HostError::Os(e).context(format!("Opening mount source {}", source.display()))
    })?;
    Ok((File::from(root), host_policy.mode()))
}

pub(crate) fn prepare(host_policy: SharesHostPolicy) -> HostResult<Sources> {
    let entries = host_policy.into_entries();
    let mut sources = Sources(Vec::with_capacity(entries.len()));
    for entry in entries {
        let (source, guest) = entry.into_parts();
        let (root, host_policy) = open_root(source)?;
        let opened = root.metadata()?;
        ensure!(opened.is_dir() || opened.is_file(), "Invalid mount source");
        sources.0.push(Source {
            root,
            directory: opened.is_dir(),
            host_policy,
            guest,
        });
    }
    Ok(sources)
}

impl Source {
    fn worker_target(&self) -> &[u8] {
        // The worker mounts relative to the guest root. GuestMountTarget
        // supplies a normalized absolute path, with exactly one leading slash.
        &self.guest.as_path().as_os_str().as_bytes()[1..]
    }
}

impl Sources {
    pub(crate) fn enabled(&self) -> bool {
        !self.0.is_empty()
    }

    // Every source also pins its root descriptor for the guest's lifetime.
    pub(in crate::host) fn remaining_descriptors(&self) -> Option<u64> {
        use rustix::process::{Resource, getrlimit};
        if !self.enabled() {
            return None;
        }
        let soft = getrlimit(Resource::Nofile).current?;
        Some(soft.saturating_sub((handle_limit(Some(soft)) + self.0.len()) as u64))
    }

    fn worker_table(&self, limit: usize) -> HostResult<Vec<u8>> {
        let destinations = self
            .0
            .iter()
            .map(|s| {
                Ok((
                    s.worker_target(),
                    s.host_policy.allows_write(),
                    s.directory,
                    fs::fstat(&s.root)?.st_ino as u64,
                ))
            })
            .collect::<io::Result<Vec<_>>>()?;
        Ok(serde_json::to_vec(&(limit, destinations))?)
    }
}

pub(in crate::host) fn serve(mut socket: UnixStream, sources: Sources) -> HostResult<()> {
    use rustix::process::{Resource, getrlimit};
    let limit = handle_limit(getrlimit(Resource::Nofile).current);
    let data = sources.worker_table(limit)?;
    // Send the table from the serving thread. A long table can exceed the
    // socket buffer before the worker is ready to read it.
    std::thread::Builder::new()
        .name("kakuji-mounts".into())
        .spawn(move || {
            let mut server = Server::new(sources, limit);
            if send(&mut socket, &data).is_ok() {
                let _ = server.run(&mut socket);
            }
        })?;
    Ok(())
}

pub(super) fn errno(error: io::Error) -> i32 {
    let code = error.raw_os_error().unwrap_or(EIO);
    #[cfg(target_os = "macos")]
    return match code {
        35 => 11,
        62 => 40,
        63 => 36,
        66 => 39,
        70 => 116, // ESTALE, including a replaced inode during watch setup.
        45 | 102 => 95,
        1..=34 => code,
        _ => EIO,
    };
    #[cfg(not(target_os = "macos"))]
    code
}

fn send(socket: &mut UnixStream, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > MAX_REPLY {
        return socket.write_all(&(-75i32).to_le_bytes());
    }
    let header = (bytes.len() as i32).to_le_bytes();
    if bytes.is_empty() {
        return socket.write_all(&header);
    }
    let mut slices = [io::IoSlice::new(&header), io::IoSlice::new(bytes)];
    let mut remaining = &mut slices[..];
    while !remaining.is_empty() {
        match socket.write_vectored(remaining) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => io::IoSlice::advance_slices(&mut remaining, count),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

struct Server {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    watches: watch::Watches,
    sources: Sources,
    owners: owner::Owners,
    limit: usize,
    next: u64,
    // Keep operations on an open file tied to its inode across renames.
    open: BTreeMap<u64, (u8, File)>,
    directories: BTreeMap<u64, (u8, Listing)>,
}

impl Server {
    fn new(sources: Sources, limit: usize) -> Self {
        Self {
            sources,
            owners: owner::Owners::default(),
            limit,
            next: 1,
            open: BTreeMap::new(),
            directories: BTreeMap::new(),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            watches: watch::Watches::default(),
        }
    }

    fn run(&mut self, socket: &mut UnixStream) -> io::Result<()> {
        loop {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            self.watches.wait(socket)?;
            let mut header = [0; 14];
            socket.read_exact(&mut header)?;
            let op = header[0];
            let index = header[1];
            let param = u64::from_le_bytes(header[2..10].try_into().expect("fixed header"));
            let len = u16::from_le_bytes([header[10], header[11]]) as usize;
            let extra = u16::from_le_bytes([header[12], header[13]]) as usize;
            if len > MAX_PATH || extra > MAX_PATH {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut data = vec![0; len + extra];
            socket.read_exact(&mut data)?;
            let (path, extra) = data.split_at(len);
            match self.dispatch(index, op, param, path, extra) {
                Ok((data, file)) => {
                    send(socket, &data)?;
                    if let Some(file) = file {
                        super::super::process::send_files(socket, b'M', &[file.as_fd()])
                            .map_err(io::Error::other)?;
                    }
                }
                Err(error) => socket.write_all(&(-errno(error)).to_le_bytes())?,
            }
        }
    }

    fn dispatch(
        &mut self,
        index: u8,
        op: u8,
        param: u64,
        path: &[u8],
        extra: &[u8],
    ) -> io::Result<(Vec<u8>, Option<File>)> {
        let source = self.sources.0.get(usize::from(index)).ok_or(Errno::INVAL)?;
        if matches!(
            op,
            WATCH_ADD | WATCH_DEL | WATCH_READ | WATCH_BARRIER | WATCH_RESET
        ) {
            #[cfg(target_os = "macos")]
            self.watches
                .budget(self.limit, self.open.len() + self.directories.len());
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            return self
                .watches
                .dispatch(&self.sources, index, op, param, path, extra);
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            return Err(Errno::OPNOTSUPP.into());
        }
        if !source.host_policy.allows_write()
            && !matches!(
                op,
                LOOKUP | OPEN_DIR | READ_DIR | CLOSE_DIR | STAT_DIR | OPEN | STATFS
            )
        {
            return Err(Errno::ROFS.into());
        }
        if op == OPEN_DIR || (source.host_policy.allows_write() && matches!(op, OPEN | CREATE)) {
            let used = self.open.len() + self.directories.len();
            #[cfg(target_os = "macos")]
            let used = used + self.watches.descriptors();
            if used >= self.limit {
                return Err(Errno::MFILE.into());
            }
        }
        let data = match op {
            STATFS => {
                let s = fs::fstatvfs(&source.root)?;
                serde_json::to_vec(&[
                    s.f_blocks,
                    s.f_bfree,
                    s.f_bavail,
                    s.f_files,
                    s.f_ffree,
                    s.f_bsize,
                    s.f_namemax,
                    s.f_frsize,
                ])?
            }
            LOOKUP => {
                let (st, link) = source.lookup(path)?;
                let owner = self.owners.lookup(index, &st);
                serde_json::to_vec(&metadata(st, link, owner)?)?
            }
            OPEN_DIR => {
                let dir = source.open_dir(path, param, &mut self.owners, index, extra)?;
                let id = self.next;
                self.next = id.checked_add(1).ok_or(Errno::MFILE)?;
                self.directories.insert(id, (index, dir));
                id.to_le_bytes().to_vec()
            }
            READ_DIR | CLOSE_DIR | SYNC_DIR | STAT_DIR => {
                let (_, listing) = self
                    .directories
                    .get_mut(&param)
                    .filter(|(owner, _)| *owner == index)
                    .ok_or(Errno::BADF)?;
                match op {
                    READ_DIR => {
                        let offset =
                            u64::from_le_bytes(extra.try_into().map_err(|_| Errno::INVAL)?);
                        serde_json::to_vec(&listing.read(offset)?)?
                    }
                    STAT_DIR => {
                        serde_json::to_vec(&metadata(listing.dir.stat()?, None, listing.owner)?)?
                    }
                    SYNC_DIR => {
                        fs::fsync(listing.dir.fd()?)?;
                        Vec::new()
                    }
                    CLOSE_DIR => {
                        self.directories.remove(&param);
                        Vec::new()
                    }
                    _ => return Err(Errno::INVAL.into()),
                }
            }
            OPEN | CREATE => {
                let owner: GuestOwner = extra.try_into().map_err(|_| Errno::INVAL)?;
                let write = param & WRITE != 0;
                if write && !source.host_policy.allows_write() {
                    return Err(Errno::ROFS.into());
                }
                let (file, st) = source.open(
                    path,
                    param & READ != 0,
                    write,
                    (op == CREATE).then_some((param >> 16) as u16),
                )?;
                let owner = if op == CREATE {
                    self.owners.created(index, &file, owner)
                } else {
                    if self.owners.lookup(index, &st) != owner {
                        return Err(Errno::STALE.into());
                    }
                    owner
                };
                let mut id = 0;
                if source.host_policy.allows_write() {
                    id = self.next;
                    self.next = id.checked_add(1).ok_or(Errno::MFILE)?;
                    self.open.insert(id, (index, file.try_clone()?));
                }
                let mut reply = id.to_le_bytes().to_vec();
                if op == CREATE {
                    reply.extend(owner);
                }
                return Ok((reply, Some(file)));
            }
            CHMOD | TIMES | SYNC => {
                let pinned;
                let (file, extra) = if param == 0 {
                    let (expected, extra) = extra.split_at_checked(16).ok_or(Errno::INVAL)?;
                    let inode = u64::from_le_bytes(expected[..8].try_into().expect("inode"));
                    let owner = &expected[8..];
                    pinned = source.for_attributes(path, owner != ROOT_OWNER)?;
                    let st = fs::fstat(&pinned)?;
                    if st.st_ino as u64 & INODE_MASK != inode
                        || self.owners.lookup(index, &st) != owner
                    {
                        return Err(Errno::STALE.into());
                    }
                    (&pinned, extra)
                } else {
                    let file = &self
                        .open
                        .get(&param)
                        .filter(|(owner, _)| *owner == index)
                        .ok_or(Errno::BADF)?
                        .1;
                    (file, extra)
                };
                match op {
                    CHMOD => {
                        let mode = u16::from_le_bytes(extra.try_into().map_err(|_| Errno::INVAL)?);
                        // Never propagate set-ID bits to the host.
                        fs::fchmod(file, Mode::from_raw_mode((mode & 0o777) as _))?;
                    }
                    TIMES => {
                        let times: [Option<(i64, i64)>; 2] = serde_json::from_slice(extra)?;
                        let [last_access, last_modification] = times.map(|t| {
                            let (tv_sec, tv_nsec) = t.unwrap_or((0, fs::UTIME_OMIT));
                            Timespec { tv_sec, tv_nsec }
                        });
                        fs::futimens(
                            file,
                            &fs::Timestamps {
                                last_access,
                                last_modification,
                            },
                        )?;
                    }
                    _ => file.sync_all()?,
                }
                Vec::new()
            }
            TRUNCATE | CLOSE => {
                let (_, file) = self
                    .open
                    .get(&param)
                    .filter(|(owner, _)| *owner == index)
                    .ok_or(Errno::BADF)?;
                if op == TRUNCATE {
                    let size = u64::from_le_bytes(extra.try_into().map_err(|_| Errno::INVAL)?);
                    file.set_len(size)?;
                } else {
                    self.open.remove(&param);
                }
                Vec::new()
            }
            MKDIR | REMOVE | RMDIR | RENAME | SYMLINK => {
                let (parent, name) = source.parent(path)?;
                match op {
                    MKDIR => self.owners.mkdir(
                        index,
                        &parent,
                        name,
                        Mode::from_raw_mode((param & 0o777) as _),
                        extra.try_into().map_err(|_| Errno::INVAL)?,
                    )?,
                    REMOVE => fs::unlinkat(&parent, name, AtFlags::empty())?,
                    RMDIR => fs::unlinkat(&parent, name, AtFlags::REMOVEDIR)?,
                    RENAME => {
                        let (to, dest) = source.parent(extra)?;
                        fs::renameat(&parent, name, &to, dest)?;
                    }
                    // Host consumers must not be redirected outside the share.
                    SYMLINK => {
                        validate(extra)?;
                        fs::symlinkat(extra, &parent, name)?;
                    }
                    _ => return Err(Errno::INVAL.into()),
                }
                Vec::new()
            }
            _ => return Err(Errno::INVAL.into()),
        };
        Ok((data, None))
    }
}

// Check the worker's input again on the host. Never follow a guest-supplied
// symlink on the host, including any intermediate path component.
fn validate(path: &[u8]) -> io::Result<()> {
    if path
        .split(|&b| b == b'/')
        .any(|part| matches!(part, b"" | b"." | b"..") || part.contains(&0) || part.len() > 255)
    {
        return Err(Errno::INVAL.into());
    }
    Ok(())
}

pub(super) fn file_metadata(file: &File, owner: GuestOwner) -> io::Result<WireMetadata> {
    metadata(fs::fstat(file)?, None, owner)
}

fn metadata(st: fs::Stat, link: Option<Vec<u8>>, owner: GuestOwner) -> io::Result<WireMetadata> {
    let mode = st.st_mode as u16 & 0o170777;
    if !matches!(mode & 0o170000, 0o040000 | 0o100000 | 0o120000) {
        return Err(Errno::ACCESS.into());
    }
    Ok((
        st.st_ino as u64,
        mode,
        st.st_size as u64,
        st.st_mtime as i64,
        st.st_mtime_nsec as i64,
        link,
        owner,
    ))
}

impl Source {
    fn parent<'a>(&self, path: &'a [u8]) -> io::Result<(File, &'a [u8])> {
        self.walk_parent(path, |_| Ok(()))
    }

    fn walk_parent<'a>(
        &self,
        path: &'a [u8],
        mut visit: impl FnMut(&File) -> io::Result<()>,
    ) -> io::Result<(File, &'a [u8])> {
        if !self.directory {
            return Err(Errno::NOTDIR.into());
        }
        validate(path)?;
        let mut parts = path.split(|&b| b == b'/');
        let name = parts.next_back().ok_or(Errno::INVAL)?;
        let mut parent = self.root.try_clone()?;
        for part in parts {
            parent = File::from(fs::openat(
                &parent,
                part,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )?);
            visit(&parent)?;
        }
        Ok((parent, name))
    }

    fn lookup(&self, path: &[u8]) -> io::Result<(fs::Stat, Option<Vec<u8>>)> {
        let (st, link) = if path.is_empty() {
            (fs::fstat(&self.root)?, None)
        } else {
            let (dir, name) = self.parent(path)?;
            let st = fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
            let link = if st.st_mode & 0o170000 == 0o120000 {
                Some(fs::readlinkat(&dir, name, Vec::new())?.into_bytes())
            } else {
                None
            };
            (st, link)
        };
        Ok((st, link))
    }

    fn for_attributes(&self, path: &[u8], guest_created: bool) -> io::Result<File> {
        if path.is_empty() {
            return self.root.try_clone();
        }
        let (parent, name) = self.parent(path)?;
        let mode = fs::statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW)?.st_mode;
        if !matches!(mode & 0o170000, 0o100000 | 0o040000) {
            return Err(Errno::OPNOTSUPP.into());
        }
        let flags = OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
        let file = File::from(
            match fs::openat(&parent, name, flags | OFlags::RDONLY, Mode::empty()) {
                // A guest can remove its own read permission and restore it
                // later. Verify the opened descriptor before any mutation.
                Err(Errno::ACCESS) if guest_created && mode & 0o170000 == 0o100000 => {
                    fs::openat(&parent, name, flags | OFlags::WRONLY, Mode::empty())?
                }
                result => result?,
            },
        );
        let meta = file.metadata()?;
        if !meta.is_file() && !meta.is_dir() {
            return Err(Errno::ACCESS.into());
        }
        Ok(file)
    }

    fn open(
        &self,
        path: &[u8],
        read: bool,
        write: bool,
        create: Option<u16>,
    ) -> io::Result<(File, fs::Stat)> {
        let file = if path.is_empty() {
            if self.directory {
                return Err(Errno::ISDIR.into());
            }
            if create.is_some() {
                return Err(Errno::EXIST.into());
            }
            self.root.try_clone()?
        } else {
            let (dir, name) = self.parent(path)?;
            let mut flags = OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY;
            flags |= match (read, write) {
                (true, true) => OFlags::RDWR,
                (false, true) => OFlags::WRONLY,
                _ => OFlags::RDONLY,
            };
            if create.is_some() {
                flags |= OFlags::CREATE | OFlags::EXCL;
            } else if fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)?.st_mode & 0o170000
                != 0o100000
            {
                return Err(Errno::ACCESS.into());
            }
            File::from(fs::openat(
                &dir,
                name,
                flags,
                Mode::from_raw_mode((create.unwrap_or_default() & 0o777) as _),
            )?)
        };
        let st = fs::fstat(&file)?;
        if st.st_mode & 0o170000 != 0o100000 {
            return Err(Errno::ACCESS.into());
        }
        Ok((file, st))
    }

    fn open_dir(
        &self,
        path: &[u8],
        expected: u64,
        owners: &mut owner::Owners,
        index: u8,
        expected_owner: &[u8],
    ) -> io::Result<Listing> {
        // A dup of the root descriptor would share its directory offset.
        let (parent, name) = if path.is_empty() {
            (self.root.try_clone()?, b".".as_slice())
        } else {
            self.parent(path)?
        };
        let dir = fs::openat(
            &parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
        // A host rename may have replaced the original directory. Verify the
        // descriptor we are about to enumerate instead of checking the path.
        let st = fs::fstat(&dir)?;
        if st.st_ino as u64 & INODE_MASK != expected {
            return Err(Errno::NOENT.into());
        }
        let owner = owners.lookup(index, &st);
        if owner != expected_owner {
            return Err(Errno::STALE.into());
        }
        Ok(Listing {
            owner,
            dir: Dir::new(dir)?,
            position: 0,
            furthest: 0,
        })
    }
}

struct Listing {
    owner: GuestOwner,
    dir: Dir,
    position: u64,
    furthest: u64,
}

impl Listing {
    fn read(&mut self, offset: u64) -> io::Result<Vec<Child>> {
        // Expose logical cookies on both Linux and macOS. Only an explicit
        // seek needs to rescan. Never scan to an unissued guest offset.
        if offset > self.furthest {
            return Err(Errno::INVAL.into());
        }
        if offset == 0 || offset < self.position {
            self.dir.rewind();
            self.position = 0;
        }
        let mut result = Vec::new();
        for item in &mut self.dir {
            let item = item?;
            let name = item.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            self.position += 1;
            if self.position <= offset {
                continue;
            }
            let mode = item.file_type().as_raw_mode() as u16;
            result.push((name.to_vec(), item.ino() as u64, mode));
            if result.len() == DIRECTORY_BATCH {
                break;
            }
        }
        self.furthest = self.furthest.max(self.position);
        Ok(result)
    }
}

#[test]
fn two_shares_of_one_file_open_with_independent_permissions() -> anyhow::Result<()> {
    use std::path::Path;
    let root = tempfile::tempdir()?;
    let file = root.path().join("input");
    std::fs::write(&file, b"file")?;
    let sources = prepare(SharesHostPolicy::new(vec![
        ShareRouteHostPolicy::new(
            SharedPathHostPolicy::new(&file, ShareModeHostPolicy::ReadOnly)?,
            GuestMountTarget::new(Path::new("//ro///input/"))?,
        ),
        ShareRouteHostPolicy::new(
            SharedPathHostPolicy::new(&file, ShareModeHostPolicy::ReadWrite)?,
            GuestMountTarget::new(Path::new("/rw/input"))?,
        ),
    ])?)?;
    let [ro, rw] = sources.0.as_slice() else {
        panic!("expected separate descriptors for each binding");
    };
    assert_eq!(ro.worker_target(), b"ro/input");
    assert_eq!(rw.worker_target(), b"rw/input");
    assert!(!ro.host_policy.allows_write());
    assert!(rw.host_policy.allows_write());
    assert_eq!(fs::fcntl_getfl(&ro.root)? & OFlags::ACCMODE, OFlags::RDONLY);
    assert_eq!(fs::fcntl_getfl(&rw.root)? & OFlags::ACCMODE, OFlags::RDWR);
    let mounts = decode_mounts(&sources.worker_table(8)?)?;
    assert_eq!(mounts.len(), 2);
    assert_eq!(mounts[0].target, b"ro/input");
    assert_eq!(mounts[0].host_policy, ShareModeHostPolicy::ReadOnly);
    assert_eq!(mounts[1].target, b"rw/input");
    assert_eq!(mounts[1].host_policy, ShareModeHostPolicy::ReadWrite);
    assert_eq!(mounts[0].root_inode, mounts[1].root_inode);
    Ok(())
}

#[test]
fn directory_mutations_follow_the_requested_route() -> anyhow::Result<()> {
    use std::path::Path;
    let root = tempfile::tempdir()?;
    let host_policy = SharesHostPolicy::new(vec![
        ShareRouteHostPolicy::new(
            SharedPathHostPolicy::new(root.path(), ShareModeHostPolicy::ReadOnly)?,
            GuestMountTarget::new(Path::new("/ro"))?,
        ),
        ShareRouteHostPolicy::new(
            SharedPathHostPolicy::new(root.path(), ShareModeHostPolicy::ReadWrite)?,
            GuestMountTarget::new(Path::new("/rw"))?,
        ),
    ])?;
    let mut server = Server::new(prepare(host_policy)?, 4);
    let flags = WRITE | (0o600 << 16);
    let rejected = server
        .dispatch(0, CREATE, flags, b"file", &ROOT_OWNER)
        .unwrap_err();
    assert_eq!(errno(rejected), EROFS);
    assert!(!root.path().join("file").exists());

    let (_, file) = server.dispatch(1, CREATE, flags, b"file", &ROOT_OWNER)?;
    file.unwrap().write_all(b"data")?;
    let (_, file) = server.dispatch(0, OPEN, READ, b"file", &ROOT_OWNER)?;
    let mut data = [0; 4];
    file.unwrap().read_exact(&mut data)?;
    assert_eq!(&data, b"data");
    for (op, param) in [(OPEN, WRITE), (REMOVE, 0)] {
        let rejected = server
            .dispatch(0, op, param, b"file", &ROOT_OWNER)
            .unwrap_err();
        assert_eq!(errno(rejected), EROFS);
    }
    assert_eq!(std::fs::read(root.path().join("file"))?, b"data");
    server.dispatch(1, REMOVE, 0, b"file", &ROOT_OWNER)?;
    assert!(!root.path().join("file").exists());
    Ok(())
}

#[test]
fn handle_budget_reserves_descriptors_and_reuses_released_slots() -> anyhow::Result<()> {
    assert_eq!(handle_limit(Some(256)), 192);
    assert_eq!(handle_limit(Some(4096)), 3072);
    assert_eq!(handle_limit(Some(1 << 20)), 8192);
    assert_eq!(handle_limit(None), 8192);

    let root = tempfile::tempdir()?;
    std::fs::write(root.path().join("input"), b"file")?;
    let sources = prepare(SharesHostPolicy::new(vec![ShareRouteHostPolicy::new(
        SharedPathHostPolicy::new(root.path(), ShareModeHostPolicy::ReadWrite)?,
        GuestMountTarget::new(std::path::Path::new("/project"))?,
    )])?)?;
    let inode = fs::fstat(&sources.0[0].root)?.st_ino as u64 & INODE_MASK;
    let mut server = Server::new(sources, 1);
    let (handle, _) = server.dispatch(0, OPEN, READ, b"input", &ROOT_OWNER)?;
    let error = server.dispatch(0, OPEN_DIR, inode, b"", &[]).unwrap_err();
    assert_eq!(errno(error), 24);
    server.dispatch(
        0,
        CLOSE,
        u64::from_le_bytes(handle.try_into().unwrap()),
        b"",
        &[],
    )?;
    let (dir, _) = server.dispatch(0, OPEN_DIR, inode, b"", &ROOT_OWNER)?;
    let error = server
        .dispatch(0, CREATE, WRITE, b"unopened", &[])
        .unwrap_err();
    assert_eq!(errno(error), 24);
    assert!(!root.path().join("unopened").exists());
    server.dispatch(
        0,
        CLOSE_DIR,
        u64::from_le_bytes(dir.try_into().unwrap()),
        b"",
        &[],
    )?;
    server.dispatch(0, OPEN, READ, b"input", &ROOT_OWNER)?;
    Ok(())
}
