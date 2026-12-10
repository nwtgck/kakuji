use std::borrow::Cow;

use crate::kernel::initramfs::{DirectoryEntry, FileMetadata};

use super::SyscallContext;

const PROC_INODE_BASE: u64 = 1 << 60;
const DIRECTORY: u16 = 0o040555;
const SYMLINK: u16 = 0o120777;

#[derive(Clone, Copy)]
pub(super) enum ProcDirectory {
    Root,
    Process(u64),
    Tasks(u64),
    Thread(u64, u64),
    Fds(u64),
}

impl ProcDirectory {
    fn inode(self) -> u64 {
        PROC_INODE_BASE
            + match self {
                Self::Root => 0,
                Self::Process(pid) => pid * 8 + 1,
                Self::Tasks(pid) => pid * 8 + 2,
                Self::Thread(_, tid) => tid * 8 + 3,
                Self::Fds(pid) => pid * 8 + 5,
            }
    }

    fn parent(self) -> Self {
        match self {
            Self::Root | Self::Process(_) => Self::Root,
            Self::Tasks(pid) | Self::Fds(pid) => Self::Process(pid),
            Self::Thread(pid, _) => Self::Tasks(pid),
        }
    }

    pub(super) fn path(self) -> Vec<u8> {
        match self {
            Self::Root => b"/proc".to_vec(),
            Self::Process(pid) => format!("/proc/{pid}").into_bytes(),
            Self::Tasks(pid) => format!("/proc/{pid}/task").into_bytes(),
            Self::Thread(pid, tid) => format!("/proc/{pid}/task/{tid}").into_bytes(),
            Self::Fds(pid) => format!("/proc/{pid}/fd").into_bytes(),
        }
    }

    pub(super) fn metadata(self, threads: usize) -> FileMetadata {
        FileMetadata {
            inode: self.inode(),
            mode: DIRECTORY,
            owner: (0, 0),
            links: match self {
                Self::Root => 3,
                Self::Process(_) => 4,
                Self::Tasks(_) => 2 + threads as u32,
                Self::Thread(_, _) | Self::Fds(_) => 2,
            },
            size: 0,
            device: 0,
        }
    }
}

enum ProcEntry {
    Directory(ProcDirectory),
    Fd(u32),
}

impl SyscallContext<'_, '_> {
    fn proc_entry(&self, path: &[u8]) -> Option<ProcEntry> {
        use ProcEntry::{Directory, Fd};
        let mut components = path
            .split(|&byte| byte == b'/')
            .filter(|component| !matches!(*component, b"" | b"."));
        if components.next()? != b"proc" {
            return None;
        }
        let Some(process) = components.next() else {
            return Some(Directory(ProcDirectory::Root));
        };
        let pid = self.task.pid;
        if process != b"self" && parse_id(process) != Some(pid) {
            return None;
        }
        match (components.next(), components.next(), components.next()) {
            (None, None, None) => Some(Directory(ProcDirectory::Process(pid))),
            (Some(b"task"), None, None) => Some(Directory(ProcDirectory::Tasks(pid))),
            (Some(b"fd"), None, None) => Some(Directory(ProcDirectory::Fds(pid))),
            (Some(b"task"), Some(tid), None) => {
                let tid = parse_id(tid)?;
                self.threads
                    .ids()
                    .any(|id| id == tid)
                    .then_some(Directory(ProcDirectory::Thread(pid, tid)))
            }
            (Some(b"fd"), Some(fd), None) => Some(Fd(u32::try_from(parse_id(fd)?).ok()?)),
            _ => None,
        }
    }

    pub(super) fn proc_directory(&self, path: &[u8]) -> Option<ProcDirectory> {
        match self.proc_entry(path)? {
            ProcEntry::Directory(dir) => Some(dir),
            ProcEntry::Fd(_) => None,
        }
    }

    pub(super) fn proc_fd(&self, path: &[u8]) -> Option<u32> {
        match self.proc_entry(path)? {
            ProcEntry::Directory(_) => None,
            ProcEntry::Fd(fd) => Some(fd),
        }
    }

    fn proc_fd_inode(&self, fd: u32) -> u64 {
        PROC_INODE_BASE + (1 << 48) + (self.task.pid << 16) + u64::from(fd)
    }

    pub(super) fn proc_fd_link(
        &self,
        fd: u32,
        file: u64,
    ) -> anyhow::Result<(FileMetadata, Option<Vec<u8>>)> {
        let handle = self.task.file(file)?;
        let entry = self.file_metadata(file)?;
        let path = if let Some(path) = &handle.directory_path {
            Some(path.clone())
        } else if let Some(node) = &handle.temporary {
            if let Some(name) = node.memfd_name() {
                Some([b"/memfd:", name, b" (deleted)"].concat())
            } else {
                self.task
                    .rootfs
                    .temporary
                    .borrow()
                    .path_of(node)
                    .map(|path| [b"/".as_slice(), path].concat())
            }
        } else if self.sockets.contains_key(&file) {
            Some(format!("socket:[{}]", entry.inode).into_bytes())
        } else if self.pipes.contains_key(&file) || self.stream_files.contains_key(&file) {
            Some(format!("pipe:[{}]", entry.inode).into_bytes())
        } else if self.event_files.contains_key(&file) {
            Some(b"anon_inode:".to_vec())
        } else {
            self.task.rootfs.path_for_inode(entry.inode)
        };
        Ok((
            FileMetadata {
                inode: self.proc_fd_inode(fd),
                mode: 0o120700,
                owner: (0, 0),
                links: 1,
                size: path.as_ref().map_or(0, |path| path.len() as u64),
                device: 0,
            },
            path,
        ))
    }

    pub(super) fn proc_self_link(&self, path: &[u8]) -> Option<(FileMetadata, Vec<u8>)> {
        if !matches!(path, b"/proc/self" | b"proc/self") {
            return None;
        }
        let target = self.task.pid.to_string().into_bytes();
        let metadata = FileMetadata {
            inode: PROC_INODE_BASE + 4,
            mode: SYMLINK,
            owner: (0, 0),
            links: 1,
            size: target.len() as u64,
            device: 0,
        };
        Some((metadata, target))
    }

    pub(super) fn proc_entries(&self, dir: ProcDirectory) -> Vec<DirectoryEntry<'static>> {
        let directory_entry = |name, dir: ProcDirectory| DirectoryEntry {
            name,
            inode: dir.inode(),
            kind: u64::from(DIRECTORY >> 12),
        };
        let mut entries = vec![
            directory_entry(Cow::Borrowed(b".".as_slice()), dir),
            directory_entry(Cow::Borrowed(b"..".as_slice()), dir.parent()),
        ];
        match dir {
            ProcDirectory::Root => {
                let pid = self.task.pid;
                entries.push(directory_entry(
                    Cow::Owned(pid.to_string().into_bytes()),
                    ProcDirectory::Process(pid),
                ));
                entries.push(DirectoryEntry {
                    name: Cow::Borrowed(b"self"),
                    inode: PROC_INODE_BASE + 4,
                    kind: u64::from(SYMLINK >> 12),
                });
            }
            ProcDirectory::Process(pid) => {
                entries.push(directory_entry(
                    Cow::Borrowed(b"fd"),
                    ProcDirectory::Fds(pid),
                ));
                entries.push(directory_entry(
                    Cow::Borrowed(b"task"),
                    ProcDirectory::Tasks(pid),
                ));
            }
            ProcDirectory::Tasks(pid) => {
                entries.extend(self.threads.ids().map(|tid| {
                    directory_entry(
                        Cow::Owned(tid.to_string().into_bytes()),
                        ProcDirectory::Thread(pid, tid),
                    )
                }));
                entries[2..].sort_unstable_by(|left, right| left.name.cmp(&right.name));
            }
            ProcDirectory::Thread(_, _) => {}
            ProcDirectory::Fds(_) => {
                entries.extend(
                    self.files
                        .iter()
                        .filter(|(_, slot)| slot.file.is_some())
                        .map(|(&fd, _)| DirectoryEntry {
                            name: Cow::Owned(fd.to_string().into_bytes()),
                            inode: self.proc_fd_inode(fd),
                            kind: u64::from(SYMLINK >> 12),
                        }),
                );
            }
        }
        entries
    }
}

fn parse_id(name: &[u8]) -> Option<u64> {
    if (name.len() > 1 && name.first() == Some(&b'0')) || !name.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(name).ok()?.parse().ok()
}
