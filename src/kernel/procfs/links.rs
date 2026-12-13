//! Guest process links. A deleted file and a new one may have the same
//! name, so follow the held object instead of resolving the readlink text.
use std::borrow::Cow;
use std::rc::Rc;

use super::super::tmpfs_syscalls::{DirectoryError, Lookup};
use super::{
    DirectoryEntry, FileMetadata, Filesystem, ProcDirectory, SyscallContext, TASK_FILE_STRIDE,
    TASK_FILES,
};
use crate::kernel::initramfs::WorkingDirectory;

#[derive(Clone, Copy)]
enum Target {
    Cwd,
    Root,
    Exe,
}

const LINKS: [(&[u8], Target); 3] = [
    (b"cwd", Target::Cwd),
    (b"root", Target::Root),
    (b"exe", Target::Exe),
];

impl Target {
    fn inode(self, directory: ProcDirectory) -> u64 {
        directory.inode() + (TASK_FILES.len() as u64 + 1 + self as u64) * TASK_FILE_STRIDE
    }
}

pub(super) fn entries(directory: ProcDirectory) -> impl Iterator<Item = DirectoryEntry<'static>> {
    LINKS.into_iter().map(move |(name, target)| DirectoryEntry {
        name: Cow::Borrowed(name),
        inode: target.inode(directory),
        kind: 10, // DT_LNK
    })
}

pub(in super::super) struct TaskLink {
    target: Target,
    pid: u64,
    inode: u64,
}

impl TaskLink {
    fn program(
        &self,
        caller: &SyscallContext<'_, '_>,
    ) -> Result<Rc<crate::kernel::GuestProgram>, i32> {
        if self.pid == caller.task.pid {
            return Ok(caller.task.program.clone());
        }
        caller
            .task
            .rootfs
            .jobs
            .borrow()
            .peer_program(self.pid, &caller.task.credentials)
    }

    fn resolve(&self, caller: &SyscallContext<'_, '_>) -> Result<Rc<WorkingDirectory>, i32> {
        let cwd = if self.pid == caller.task.pid {
            caller.working_directory.clone()
        } else {
            caller
                .task
                .rootfs
                .jobs
                .borrow()
                .peer_directory(self.pid, &caller.task.credentials)?
        };
        Ok(match self.target {
            Target::Cwd => cwd,
            Target::Root => Rc::default(),
            Target::Exe => return Err(20),
        })
    }

    pub(in super::super) fn metadata(&self, caller: &SyscallContext<'_, '_>) -> FileMetadata {
        let owner = caller
            .task
            .rootfs
            .jobs
            .borrow()
            .ids(self.pid)
            .map_or((0, 0), |(user, group)| (user.effective, group.effective));
        FileMetadata {
            inode: self.inode,
            mode: 0o120777,
            owner,
            links: 1,
            filesystem: Filesystem::Proc,
            ..FileMetadata::default()
        }
    }

    pub(in super::super) fn read(&self, caller: &SyscallContext<'_, '_>) -> Result<Vec<u8>, i32> {
        match self.target {
            Target::Exe => Ok(self.program(caller)?.path(caller.task.rootfs).into_owned()),
            Target::Cwd | Target::Root => self.directory_name(caller),
        }
    }

    fn directory_name(&self, caller: &SyscallContext<'_, '_>) -> Result<Vec<u8>, i32> {
        let directory = self.resolve(caller)?;
        let path = match directory.as_ref() {
            WorkingDirectory::Image(path, binding) => {
                binding.visible(Cow::Borrowed(path)).into_owned()
            }
            WorkingDirectory::Temporary(node, binding) => {
                let path = caller
                    .task
                    .rootfs
                    .temporary
                    .borrow()
                    .absolute_path(node, true)
                    .ok_or(2)?;
                binding.visible(Cow::Owned(path)).into_owned()
            }
        };
        Ok(path)
    }
}

impl SyscallContext<'_, '_> {
    pub(in super::super) fn proc_executable(
        &self,
        path: &[u8],
    ) -> Result<Option<Rc<crate::kernel::GuestProgram>>, i32> {
        if path.ends_with(b"/exe")
            && let Some(link) = self.proc_task_link(path)
        {
            return link.program(self).map(Some);
        }
        Ok(None)
    }

    pub(in super::super) fn proc_task_link(&self, path: &[u8]) -> Option<TaskLink> {
        let mut parts = path.rsplitn(2, |&b| b == b'/');
        let leaf = parts.next()?;
        let &(_, target) = LINKS.iter().find(|&&(name, _)| leaf == name)?;
        let directory = self.proc_directory(parts.next()?, true)?;
        let pid = match directory {
            ProcDirectory::Process(pid)
            | ProcDirectory::Peer(pid)
            | ProcDirectory::Thread(pid, _) => pid,
            _ => return None,
        };
        Some(TaskLink {
            target,
            pid,
            inode: target.inode(directory),
        })
    }

    pub(in super::super) fn lookup_proc_path<'a>(
        &self,
        mut path: Cow<'a, [u8]>,
        follow: bool,
    ) -> Result<Lookup<'a>, DirectoryError> {
        let mut followed = 0;
        'walk: loop {
            let name = path.strip_prefix(b"/").unwrap_or(&path);
            if !name.starts_with(b"proc/") {
                break;
            }
            let mut offset = 0;
            for part in name.split(|&b| b == b'/') {
                let end = offset + part.len();
                offset = end + 1;
                if !matches!(part, b"cwd" | b"root") || (end == name.len() && !follow) {
                    continue;
                }
                let prefix = self
                    .proc_parents(Cow::Borrowed(&name[..end]))
                    .map_err(DirectoryError::Guest)?;
                let Some(link) = self.proc_task_link(&prefix) else {
                    continue;
                };
                if followed == 40 {
                    return Err(DirectoryError::Guest(40)); // ELOOP
                }
                followed += 1;
                let directory = link.resolve(self).map_err(DirectoryError::Guest)?;
                let rest = name.get(offset..).unwrap_or_default();
                if let WorkingDirectory::Temporary(node, binding) = directory.as_ref()
                    && node.host_mount_id().is_none()
                {
                    return self.lookup_from_directory(
                        node,
                        binding,
                        if rest.is_empty() { b"." } else { rest },
                    );
                }
                let base = directory
                    .path(self.task.rootfs)
                    .ok_or(DirectoryError::Guest(2))?;
                let mut resolved = base.into_owned();
                if !rest.is_empty() {
                    if !resolved.ends_with(b"/") {
                        resolved.push(b'/');
                    }
                    resolved.extend_from_slice(rest);
                }
                path = Cow::Owned(resolved);
                continue 'walk;
            }
            break;
        }
        let name = self.proc_parents(path).map_err(DirectoryError::Guest)?;
        Ok(Lookup { name, start: None })
    }
}
