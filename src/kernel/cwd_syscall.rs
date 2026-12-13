use super::tmpfs_syscalls::DirectoryError;
use crate::diagnostic::Required as _;
use crate::diagnostic::{bail, ensure};
use crate::guest::memory::{read_u32, read_u64, write_u32, write_u64};
use crate::kernel::{KernelError, KernelResult};

use super::super::super::address_space::PAGE;
use super::{
    AT_FDCWD, ElfLoader, SyscallContext, UserString, WorkingDirectory, cwd, limit, translated,
};

pub(super) struct GuestCwd {
    root: u64,
    buffer: u64,
    pub(super) in_use: bool,
}

impl GuestCwd {
    pub(super) fn new(
        task: &mut ElfLoader<'_>,
        memory: &mut [u8],
        mount: u64,
    ) -> KernelResult<Self> {
        ensure!(
            cwd::TASK_STRUCT_SIZE == translated::TASK_STRUCT_SIZE
                && cwd::THREAD_INFO_FIELD_1 == limit::THREAD_INFO_FIELD_1,
            "Inconsistent guest filesystem and task layouts"
        );
        let fs_field = task.current_task + cwd::TASK_STRUCT_FIELD_90 as u64;
        let mut fs = read_u64(memory, fs_field)?;
        if fs == 0 {
            fs = task.arena.allocate(cwd::FS_STRUCT_SIZE)?;
            write_u32(memory, fs, 1)?;
            write_u64(memory, fs_field, fs)?;
        }
        let root = task.arena.allocate(cwd::DENTRY_SIZE)?;
        let buffer = task.arena.allocate(PAGE)?;
        write_u64(memory, root + cwd::DENTRY_FIELD_3 as u64, root)?;
        for offset in [cwd::FS_STRUCT_FIELD_4, cwd::FS_STRUCT_FIELD_5] {
            let path = fs + offset as u64;
            write_u64(memory, path + cwd::PATH_FIELD_0 as u64, mount)?;
            write_u64(memory, path + cwd::PATH_FIELD_1 as u64, root)?;
        }
        Ok(Self {
            root,
            buffer,
            in_use: false,
        })
    }
}

impl SyscallContext<'_, '_> {
    pub(in crate::kernel::run) fn publish_proc_links(&self) {
        self.task.rootfs.jobs.borrow_mut().publish_proc_links(
            self.task.pid,
            &self.working_directory,
            &self.task.program,
            self.task.user.dump_restricted,
        );
    }

    pub(super) fn change_directory(
        &mut self,
        memory: &[u8],
        regs: u64,
        fd: bool,
    ) -> KernelResult<u64> {
        let argument = read_u64(memory, regs)?;
        let identity = self.task.credentials.file_identity(false);
        let directory = if fd {
            let Some(file) = self.descriptor_file(argument as u32) else {
                return Ok(-9i64 as u64); // EBADF
            };
            let handle = self.task.file(file)?;
            if handle.directory.is_none() {
                return Ok(-20i64 as u64); // ENOTDIR
            }
            let metadata = self.file_metadata(file)?;
            if !identity.permits(
                metadata.mode,
                metadata.owner,
                crate::kernel::credentials::EXECUTE,
            ) {
                return Ok(-13i64 as u64);
            }
            if let Some(node) = &handle.temporary {
                WorkingDirectory::Temporary(node.clone(), handle.binding.clone())
            } else {
                WorkingDirectory::Image(
                    handle
                        .directory_path
                        .clone()
                        .or_invariant("Missing directory path")?,
                    handle.binding.clone(),
                )
            }
        } else {
            let name = match self.cpu.user_c_string(&self.task.user, argument)? {
                UserString::Value(name) => name,
                UserString::Fault => return Ok(-14i64 as u64),
                UserString::TooLong => return Ok(-36i64 as u64),
            };
            let lookup = match self.lookup_at_follow(AT_FDCWD, &name, true) {
                Ok(path) => path,
                Err(DirectoryError::Guest(error)) => return Ok(-i64::from(error) as u64),
                Err(DirectoryError::InvalidState(error)) => {
                    return Err(KernelError::Diagnostic(error));
                }
            };
            if let Some(dir) = self.proc_directory(&lookup.name, true) {
                WorkingDirectory::Image(dir.path(), Default::default())
            } else {
                match self
                    .task
                    .rootfs
                    .working_directory_at(&lookup.name, identity, lookup.start)
                {
                    Ok(directory) => directory,
                    Err(error) => return Ok(-i64::from(error) as u64),
                }
            }
        };
        self.working_directory = directory.into();
        self.publish_proc_links();
        Ok(0)
    }

    pub(super) fn cwd_call(
        &mut self,
        memory: &mut [u8],
        call: &str,
        args: &[u64],
    ) -> KernelResult<u64> {
        match (call, args) {
            ("__kmalloc_cache_noprof", &[_, _, size]) => {
                ensure!(
                    size == PAGE as u64 && !self.cwd.in_use,
                    "Invalid guest getcwd buffer allocation"
                );
                self.cwd.in_use = true;
                Ok(self.cwd.buffer)
            }
            ("prepend_path", &[pwd, root, buffer]) => {
                for path in [pwd, root] {
                    ensure!(
                        read_u64(memory, path + cwd::PATH_FIELD_1 as u64)? == self.cwd.root,
                        "Expected the guest's initial root directory"
                    );
                }
                let pointer_field = buffer + cwd::PREPEND_BUFFER_FIELD_0 as u64;
                let length_field = buffer + cwd::PREPEND_BUFFER_FIELD_1 as u64;
                let pointer = read_u64(memory, pointer_field)?;
                let length = read_u32(memory, length_field)?;
                ensure!(
                    self.cwd.in_use && length != 0 && pointer > self.cwd.buffer,
                    "Invalid guest getcwd prepend buffer"
                );
                let directory = self
                    .working_directory
                    .path(self.task.rootfs)
                    .or_invariant("Missing guest working directory")?;
                let size = directory.len() as u64;
                if size > length {
                    // Linux marks its prepend buffer as overflowed with a negative length.
                    write_u32(memory, length_field, u32::MAX)?;
                    return Ok(0);
                }
                let start = pointer - size;
                crate::kernel::destination(memory, start, directory.len())?
                    .copy_from_slice(&directory);
                write_u64(memory, pointer_field, start)?;
                write_u32(memory, length_field, (length - size) as u32)?;
                Ok(0)
            }
            ("kfree", &[buffer]) => {
                ensure!(
                    buffer == self.cwd.buffer && self.cwd.in_use,
                    "Invalid guest getcwd buffer release"
                );
                self.cwd.in_use = false;
                Ok(0)
            }
            _ => bail!("Unsupported Linux working-directory adapter {call}({args:?})"),
        }
    }
}
