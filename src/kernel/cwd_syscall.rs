use crate::guest::memory::{read_u32, read_u64, write_byte, write_u32, write_u64};
use anyhow::{bail, ensure};

use super::super::super::address_space::PAGE;
use super::{ElfLoader, SyscallContext, cwd, limit, translated};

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
    ) -> anyhow::Result<Self> {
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
    pub(super) fn cwd_call(
        &mut self,
        memory: &mut [u8],
        call: &str,
        args: &[u64],
    ) -> anyhow::Result<u64> {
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
                write_byte(memory, pointer - 1, b'/')?;
                write_u64(memory, pointer_field, pointer - 1)?;
                write_u32(memory, length_field, u32::try_from(length - 1)?)?;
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
