use super::generated::numbers::SYS_MOUNT;
use super::tmpfs_syscalls::ReadPathError;
use super::{AT_FDCWD, SyscallContext, read_u64};
use crate::kernel::{KernelError, KernelResult};

impl SyscallContext<'_, '_> {
    pub(super) fn mount_call(&mut self, memory: &[u8], regs: u64, call: u64) -> KernelResult<u64> {
        const MS_BIND: u64 = 4096;
        const MS_SILENT: u64 = 32768;
        const UMOUNT_NOFOLLOW: u64 = 8;
        if !self.task.credentials.root() {
            return Ok(-1i64 as u64); // EPERM
        }
        let first = read_u64(memory, regs)?;
        let second = read_u64(memory, regs + 8)?;
        let rootfs = self.task.rootfs;
        let result = if call == SYS_MOUNT {
            let mut flags = read_u64(memory, regs + 24)?;
            // Older mount(8) implementations pass the pre-2.4 magic.
            if flags & 0xffff0000 == 0xc0ed0000 {
                flags &= !0xffff0000;
            }
            if flags & !MS_SILENT != MS_BIND {
                return Ok(-95i64 as u64); // EOPNOTSUPP
            }
            let source = match self.load_at_path(AT_FDCWD, first) {
                Ok(path) => path,
                Err(ReadPathError::Guest(error)) => return Ok(-i64::from(error) as u64),
                Err(ReadPathError::InvalidState(error)) => {
                    return Err(KernelError::Diagnostic(error));
                }
                Err(ReadPathError::Cpu(error)) => return Err(error),
            };
            let target = match self.load_at_path(AT_FDCWD, second) {
                Ok(path) => path,
                Err(ReadPathError::Guest(error)) => return Ok(-i64::from(error) as u64),
                Err(ReadPathError::InvalidState(error)) => {
                    return Err(KernelError::Diagnostic(error));
                }
                Err(ReadPathError::Cpu(error)) => return Err(error),
            };
            rootfs.bind_mount(
                &source.name,
                &target.name,
                self.task.credentials.file_identity(false),
            )
        } else {
            if second & !UMOUNT_NOFOLLOW != 0 {
                return Ok(-22i64 as u64); // EINVAL
            }
            let target = match self.load_at_path(AT_FDCWD, first) {
                Ok(path) => path,
                Err(ReadPathError::Guest(error)) => return Ok(-i64::from(error) as u64),
                Err(ReadPathError::InvalidState(error)) => {
                    return Err(KernelError::Diagnostic(error));
                }
                Err(ReadPathError::Cpu(error)) => return Err(error),
            };
            rootfs.unmount(
                &target.name,
                second & UMOUNT_NOFOLLOW == 0,
                self.task.credentials.file_identity(false),
            )
        };
        Ok(result.map_or_else(|e| -i64::from(e) as u64, |()| 0))
    }
}
