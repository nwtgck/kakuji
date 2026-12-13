use crate::kernel::KernelResult;
use crate::kernel::address_space::{EXECUTE, PAGE, READ, WRITE};
use crate::kernel::sysv_shm::SHMID_DS_SIZE;

use super::generated::numbers::{SYS_SHMAT, SYS_SHMCTL, SYS_SHMDT, SYS_SHMGET};
use super::{SyscallContext, read_u32, read_u64, socket_syscalls::errno};

const IPC_REMOVE: u32 = 0;
const IPC_SET: u32 = 1;
const IPC_STAT: u32 = 2;
const SHM_RDONLY: u32 = 0o10000;
const SHM_RND: u32 = 0o20000;
const SHM_REMAP: u32 = 0o40000;
const SHM_EXEC: u32 = 0o100000;

impl SyscallContext<'_, '_> {
    pub(super) fn shm_call(&mut self, memory: &[u8], regs: u64, call: u64) -> KernelResult<u64> {
        let first = read_u64(memory, regs)?;
        let id = first as i32;
        let second = read_u64(memory, regs + 8)?;
        let third = read_u64(memory, regs + 16)?;
        let pid = self.task.pid as u32;
        let rootfs = self.task.rootfs;
        let identity = self.task.credentials.file_identity(false);
        match call {
            SYS_SHMGET => {
                let result = rootfs.sysv_shm.borrow_mut().get_or_create(
                    id,
                    second,
                    third as u32,
                    identity,
                    pid,
                    || {
                        let memory = rootfs.shared_memory.as_ref().ok_or(95)?; // EOPNOTSUPP
                        let size = second.checked_next_multiple_of(PAGE as u64).ok_or(22)?;
                        rootfs.temporary.borrow_mut().shared_anonymous(
                            memory,
                            (identity.uid, identity.gid),
                            size,
                        )
                    },
                );
                Ok(result.map_or_else(errno, |id| id as u64))
            }
            SYS_SHMAT => {
                let flags = third as u32;
                let replace = flags & SHM_REMAP != 0;
                let address = if flags & SHM_RND != 0 {
                    second & !(PAGE as u64 - 1)
                } else {
                    second
                };
                if flags & !(SHM_RDONLY | SHM_RND | SHM_REMAP | SHM_EXEC) != 0
                    || replace && address == 0
                {
                    return Ok(errno(22));
                }
                let segment = match rootfs.sysv_shm.borrow().lookup(id) {
                    Ok(segment) => segment,
                    Err(error) => return Ok(errno(error)),
                };
                let mut permissions = READ;
                if flags & SHM_RDONLY == 0 {
                    permissions |= WRITE;
                }
                if flags & SHM_EXEC != 0 {
                    permissions |= EXECUTE;
                }
                // The VM uses separate permission bits from IPC's file mode.
                let requested = 4
                    | if flags & SHM_RDONLY == 0 { 2 } else { 0 }
                    | if flags & SHM_EXEC != 0 { 1 } else { 0 };
                if let Err(error) = segment.check_access(identity, requested) {
                    return Ok(errno(error));
                }
                let range = match self.task.user.attach_shared_segment(
                    address,
                    permissions,
                    replace,
                    &segment,
                    pid,
                ) {
                    Ok(range) => range,
                    Err(error) => return Ok(error.errno()),
                };
                self.cpu.invalidate_pages(range.clone())?;
                Ok(range.start)
            }
            SYS_SHMDT => {
                let ranges = self.task.user.detach_shared_segment(first);
                if ranges.is_empty() {
                    return Ok(errno(22));
                }
                for range in ranges {
                    self.cpu.invalidate_pages(range)?;
                }
                Ok(0)
            }
            SYS_SHMCTL => self.shm_control(id, second as u32, third),
            _ => unreachable!("Not a System V shared memory syscall"),
        }
    }

    fn shm_control(&mut self, id: i32, operation: u32, address: u64) -> KernelResult<u64> {
        let rootfs = self.task.rootfs;
        let identity = self.task.credentials.file_identity(false);
        let segment = match rootfs.sysv_shm.borrow().lookup(id) {
            Ok(segment) => segment,
            Err(error) => return Ok(errno(error)),
        };
        if operation == IPC_STAT {
            if let Err(error) = segment.check_access(identity, 4) {
                return Ok(errno(error));
            }
            return Ok(if self.store_user(address, &segment.metadata())? == 0 {
                0
            } else {
                errno(14)
            });
        }
        if !matches!(operation, IPC_REMOVE | IPC_SET) {
            return Ok(errno(22));
        }
        if let Err(error) = segment.check_owner(identity.uid) {
            return Ok(errno(error));
        }
        if operation == IPC_REMOVE {
            rootfs.sysv_shm.borrow_mut().remove(id, &segment);
            return Ok(0);
        }
        let Some(data) = self
            .cpu
            .user_read(&self.task.user, address, SHMID_DS_SIZE)?
        else {
            return Ok(errno(14));
        };
        let owner = (read_u32(&data, 4)? as u32, read_u32(&data, 8)? as u32);
        let mode = read_u32(&data, 20)? as u16;
        Ok(segment
            .set_permissions(owner, mode)
            .map_or_else(errno, |()| 0))
    }
}
