// Keep the limits in the translated Linux signal_struct. All threads in a
// process see the same values, including changes made through prlimit64.
use super::{
    FILE_TABLE_SIZE, SYS_SETRLIMIT, Symbols, SyscallContext, destination, entry, limit, read_u32,
    read_u64,
};
use crate::kernel::job_control::SignalInfo;
use anyhow::Context as _;

const FSIZE: usize = 1;
pub(super) const NOFILE: usize = 7;
pub(super) const SIGPENDING: usize = 11;
const LIMIT_BYTES: usize = limit::SIGNAL_STRUCT_FIELD_55 - limit::SIGNAL_STRUCT_FIELD_54;
const _: () = assert!(LIMIT_BYTES == 16 * limit::RLIMIT_SIZE && limit::RLIMIT_SIZE == 16);

impl SyscallContext<'_, '_> {
    pub(super) fn fd_limit(&self, memory: &[u8]) -> anyhow::Result<u32> {
        let address = self.resource_limits + (NOFILE * limit::RLIMIT_SIZE) as u64;
        Ok(read_u64(memory, address)?.min(u64::from(FILE_TABLE_SIZE)) as u32)
    }

    // Job control also sends to suspended peers, whose translated task memory
    // is not available to the sender. Keep its accounting in sync on changes.
    pub(super) fn update_signal_limits(&self, memory: &[u8]) -> anyhow::Result<()> {
        let address = self.resource_limits + (SIGPENDING * limit::RLIMIT_SIZE) as u64;
        self.task.rootfs.jobs.borrow_mut().update_signal_limits(
            self.task.pid,
            self.task.credentials.user.real,
            read_u64(memory, address)?,
        );
        Ok(())
    }

    pub(super) fn signal_file_size_limit(&self) {
        // Standard signals are never rejected on queue exhaustion.
        let _ = self.task.rootfs.jobs.borrow_mut().queue_thread_signal(
            self.task.pid,
            self.threads.tid(),
            SignalInfo {
                number: 25, // SIGXFSZ
                code: 0,
                sender_pid: self.task.pid as u32,
                sender_uid: self.task.credentials.user.real,
                status: 0,
            },
        );
    }

    // Like inode_newsize_ok, check only extensions. Shrinking a file
    // that already exceeds a newly lowered limit must still work.
    pub(super) fn may_resize(&self, memory: &[u8], old: u64, new: u64) -> anyhow::Result<bool> {
        let address = self.resource_limits + (FSIZE * limit::RLIMIT_SIZE) as u64;
        if new > old && new > read_u64(memory, address)? {
            self.signal_file_size_limit();
            return Ok(false);
        }
        Ok(true)
    }

    // Both fork and exec build a fresh kernel workspace. Transfer the rlim
    // array by value so later changes in a child leave its parent untouched.
    pub(in super::super) fn saved_limits(
        &self,
        memory: &[u8],
    ) -> anyhow::Result<[u8; LIMIT_BYTES]> {
        let start = self.resource_limits as usize;
        Ok(memory
            .get(start..start + LIMIT_BYTES)
            .context("Guest resource limits outside task workspace")?
            .try_into()?)
    }

    pub(in super::super) fn restore_limits(
        &self,
        memory: &mut [u8],
        limits: &[u8; LIMIT_BYTES],
    ) -> anyhow::Result<()> {
        destination(memory, self.resource_limits, LIMIT_BYTES)?.copy_from_slice(limits);
        Ok(())
    }

    // AArch64 rlimit and rlimit64 have the same two 64-bit fields. Reuse
    // Linux's do_prlimit for permissions, range checks and the actual update.
    pub(super) fn legacy_rlimit(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        regs: u64,
        call: u64,
    ) -> anyhow::Result<u64> {
        let resource = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)?;
        let address = read_u64(memory, regs + 8)?;
        let scratch = self.scratch.bytes;
        let task = self.task.current_task;
        if call == SYS_SETRLIMIT {
            let Some(bytes) = self
                .cpu
                .user_read(&self.task.user, address, limit::RLIMIT_SIZE)?
            else {
                return Ok(-14i64 as u64);
            };
            destination(memory, scratch, limit::RLIMIT_SIZE)?.copy_from_slice(&bytes);
            return limit::do_prlimit(memory, symbols, self, task, resource, scratch, 0);
        }
        let result = limit::do_prlimit(memory, symbols, self, task, resource, 0, scratch)?;
        if result != 0 {
            return Ok(result);
        }
        if self.store_user(address, destination(memory, scratch, limit::RLIMIT_SIZE)?)? != 0 {
            return Ok(-14i64 as u64);
        }
        Ok(0)
    }
}
