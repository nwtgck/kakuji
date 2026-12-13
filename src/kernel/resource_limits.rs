// Keep the limits in the translated Linux signal_struct. All threads in a
// process see the same values, including changes made through prlimit64.
use super::{
    FILE_TABLE_SIZE, SYS_SETRLIMIT, Symbols, SyscallContext, destination, entry, limit, read_u32,
    read_u64,
};
use crate::diagnostic::Required as _;
use crate::guest::memory::KernelMemoryError;
use crate::guest::memory::{write_u32, write_u64};
use crate::kernel::KernelResult;
use crate::kernel::job_control::{SignalInfo, SignalOrigin};

const FSIZE: usize = 1;
pub(super) const NOFILE: usize = 7;
pub(super) const SIGPENDING: usize = 11;
const LIMIT_BYTES: usize = limit::SIGNAL_STRUCT_FIELD_55 - limit::SIGNAL_STRUCT_FIELD_54;
const _: () = assert!(LIMIT_BYTES == 16 * limit::RLIMIT_SIZE && limit::RLIMIT_SIZE == 16);

// A borrowed address in the shared kernel workspace. Valid only until this
// syscall completes, before the scheduler can run, exec or reap another task.
pub(super) struct Target {
    pub(super) tid: u64,
    pub(super) task: u64,
    pid: u64,
    limits: u64,
}

pub(super) fn initialize_task(
    memory: &mut [u8],
    task: u64,
    cred: u64,
) -> Result<(), KernelMemoryError> {
    write_u64(memory, task + limit::TASK_STRUCT_FIELD_85 as u64, cred)?;
    write_u64(memory, task + limit::TASK_STRUCT_FIELD_62 as u64, task)?;
    // The translated pid_alive checks thread_pid for presence only. Use a
    // non-null guest-local identity for each task that still owns its PID.
    write_u64(memory, task + limit::TASK_STRUCT_FIELD_65 as u64, task)?;
    write_u32(memory, task + limit::TASK_STRUCT_FIELD_4 as u64, 1)?;
    Ok(())
}

impl SyscallContext<'_, '_> {
    pub(in super::super) fn select_limit_target(
        &mut self,
        memory: &mut [u8],
        peers: &[Option<super::super::Process<'_, '_>>],
        tid: u32,
    ) -> Result<(), KernelMemoryError> {
        let tid = u64::from(tid);
        debug_assert!(self.limit_target.is_none());
        if tid == 0 || tid == self.task.pid || self.threads.ids().any(|id| id == tid) {
            return Ok(());
        }
        // Search this guest's scheduler only. Each thread shares its process's
        // signal_struct, the canonical storage used by Linux's do_prlimit.
        for peer in peers.iter().flatten() {
            let target = &peer.kernel;
            if target.task.pid == tid || target.threads.ids().any(|id| id == tid) {
                self.limit_target = Some(Target {
                    tid,
                    pid: target.task.pid,
                    task: target.task.current_task,
                    limits: target.resource_limits,
                });
                return Ok(());
            }
        }

        // Linux keeps an unreaped PID visible. Its original workspace may
        // already belong to a different process. Recreate only the fields
        // prlimit64 needs, in the caller's private syscall scratch page.
        let mut jobs = self.task.rootfs.jobs.borrow_mut();
        let Some((user, group)) = jobs.ids(tid) else {
            return Ok(());
        };
        let Some(saved) = jobs.zombie_limits(tid) else {
            return Ok(());
        };
        const BYTES: usize = limit::TASK_STRUCT_SIZE + limit::SIGNAL_STRUCT_SIZE + limit::CRED_SIZE;
        const _: () = assert!(BYTES <= super::PAGE);
        let task = self.scratch.bytes;
        let signal = task + limit::TASK_STRUCT_SIZE as u64;
        let cred = signal + limit::SIGNAL_STRUCT_SIZE as u64;
        let limits = signal + limit::SIGNAL_STRUCT_FIELD_54 as u64;
        destination(memory, task, BYTES)?.fill(0);
        initialize_task(memory, task, cred)?;
        write_u64(memory, task + limit::TASK_STRUCT_FIELD_93 as u64, signal)?;
        crate::kernel::credentials::write_ids(memory, cred, user, group)?;
        destination(memory, limits, LIMIT_BYTES)?.copy_from_slice(saved);
        self.limit_target = Some(Target {
            tid,
            pid: tid,
            task,
            limits,
        });
        Ok(())
    }

    pub(super) fn finish_prlimit(&mut self, memory: &mut [u8]) -> KernelResult<()> {
        let Some(target) = self.limit_target.take() else {
            return self
                .update_signal_limits(memory)
                .map_err(crate::kernel::KernelError::Memory);
        };
        let mut jobs = self.task.rootfs.jobs.borrow_mut();
        if target.task == self.scratch.bytes {
            let saved = jobs
                .zombie_limits(target.pid)
                .or_invariant("Missing zombie resource limits")?;
            saved.copy_from_slice(destination(memory, target.limits, LIMIT_BYTES)?);
        } else {
            let address = target.limits + (SIGPENDING * limit::RLIMIT_SIZE) as u64;
            jobs.set_pending_limit(target.pid, read_u64(memory, address)?);
        }
        Ok(())
    }
}

impl SyscallContext<'_, '_> {
    pub(super) fn fd_limit(&self, memory: &[u8]) -> Result<u32, KernelMemoryError> {
        let address = self.resource_limits + (NOFILE * limit::RLIMIT_SIZE) as u64;
        Ok(read_u64(memory, address)?.min(u64::from(FILE_TABLE_SIZE)) as u32)
    }

    // Job control also sends to suspended peers, whose translated task memory
    // is not available to the sender. Keep its accounting in sync on changes.
    pub(super) fn update_signal_limits(&self, memory: &[u8]) -> Result<(), KernelMemoryError> {
        let address = self.resource_limits + (SIGPENDING * limit::RLIMIT_SIZE) as u64;
        self.task.rootfs.jobs.borrow_mut().update_signal_limits(
            self.task.pid,
            &self.task.credentials,
            read_u64(memory, address)?,
        );
        Ok(())
    }

    pub(in super::super) fn check_cpu_limit(
        &self,
        memory: &mut [u8],
    ) -> Result<(), KernelMemoryError> {
        // RLIMIT_CPU is the first rlimit. Use the guest process CPU clock,
        // which includes all its threads and excludes time spent waiting.
        let soft = read_u64(memory, self.resource_limits)?;
        if soft == u64::MAX {
            return Ok(());
        }
        let elapsed = self.threads.process_cpu_time().as_secs();
        if elapsed < soft {
            return Ok(());
        }
        let hard = read_u64(memory, self.resource_limits + 8)?;
        let number = if elapsed >= hard {
            crate::kernel::job_control::SIGKILL
        } else {
            // Linux increments the soft limit on every SIGXCPU delivery.
            write_u64(memory, self.resource_limits, soft + 1)?;
            24 // SIGXCPU
        };
        self.task.rootfs.jobs.borrow_mut().queue_process_signal(
            self.task.pid,
            SignalInfo {
                number,
                code: 128, // SI_KERNEL
                origin: SignalOrigin::Sender { pid: 0, uid: 0 },
            },
        );
        Ok(())
    }

    pub(super) fn signal_file_size_limit(&self) {
        self.signal_current_thread(25); // SIGXFSZ
    }

    // Like inode_newsize_ok, check only extensions. Shrinking a file
    // that already exceeds a newly lowered limit must still work.
    pub(super) fn may_resize(
        &self,
        memory: &[u8],
        old: u64,
        new: u64,
    ) -> Result<bool, KernelMemoryError> {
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
    ) -> Result<[u8; LIMIT_BYTES], KernelMemoryError> {
        usize::try_from(self.resource_limits)
            .ok()
            .and_then(|offset| memory.get(offset..))
            .and_then(|tail| tail.first_chunk())
            .copied()
            .ok_or(crate::guest::memory::KernelMemoryError(
                self.resource_limits,
            ))
    }

    pub(in super::super) fn restore_limits(
        &self,
        memory: &mut [u8],
        limits: &[u8; LIMIT_BYTES],
    ) -> Result<(), KernelMemoryError> {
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
    ) -> KernelResult<u64> {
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
