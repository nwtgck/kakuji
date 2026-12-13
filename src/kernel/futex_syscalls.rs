//! Operations dispatched by Linux do_futex. The guest runs one thread at a
//! time, so a word update and the corresponding queue changes are atomic
//! with respect to the other guest threads and processes.
use crate::guest::memory::KernelMemoryError;
use crate::kernel::KernelResult;
use crate::kernel::credentials::Ids;
use std::time::{Duration, Instant};

use super::{READ, SyscallContext, futex, read_u32, read_u64, socket_syscalls::errno, write_u64};
use crate::kernel::address_space::USER_END;
use crate::kernel::futex_wait::FutexKey;

const SIZE_MASK: u64 = 3;
const WORD_SIZE: u64 = 2;
const SHARED: u64 = 0x0010;
const CLOCK_REALTIME: u64 = 0x0020;
const ROBUST_UNLOCK: u64 = 0x0400;
const ROBUST_LIST32: u64 = 0x0800;
const EAGAIN: i32 = 11;
const EFAULT: i32 = 14;
const EINVAL: i32 = 22;
const ENOSYS: i32 = 38;

impl SyscallContext<'_, '_> {
    // Linux has checked the vector length. The parser and wait setup never
    // allocate other kernel objects, and the scheduler copies out the keys
    // before returning. Borrow the unused tail only for this syscall.
    pub(super) fn wait_vector(&self, bytes: u64) -> u64 {
        let arena = &self.task.arena;
        let base = arena.next.next_multiple_of(16);
        if bytes > arena.end.saturating_sub(base) as u64 {
            return 0;
        }
        base as u64
    }

    // futex2_setup_timeout validates the timespec and computes the absolute
    // deadline. Keep it in the translated sleeper until all words match.
    pub(super) fn wait_timer(
        &self,
        memory: &mut [u8],
        time: u64,
        timer: u64,
        flags: u64,
    ) -> Result<u64, KernelMemoryError> {
        const _: () = assert!(futex::HRTIMER_SLEEPER_SIZE >= 16);
        let nanos = read_u64(memory, time)?;
        write_u64(memory, timer, nanos)?;
        write_u64(memory, timer + 8, flags)?;
        Ok(timer)
    }

    fn futex_deadline(&self, nanos: u64, flags: u64) -> Result<Instant, u64> {
        let now = Instant::now();
        let clock = if flags & CLOCK_REALTIME != 0 {
            match super::clock_syscalls::realtime() {
                Ok(time) => time,
                Err(error) => return Err(error.errno()),
            }
        } else {
            self.clocks.elapsed()
        };
        let remaining = Duration::from_nanos(nanos).saturating_sub(clock);
        if remaining.is_zero() {
            return Err(errno(110)); // ETIMEDOUT
        }
        now.checked_add(remaining).ok_or_else(|| errno(75)) // EOVERFLOW
    }

    pub(super) fn wait_multiple(
        &mut self,
        memory: &[u8],
        vector: u64,
        count: u64,
        timer: u64,
    ) -> KernelResult<u64> {
        let count = count as u32;
        if !(1..=128).contains(&count) {
            return Ok(errno(EINVAL));
        }
        let mut keys = Vec::with_capacity(count as usize);
        for index in 0..count {
            let item = vector
                + u64::from(index) * futex::FUTEX_VECTOR_SIZE as u64
                + futex::FUTEX_VECTOR_FIELD_0 as u64;
            let flags = read_u32(memory, item + futex::FUTEX_WAITV_FIELD_2 as u64)?;
            if flags & !(SHARED | SIZE_MASK) != 0 {
                return Ok(errno(95)); // No guest NUMA or memory policies.
            }
            let address = read_u64(memory, item + futex::FUTEX_WAITV_FIELD_1 as u64)?;
            let expected = read_u64(memory, item + futex::FUTEX_WAITV_FIELD_0 as u64)?;
            let key = match self.futex_key(address, flags) {
                Ok(key) => key,
                Err(error) => return Ok(errno(error)),
            };
            let Some(word) = self.cpu.user_read(&self.task.user, address, 4)? else {
                return Ok(errno(EFAULT));
            };
            if word != (expected as u32).to_le_bytes() {
                return Ok(errno(EAGAIN));
            }
            keys.push(key);
        }
        let deadline = if timer == 0 {
            None
        } else {
            let nanos = read_u64(memory, timer)?;
            let flags = read_u64(memory, timer + 8)?;
            match self.futex_deadline(nanos, flags) {
                Ok(when) => Some(when),
                Err(code) => return Ok(code),
            }
        };
        self.threads.waiting = Some(self.task.rootfs.futexes.register_vector(&keys, deadline));
        Ok(0)
    }

    fn futex_key(&self, address: u64, flags: u64) -> Result<FutexKey, i32> {
        if flags & SIZE_MASK != WORD_SIZE || !address.is_multiple_of(4) {
            return Err(EINVAL);
        }
        if address >= USER_END {
            return Err(EFAULT);
        }
        // A private key only requires a valid user address. The caller checks
        // actual read/write access if the operation touches the word.
        if flags & SHARED != 0 {
            if !self
                .task
                .user
                .permissions(address)
                .is_some_and(|p| p & READ != 0)
            {
                return Err(EFAULT);
            }
            if let Some((node, offset)) = self.task.user.shared_mapping(address) {
                return Ok(FutexKey::Shared {
                    inode: node.metadata().inode,
                    offset,
                });
            }
        }
        Ok(FutexKey::Private {
            space: self.vm.id,
            address,
        })
    }

    pub(super) fn wake_futex(&self, address: u64, count: usize) {
        if let Ok(key) = self.futex_key(address, WORD_SIZE | SHARED) {
            self.task.rootfs.futexes.wake(key, u32::MAX, count);
        }
    }

    pub(super) fn handle_futex(
        &mut self,
        memory: &[u8],
        call: &str,
        args: &[u64],
    ) -> KernelResult<u64> {
        match (call, args) {
            ("ktime_get", []) => {
                return Ok(self.clocks.elapsed().as_nanos().min(i64::MAX as u128) as u64);
            }
            ("ktime_add_safe", &[time, offset]) => {
                return Ok((time as i64).saturating_add(offset as i64) as u64);
            }
            // libc probes for priority inheritance with FUTEX_UNLOCK_PI.
            ("futex_lock_pi" | "futex_unlock_pi" | "futex_wait_requeue_pi", _)
            | ("futex_requeue", &[_, _, _, _, _, _, _, 1]) => return Ok(errno(ENOSYS)),
            ("futex_requeue", &[_, _, _, _, wake, count, _, _])
                if (wake as i32) < 0 || (count as i32) < 0 =>
            {
                return Ok(errno(EINVAL));
            }
            _ => {}
        }
        let &[address, flags, ref rest @ ..] = args else {
            crate::diagnostic::bail!("Missing arguments to Linux futex adapter {call}");
        };
        let key = match self.futex_key(address, flags) {
            Ok(key) => key,
            Err(error) => return Ok(errno(error)),
        };
        let table = &self.task.rootfs.futexes;
        match (call, rest) {
            ("futex_wait", &[expected, timeout, bitset]) => {
                if bitset as u32 == 0 {
                    return Ok(errno(EINVAL));
                }
                let Some(data) = self.cpu.user_read(&self.task.user, address, 4)? else {
                    return Ok(errno(EFAULT));
                };
                if data != (expected as u32).to_le_bytes() {
                    return Ok(errno(EAGAIN));
                }
                let deadline = if timeout != 0 {
                    let nanos = read_u64(memory, timeout)?;
                    match self.futex_deadline(nanos, flags) {
                        Ok(when) => Some(when),
                        Err(code) => return Ok(code),
                    }
                } else {
                    None
                };
                self.threads.waiting = Some(table.register(key, bitset as u32, deadline));
                Ok(0)
            }
            ("futex_wake", &[pending, count, bitset]) => {
                if bitset as u32 == 0 {
                    return Ok(errno(EINVAL));
                }
                if flags & ROBUST_UNLOCK != 0 {
                    let size = if flags & ROBUST_LIST32 != 0 { 4 } else { 8 };
                    if self.cpu.user_write(&mut self.task.user, address, &[0; 4])? != 0
                        || self
                            .cpu
                            .user_write(&mut self.task.user, pending, &[0; 8][..size])?
                            != 0
                    {
                        return Ok(errno(EFAULT));
                    }
                }
                Ok(table.wake(key, bitset as u32, wake_count(count)))
            }
            ("futex_requeue", &[destination, dest_flags, wake, count, compare, 0]) => {
                let to = match self.futex_key(destination, dest_flags) {
                    Ok(key) => key,
                    Err(error) => return Ok(errno(error)),
                };
                if compare != 0 {
                    // The comparison value lives in the translated kernel's
                    // stack. Only the futex word is a user-space address.
                    let expected = read_u32(memory, compare)? as u32;
                    let Some(data) = self.cpu.user_read(&self.task.user, address, 4)? else {
                        return Ok(errno(EFAULT));
                    };
                    if data != expected.to_le_bytes() {
                        return Ok(errno(EAGAIN));
                    }
                }
                Ok(table.requeue(key, to, wake as u32 as usize, count as u32 as usize))
            }
            ("futex_wake_op", &[destination, wake, wake2, op]) => {
                let other = match self.futex_key(destination, flags) {
                    Ok(key) => key,
                    Err(error) => return Ok(errno(error)),
                };
                let Some(data) = self.cpu.user_read(&self.task.user, destination, 4)? else {
                    return Ok(errno(EFAULT));
                };
                let old = read_u32(&data, 0)? as i32;
                let Some(new) = wake_op(op as u32, old) else {
                    return Ok(errno(ENOSYS));
                };
                if self
                    .cpu
                    .user_write(&mut self.task.user, destination, &new.to_le_bytes())?
                    != 0
                {
                    return Ok(errno(EFAULT));
                }
                // Linux performs the operation even for an unknown comparison.
                let Some(matches) = wake_compare(op as u32, old) else {
                    return Ok(errno(ENOSYS));
                };
                let mut total = table.wake(key, u32::MAX, wake_count(wake));
                if matches {
                    total += table.wake(other, u32::MAX, wake_count(wake2));
                }
                Ok(total)
            }
            _ => crate::diagnostic::bail!("Unsupported Linux futex adapter {call}({args:?})"),
        }
    }
}

// The original futex syscall checks the limit after waking the first waiter.
fn wake_count(count: u64) -> usize {
    (count as i32).max(1) as usize
}

fn wake_op(encoded: u32, old: i32) -> Option<i32> {
    let mut arg = ((encoded << 8) as i32) >> 20;
    if encoded >> 31 != 0 {
        arg = 1i32.wrapping_shl(arg as u32);
    }
    Some(match (encoded >> 28) & 7 {
        0 => arg,
        1 => old.wrapping_add(arg),
        2 => old | arg,
        3 => old & !arg,
        4 => old ^ arg,
        _ => return None,
    })
}

fn wake_compare(encoded: u32, old: i32) -> Option<bool> {
    let arg = ((encoded << 20) as i32) >> 20;
    Some(match (encoded >> 24) & 15 {
        0 => old == arg,
        1 => old != arg,
        2 => old < arg,
        3 => old >= arg,
        4 => old <= arg,
        5 => old > arg,
        _ => return None,
    })
}

// The guest ABI uses 64-bit pointers. Each robust list node points to the
// next node, with the low bit reserved for priority inheritance.
const HEAD_SIZE: usize = 24;
const ROBUST_LIST_LIMIT: usize = 2048;
const WAITERS: u32 = 1 << 31;
const OWNER_DIED: u32 = 1 << 30;
const TID_MASK: u32 = OWNER_DIED - 1;

pub(super) enum PeerList {
    Head(u64),
    Denied,
}

impl SyscallContext<'_, '_> {
    // Snapshot just the guest pointer while the scheduler has all processes
    // stopped. No memory at the target address is read by this syscall.
    pub(in super::super) fn select_robust_peer(
        &mut self,
        memory: &[u8],
        peers: &[Option<super::super::Process<'_, '_>>],
        tid: u32,
    ) -> Result<(), KernelMemoryError> {
        let tid = u64::from(tid);
        debug_assert!(self.robust_peer.is_none());
        if tid == 0 || self.threads.ids().any(|id| id == tid) {
            return Ok(());
        }

        // PTRACE_MODE_READ_REALCREDS. Guest capability sets are empty.
        let caller = &self.task.credentials;
        let may_read = |user, group, restricted: bool| {
            !restricted
                && user == Ids::all(caller.user.real)
                && group == Ids::all(caller.group.real)
        };
        for peer in peers.iter().flatten() {
            let target = &peer.kernel;
            let suspended = target.suspended_robust_head(tid);
            if target.threads.tid() != tid && suspended.is_none() {
                continue;
            }
            let creds = &target.task.credentials;
            self.robust_peer = Some(
                if !may_read(creds.user, creds.group, target.task.user.dump_restricted) {
                    PeerList::Denied
                } else if let Some(head) = suspended {
                    PeerList::Head(head)
                } else {
                    PeerList::Head(target.robust_list(memory)?)
                },
            );
            return Ok(());
        }

        // A zombie still has credentials, but exit has detached its list.
        let jobs = self.task.rootfs.jobs.borrow();
        if let Some(zombie) = jobs.zombie(tid)
            && let Some((user, group)) = jobs.ids(tid)
        {
            self.robust_peer = Some(if may_read(user, group, zombie.dump_restricted) {
                PeerList::Head(0)
            } else {
                PeerList::Denied
            });
        }
        Ok(())
    }

    fn suspended_robust_head(&self, tid: u64) -> Option<u64> {
        self.threads
            .suspended_robust_lists()
            .find_map(|(id, head)| (id == tid).then_some(head))
    }

    pub(super) fn get_robust_list(&mut self, memory: &[u8], regs: u64) -> KernelResult<u64> {
        let tid = read_u32(memory, regs)?;
        let dest = read_u64(memory, regs + 8)?;
        let size = read_u64(memory, regs + 16)?;
        let head = if tid == 0 || tid == self.threads.tid() {
            self.robust_list(memory)?
        } else if let Some(head) = self.suspended_robust_head(tid) {
            head
        } else {
            match self.robust_peer.take() {
                Some(PeerList::Head(head)) => head,
                Some(PeerList::Denied) => return Ok(errno(1)),
                None => return Ok(errno(3)),
            }
        };
        if self
            .cpu
            .user_write(&mut self.task.user, size, &(HEAD_SIZE as u64).to_le_bytes())?
            != 0
            || self
                .cpu
                .user_write(&mut self.task.user, dest, &head.to_le_bytes())?
                != 0
        {
            return Ok(errno(EFAULT));
        }
        Ok(0)
    }

    pub(in super::super) fn release_robust_lists(
        &mut self,
        memory: &[u8],
        group: bool,
    ) -> KernelResult<()> {
        let head = self.robust_list(memory)?;
        if head != 0 {
            self.release_robust_list(self.threads.tid(), head)?;
        }
        if group && self.threads.count() > 1 {
            let others: Vec<_> = self
                .threads
                .suspended_robust_lists()
                .filter(|&(_, head)| head != 0)
                .collect();
            for (tid, head) in others {
                self.release_robust_list(tid, head)?;
            }
        }
        Ok(())
    }

    fn release_robust_list(&mut self, tid: u64, head: u64) -> KernelResult<()> {
        let Some(fields) = self.cpu.user_read(&self.task.user, head, HEAD_SIZE)? else {
            return Ok(());
        };
        let mut link = read_u64(&fields, 0)?;
        let offset = read_u64(&fields, 8)?;
        let pending = read_u64(&fields, 16)?;
        // A malformed or cyclic guest list must not hold up thread exit.
        for _ in 0..ROBUST_LIST_LIMIT {
            let entry = link & !1;
            if entry == head {
                break;
            }
            let next = self.cpu.user_read(&self.task.user, entry, 8)?;
            if entry != pending & !1 && !self.release_robust_word(tid, link, offset, false)? {
                return Ok(());
            }
            let Some(next) = next else { return Ok(()) };
            link = read_u64(&next, 0)?;
        }
        if pending & !1 != 0 {
            self.release_robust_word(tid, pending, offset, true)?;
        }
        Ok(())
    }

    fn release_robust_word(
        &mut self,
        tid: u64,
        link: u64,
        offset: u64,
        pending: bool,
    ) -> KernelResult<bool> {
        let pi = link & 1 != 0;
        // The signed offset commonly points backwards from the list node.
        let address = (link & !1).wrapping_add(offset);
        if !address.is_multiple_of(4) {
            return Ok(false);
        }
        let Some(bytes) = self.cpu.user_read(&self.task.user, address, 4)? else {
            return Ok(false);
        };
        let word = read_u32(&bytes, 0)? as u32;
        let owner = word & TID_MASK;
        if u64::from(owner) == tid {
            let value = (word & WAITERS) | OWNER_DIED;
            if self
                .cpu
                .user_write(&mut self.task.user, address, &value.to_le_bytes())?
                != 0
            {
                return Ok(false);
            }
            if !pi && word & WAITERS != 0 {
                self.wake_futex(address, 1);
            }
        } else if pending && !pi && (owner == 0 || word & WAITERS == 0) {
            // A thread can die after dropping the lock but before waking the
            // next waiter. Preserve the current owner's word in this case.
            self.wake_futex(address, 1);
        }
        Ok(true)
    }
}
