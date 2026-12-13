use crate::kernel::KernelResult;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::{Duration, Instant};

use super::generated::numbers::{SYS_SEMCTL, SYS_SEMGET, SYS_SEMTIMEDOP};
use super::{SyscallContext, read_u32, read_u64, socket_syscalls::errno};
use crate::kernel::sysv_ipc::{IPC_INFO, IPC_RMID, IPC_SET, IPC_STAT};
use crate::kernel::sysv_sem::{DS_SIZE, MAX_OPS, Op, Owner, Waiter};

const GETPID: u32 = 11;
const GETVAL: u32 = 12;
const GETALL: u32 = 13;
const GETNCNT: u32 = 14;
const GETZCNT: u32 = 15;
const SETVAL: u32 = 16;
const SETALL: u32 = 17;
const SEM_STAT: u32 = 18;
const SEM_INFO: u32 = 19;
const SEM_STAT_ANY: u32 = 20;

#[derive(Default)]
pub(in super::super) struct Semaphores<'image> {
    // Cancel waiting operations before applying undo on exit.
    pending: BTreeMap<u64, Rc<Waiter>>,
    owners: BTreeMap<u64, Owner<'image>>,
}

impl<'image> Semaphores<'image> {
    pub(super) fn exit(&mut self, tid: u64) {
        self.pending.remove(&tid);
        self.owners.remove(&tid);
    }

    pub(in super::super) fn exec(mut self, tid: u64, pid: u64) -> Self {
        self.pending.clear();
        let retained = self.owners.remove(&tid);
        self.owners.clear();
        if let Some(owner) = retained {
            self.owners.insert(pid, owner);
        }
        self
    }
}

impl<'image> SyscallContext<'_, 'image> {
    fn sem_owner(&mut self) -> &Owner<'image> {
        self.semaphores
            .owners
            .entry(self.threads.tid())
            .or_insert_with(|| Owner::new(&self.task.rootfs.sysv_sem, self.task.pid as u32))
    }

    pub(super) fn share_thread_undo(&mut self, tid: u64) {
        let pid = self.task.pid as u32;
        let owner = self.sem_owner().share(pid);
        self.semaphores.owners.insert(tid, owner);
    }

    pub(in super::super) fn share_process_undo(&mut self, child: &mut SyscallContext<'_, 'image>) {
        let pid = child.task.pid;
        child
            .semaphores
            .owners
            .insert(pid, self.sem_owner().share(pid as u32));
    }

    pub(super) fn interrupt_semaphore(&mut self) -> Option<u64> {
        let waiter = self.semaphores.pending.remove(&self.threads.tid())?;
        Some(waiter.result().unwrap_or(Err(4)).map_or_else(errno, |()| 0))
    }

    pub(super) fn semaphore_call(
        &mut self,
        memory: &[u8],
        regs: u64,
        call: u64,
    ) -> KernelResult<u64> {
        let id = read_u64(memory, regs)? as i32;
        let second = read_u64(memory, regs + 8)?;
        let third = read_u64(memory, regs + 16)? as u32;
        let fourth = read_u64(memory, regs + 24)?;
        match call {
            SYS_SEMGET => {
                let root = self.task.rootfs;
                let who = self.task.credentials.file_identity(false);
                let result = root.sysv_sem.borrow_mut().get(
                    id,
                    second as u32 as usize,
                    third,
                    who,
                    &root.ipc_storage,
                );
                Ok(result.map_or_else(errno, |id| id as u64))
            }
            SYS_SEMCTL => self.sem_control(id, second as u32 as usize, third, fourth),
            _ => self.sem_operation(
                id,
                second,
                third as usize,
                if call == SYS_SEMTIMEDOP { fourth } else { 0 },
            ),
        }
    }

    fn sem_control(&mut self, id: i32, index: usize, cmd: u32, arg: u64) -> KernelResult<u64> {
        if id < 0 {
            return Ok(errno(22));
        }
        let sets = &self.task.rootfs.sysv_sem;
        let pid = self.task.pid as u32;
        let who = self.task.credentials.file_identity(false);
        match cmd {
            IPC_INFO | SEM_INFO => {
                let (max, info) = sets.borrow().info(cmd == SEM_INFO);
                return self.ipc_output(arg, &info, max as u64);
            }
            IPC_STAT | SEM_STAT | SEM_STAT_ANY => {
                let result = sets
                    .borrow()
                    .stat(id, cmd != IPC_STAT, cmd == SEM_STAT_ANY, who);
                return match result {
                    Ok((value, bytes)) => self.ipc_output(arg, &bytes, value as u64),
                    Err(err) => Ok(errno(err)),
                };
            }
            IPC_RMID => {
                return Ok(sets
                    .borrow_mut()
                    .remove(id, who.uid)
                    .map_or_else(errno, |()| 0));
            }
            IPC_SET => {
                let Some(data) = self.cpu.user_read(&self.task.user, arg, DS_SIZE)? else {
                    return Ok(errno(14));
                };
                let owner = (read_u32(&data, 4)? as u32, read_u32(&data, 8)? as u32);
                let mode = read_u32(&data, 20)? as u16;
                let result = sets
                    .borrow_mut()
                    .lookup(id)
                    .and_then(|set| set.update(who.uid, owner, mode));
                return Ok(result.map_or_else(errno, |()| 0));
            }
            GETPID | GETVAL | GETALL | GETNCNT | GETZCNT | SETVAL | SETALL => {}
            _ => return Ok(errno(22)),
        }
        let mut sets = sets.borrow_mut();
        let set = match sets.lookup(id) {
            Ok(set) => set,
            Err(err) => return Ok(errno(err)),
        };
        if let Err(err) = set.access(who, matches!(cmd, SETVAL | SETALL)) {
            return Ok(errno(err));
        }
        let result = match cmd {
            GETPID | GETVAL => set.get(index, cmd == GETPID),
            GETNCNT | GETZCNT => set.waiting(index, cmd == GETZCNT),
            GETALL => {
                let data = set.values();
                drop(sets);
                return self.ipc_output(arg, &data, 0);
            }
            SETVAL => set.set(index, arg as i32, pid).map(|()| 0),
            SETALL => {
                let Some(data) = self.cpu.user_read(&self.task.user, arg, set.len() * 2)? else {
                    return Ok(errno(14));
                };
                set.set_all(&data, pid).map(|()| 0)
            }
            _ => unreachable!("Invalid semaphore command"),
        };
        Ok(result.map_or_else(errno, u64::from))
    }

    fn sem_operation(
        &mut self,
        id: i32,
        address: u64,
        count: usize,
        timeout: u64,
    ) -> KernelResult<u64> {
        let tid = self.threads.tid();
        if let Some(waiter) = self.semaphores.pending.get(&tid) {
            // A blocked operation owns a snapshot of its arguments. Other
            // threads may have changed the original memory while we slept.
            if let Some(result) = waiter.result() {
                self.semaphores.pending.remove(&tid);
                return Ok(result.map_or_else(errno, |()| 0));
            }
            self.wait_for_ipc();
            return Ok(errno(11));
        }
        let deadline = if timeout != 0 {
            let Some(data) = self.cpu.user_read(&self.task.user, timeout, 16)? else {
                return Ok(errno(14));
            };
            let seconds = read_u64(&data, 0)? as i64;
            let nanos = read_u64(&data, 8)?;
            if seconds < 0 || nanos >= 1_000_000_000 {
                return Ok(errno(22));
            }
            let duration = Duration::new(seconds as u64, nanos as u32)
                .min(Duration::from_nanos(i64::MAX as u64));
            Instant::now().checked_add(duration)
        } else {
            None
        };
        if count > MAX_OPS {
            return Ok(errno(7));
        }
        if count == 0 || id < 0 {
            return Ok(errno(22));
        }
        let Some(bytes) = self.cpu.user_read(&self.task.user, address, count * 6)? else {
            return Ok(errno(14));
        };
        let ops: Box<[Op]> = bytes.chunks_exact(6).map(Op::decode).collect();
        let owner = ops.iter().any(Op::undo).then(|| self.sem_owner().id());
        let pid = self.task.pid as u32;
        let who = self.task.credentials.file_identity(false);
        let result = self
            .task
            .rootfs
            .sysv_sem
            .borrow_mut()
            .lookup(id)
            .and_then(|set| set.operate(ops, pid, owner, deadline, who));
        match result {
            Err(err) => Ok(errno(err)),
            Ok(None) => Ok(0),
            Ok(Some(waiter)) => {
                self.semaphores.pending.insert(tid, waiter);
                self.poll_wait.deadline = deadline;
                self.wait_for_ipc();
                Ok(errno(11))
            }
        }
    }
}
