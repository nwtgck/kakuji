use crate::kernel::KernelResult;
use std::rc::Rc;

use super::generated::numbers::{SYS_MSGCTL, SYS_MSGGET, SYS_MSGRCV, SYS_MSGSND};
use super::{SyscallContext, read_u32, read_u64, socket_syscalls::errno};
use crate::kernel::sysv_ipc::{IPC_INFO, IPC_NOWAIT, IPC_RMID, IPC_SET, IPC_STAT};
use crate::kernel::sysv_msg::{
    DS_SIZE, MAX_MESSAGE, MSG_COPY, MSG_EXCEPT, Message, Receiver, Request,
};

const MSG_STAT: u32 = 11;
const MSG_INFO: u32 = 12;
const MSG_STAT_ANY: u32 = 13;

pub(super) enum Pending {
    Send(Message),
    Receive(Rc<Receiver>),
}

impl SyscallContext<'_, '_> {
    pub(super) fn message_call(
        &mut self,
        memory: &[u8],
        regs: u64,
        call: u64,
    ) -> KernelResult<u64> {
        let id = read_u64(memory, regs)? as i32;
        let second = read_u64(memory, regs + 8)?;
        let third = read_u64(memory, regs + 16)?;
        let who = self.task.credentials.file_identity(false);
        if call == SYS_MSGGET {
            return Ok(self
                .task
                .rootfs
                .sysv_msg
                .borrow_mut()
                .get(id, second as u32, who, &self.task.rootfs.ipc_storage)
                .map_or_else(errno, |id| id as u64));
        }
        if id < 0 {
            return Ok(errno(22));
        }
        match call {
            SYS_MSGCTL => self.message_control(id, second as u32, third),
            SYS_MSGSND => self.send_message(id, second, third, read_u64(memory, regs + 24)? as u32),
            SYS_MSGRCV => {
                let request = Request {
                    kind: read_u64(memory, regs + 24)? as i64,
                    size: third as usize,
                    flags: read_u64(memory, regs + 32)? as u32,
                    pid: self.task.pid as u32,
                };
                self.receive_message(id, second, request)
            }
            _ => unreachable!("Not a System V message syscall"),
        }
    }

    fn message_control(&mut self, id: i32, cmd: u32, address: u64) -> KernelResult<u64> {
        let who = self.task.credentials.file_identity(false);
        let queues = &self.task.rootfs.sysv_msg;
        let result = match cmd {
            IPC_RMID => queues.borrow_mut().remove(id, who.uid),
            IPC_SET => {
                let Some(data) = self.cpu.user_read(&self.task.user, address, DS_SIZE)? else {
                    return Ok(errno(14));
                };
                let owner = (read_u32(&data, 4)? as u32, read_u32(&data, 8)? as u32);
                let mode = read_u32(&data, 20)? as u16;
                let limit = read_u64(&data, 88)?;
                queues
                    .borrow_mut()
                    .lookup(id, false)
                    .and_then(|queue| queue.update(who.uid, owner, mode, limit))
            }
            IPC_INFO | MSG_INFO => {
                let (max, info) = queues.borrow().info(cmd == MSG_INFO);
                return self.ipc_output(address, &info, max as u64);
            }
            IPC_STAT | MSG_STAT | MSG_STAT_ANY => {
                let result = queues
                    .borrow()
                    .stat(id, cmd != IPC_STAT, cmd == MSG_STAT_ANY, who);
                return match result {
                    Ok((value, bytes)) => self.ipc_output(address, &bytes, value as u64),
                    Err(err) => Ok(errno(err)),
                };
            }
            _ => Err(22),
        };
        Ok(result.map_or_else(errno, |()| 0))
    }

    fn send_message(&mut self, id: i32, address: u64, size: u64, flags: u32) -> KernelResult<u64> {
        if size > MAX_MESSAGE as u64 {
            return Ok(errno(22));
        }
        let tid = self.threads.tid();
        let root = self.task.rootfs;
        let mut queues = root.sysv_msg.borrow_mut();
        let pending = self.message_waits.remove(&tid);
        let retry = pending.is_some();
        let message = if let Some(Pending::Send(message)) = pending {
            message
        } else {
            let Some(data) = self
                .cpu
                .user_read(&self.task.user, address, size as usize + 8)?
            else {
                return Ok(errno(14));
            };
            let kind = read_u64(&data, 0)? as i64;
            if kind <= 0 {
                return Ok(errno(22));
            }
            match Message::new(kind, data, &root.ipc_storage) {
                Ok(message) => message,
                Err(err) => return Ok(errno(err)),
            }
        };
        let queue = match queues.lookup(id, retry) {
            Ok(queue) => queue,
            Err(err) => return Ok(errno(err)),
        };
        if let Err(err) = queue.access(self.task.credentials.file_identity(false), 2) {
            return Ok(errno(err));
        }
        if let Err(message) = queue.send(message, self.task.pid as u32) {
            if flags & IPC_NOWAIT == 0 {
                self.wait_for_ipc();
                self.message_waits.insert(tid, Pending::Send(message));
            }
            return Ok(errno(11)); // EAGAIN
        }
        Ok(0)
    }

    fn receive_message(&mut self, id: i32, address: u64, request: Request) -> KernelResult<u64> {
        if request.size > isize::MAX as usize
            || request.flags & MSG_COPY != 0
                && request.flags & (IPC_NOWAIT | MSG_EXCEPT) != IPC_NOWAIT
        {
            return Ok(errno(22));
        }
        let tid = self.threads.tid();
        let pending = self.message_waits.remove(&tid);
        let retry = pending.is_some();
        if let Some(Pending::Receive(receiver)) = pending {
            match receiver.result.take() {
                None => {
                    self.message_waits.insert(tid, Pending::Receive(receiver));
                    self.wait_for_ipc();
                    return Ok(errno(42));
                }
                Some(Err(11)) => {} // IPC_SET: recheck access and the queue contents.
                Some(Err(err)) => return Ok(errno(err)),
                Some(Ok(message)) => {
                    let data = message.output(request.size);
                    return self.ipc_output(address, data, (data.len() - 8) as u64);
                }
            }
        }
        let mut queues = self.task.rootfs.sysv_msg.borrow_mut();
        let queue = match queues.lookup(id, retry) {
            Ok(queue) => queue,
            Err(err) => return Ok(errno(err)),
        };
        if let Err(err) = queue.access(self.task.credentials.file_identity(false), 4) {
            return Ok(errno(err));
        }
        match queue.receive(request) {
            Err(err) => Ok(errno(err)),
            Ok(None) => {
                if request.flags & IPC_NOWAIT == 0 {
                    let receiver = match queue.wait(request, address) {
                        Ok(receiver) => receiver,
                        Err(err) => return Ok(errno(err)),
                    };
                    self.wait_for_ipc();
                    self.message_waits.insert(tid, Pending::Receive(receiver));
                }
                Ok(errno(42)) // ENOMSG
            }
            Ok(Some(data)) => {
                drop(queues);
                self.ipc_output(address, &data, (data.len() - 8) as u64)
            }
        }
    }

    pub(super) fn interrupt_message(&mut self) -> KernelResult<Option<u64>> {
        let Some(pending) = self.message_waits.remove(&self.threads.tid()) else {
            return Ok(None);
        };
        if let Pending::Receive(receiver) = pending {
            match receiver.result.take() {
                Some(Ok(message)) => {
                    let data = message.output(receiver.request.size);
                    return self
                        .ipc_output(receiver.address, data, (data.len() - 8) as u64)
                        .map(Some);
                }
                Some(Err(err)) if err != 11 => return Ok(Some(errno(err))),
                _ => {}
            }
        }
        Ok(Some(errno(4))) // EINTR, including SA_RESTART
    }
}
