use crate::guest::memory::write_u64;
use crate::guest::memory::{read_c_string, read_u32, read_u64, write_u32};
use anyhow::{Context as _, bail, ensure};

use super::threads::{CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID, CLONE_PARENT_SETTID, CLONE_THREAD};
use super::{
    AT_FDCWD, PAGE, SYS_SCHED_GETAFFINITY, SYS_SCHED_GETPARAM, SYS_SCHED_GETSCHEDULER,
    SyscallContext, UserString, entry, exit, fork,
};

const CLONE_VM: u64 = 0x100;
const CLONE_VFORK: u64 = 0x4000;
const CLONE_CLEAR_SIGHAND: u64 = 1 << 32;
const SIGCHLD: u64 = 17;
const WEXITED: u64 = 4;
const WNOHANG: u64 = 1;
const MAX_ARG_STRLEN: usize = 32 * PAGE;

#[derive(Clone, Copy)]
pub(in super::super) struct ChildStart {
    pub pid: u64,
    pub task: u64,
    pub stack: u64,
    pub vfork: bool,
    set_child_tid: u64,
    clear_child_tid: u64,
}

enum ChildState {
    Created,
    Runnable,
    Running,
    Zombie(u8),
}

pub(in super::super) struct ChildProcess {
    start: ChildStart,
    state: ChildState,
}

pub(in super::super) struct ExecRequest {
    pub path: Vec<u8>,
    pub argv: Vec<Vec<u8>>,
    pub env: Vec<Vec<u8>>,
}

impl SyscallContext<'_, '_> {
    pub(super) fn capability_call(
        &mut self,
        memory: &[u8],
        regs: u64,
        set: bool,
    ) -> anyhow::Result<u64> {
        const VERSION_1: u32 = 0x1998_0330;
        const VERSION_2: u32 = 0x2007_1026;
        const VERSION_3: u32 = 0x2008_0522;
        const EFAULT: u64 = -14i64 as u64;
        const EINVAL: u64 = -22i64 as u64;
        const EPERM: u64 = -1i64 as u64;
        const ESRCH: u64 = -3i64 as u64;

        let header = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)?;
        let data = read_u64(memory, regs + 8)?;
        let Some(version) = self.cpu.user_read(&self.task.user, header, 4)? else {
            return Ok(EFAULT);
        };
        let len = match read_u32(&version, 0)? as u32 {
            VERSION_1 => 12,
            VERSION_2 | VERSION_3 => 24,
            _ => {
                if self.store_user(header, &VERSION_3.to_le_bytes())? != 0 {
                    return Ok(EFAULT);
                }
                return Ok(if !set && data == 0 { 0 } else { EINVAL });
            }
        };
        if !set && data == 0 {
            return Ok(0);
        }
        let Some(pid) = self.cpu.user_read(&self.task.user, header + 4, 4)? else {
            return Ok(EFAULT);
        };
        let pid = read_u32(&pid, 0)?;
        if set {
            if pid != 0 && pid != self.threads.tid() {
                return Ok(EPERM);
            }
            let Some(caps) = self.cpu.user_read(&self.task.user, data, len)? else {
                return Ok(EFAULT);
            };
            // Guest tasks start with empty capability sets.
            return Ok(if caps.iter().any(|&byte| byte != 0) {
                EPERM
            } else {
                0
            });
        }
        if (pid as i32) < 0 {
            return Ok(EINVAL);
        }
        if !self.known_guest_task(pid) {
            return Ok(ESRCH);
        }
        Ok(if self.store_user(data, &[0; 24][..len])? == 0 {
            0
        } else {
            EFAULT
        })
    }

    fn known_guest_task(&self, pid: u64) -> bool {
        pid == 0 || self.threads.ids().any(|tid| tid == pid) || self.children.contains_key(&pid)
    }

    pub(super) fn scheduler_query(
        &mut self,
        memory: &[u8],
        regs: u64,
        syscall: u64,
    ) -> anyhow::Result<u64> {
        let pid = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)?;
        let arg = read_u64(memory, regs + 8)?;
        if syscall == SYS_SCHED_GETAFFINITY {
            let len = arg as u32;
            if len < 8 || len % 8 != 0 {
                return Ok(-22i64 as u64); // EINVAL
            }
        }
        if !self.known_guest_task(pid) {
            return Ok(-3i64 as u64); // ESRCH
        }

        // Guest tasks are scheduled cooperatively on one virtual CPU.
        let (address, value, result): (u64, &[u8], u64) = match syscall {
            SYS_SCHED_GETSCHEDULER => return Ok(0), // SCHED_OTHER
            SYS_SCHED_GETPARAM => (arg, &[0; 4], 0),
            SYS_SCHED_GETAFFINITY => (read_u64(memory, regs + 16)?, &1u64.to_le_bytes(), 8),
            _ => unreachable!("Not a scheduler query"),
        };
        Ok(if self.store_user(address, value)? == 0 {
            result
        } else {
            -14i64 as u64 // EFAULT
        })
    }

    pub(super) fn process_control(&mut self, memory: &[u8], regs: u64) -> anyhow::Result<u64> {
        const PR_SET_NO_NEW_PRIVS: u64 = 38;
        const PR_GET_NO_NEW_PRIVS: u64 = 39;
        let option = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)?;
        let arg = read_u64(memory, regs + 8)?;
        let reserved = read_u64(memory, regs + 16)?
            | read_u64(memory, regs + 24)?
            | read_u64(memory, regs + 32)?;
        match (option, arg, reserved) {
            (PR_SET_NO_NEW_PRIVS, 1, 0) => {
                self.threads.no_new_privileges = true;
                Ok(0)
            }
            (PR_GET_NO_NEW_PRIVS, 0, 0) => Ok(u64::from(self.threads.no_new_privileges)),
            (PR_SET_NO_NEW_PRIVS | PR_GET_NO_NEW_PRIVS, _, _) => Ok(-22i64 as u64),
            _ => Ok(-38i64 as u64),
        }
    }

    pub(in super::super) fn set_child_task(&mut self, task: Option<u64>) {
        self.child_task = task;
    }

    pub(in super::super) fn take_runnable_child(&mut self) -> anyhow::Result<Option<ChildStart>> {
        let Some(pid) = self.pending_child.take() else {
            return Ok(None);
        };
        let child = self
            .children
            .get_mut(&pid)
            .context("Missing pending guest child")?;
        ensure!(
            matches!(child.state, ChildState::Runnable),
            "Guest child was not made runnable"
        );
        child.state = ChildState::Running;
        Ok(Some(child.start))
    }

    pub(in super::super) fn install_child_tid(
        &mut self,
        memory: &mut [u8],
        child: ChildStart,
    ) -> anyhow::Result<()> {
        write_u64(
            memory,
            self.task.current_task + fork::TASK_STRUCT_FIELD_70 as u64,
            child.clear_child_tid,
        )?;
        if child.set_child_tid != 0 {
            self.store_user(child.set_child_tid, &(child.pid as u32).to_le_bytes())?;
        }
        Ok(())
    }

    pub(in super::super) fn child_exited(&mut self, pid: u64, status: u8) -> anyhow::Result<()> {
        let child = self
            .children
            .get_mut(&pid)
            .context("No guest child to exit")?;
        ensure!(
            matches!(child.state, ChildState::Running),
            "Invalid guest child exit"
        );
        // The CPU slot and its task_struct storage can be reused before wait4.
        child.state = ChildState::Zombie(status);
        Ok(())
    }

    pub(in super::super) fn take_exec(&mut self) -> Option<ExecRequest> {
        self.pending_exec.take()
    }

    pub(in super::super) fn reported_status(&self) -> anyhow::Result<Option<u8>> {
        let Some(line) = self.control.strip_suffix(b"\n") else {
            return Ok(None);
        };
        let code: u8 = std::str::from_utf8(line)?
            .parse()
            .context("Invalid guest init exit report")?;
        ensure!(
            self.reaped_status == Some(code),
            "Guest init reported a status different from its reaped child"
        );
        Ok(Some(code))
    }

    pub(super) fn request_exec(
        &mut self,
        memory: &[u8],
        fd: u64,
        name: u64,
        argv: u64,
        env: u64,
        flags: u64,
    ) -> anyhow::Result<u64> {
        if name > (-4096i64) as u64 {
            return Ok(name);
        }
        ensure!(
            fd as i32 == AT_FDCWD && flags == 0 && name == self.scratch.filename && self.name_live,
            "Unexpected guest exec filename"
        );
        let path = read_c_string(memory, self.scratch.bytes)?;
        let path = self.task.executable_alias(path).unwrap_or(path);
        if !path.starts_with(b"/") {
            return Ok(-2i64 as u64);
        }
        let Ok((metadata, _)) = self.task.rootfs.lookup_metadata(path, true) else {
            return Ok(-2i64 as u64);
        };
        if metadata.mode & 0o170000 != 0o100000 || metadata.mode & 0o111 == 0 {
            return Ok(-13i64 as u64);
        }
        let path = path.to_vec();
        let mut remaining = MAX_ARG_STRLEN;
        let argv = match self.exec_strings(argv, &mut remaining)? {
            Ok(values) => values,
            Err(errno) => return Ok(errno),
        };
        let env = match self.exec_strings(env, &mut remaining)? {
            Ok(values) => values,
            Err(errno) => return Ok(errno),
        };
        self.pending_exec = Some(ExecRequest { path, argv, env });
        Ok(0)
    }

    fn exec_strings(
        &mut self,
        address: u64,
        remaining: &mut usize,
    ) -> anyhow::Result<Result<Vec<Vec<u8>>, u64>> {
        let mut result = Vec::new();
        if address == 0 {
            return Ok(Ok(result));
        }
        for index in 0..1024 {
            let Some(pointer) = address.checked_add(index * 8) else {
                return Ok(Err(-14i64 as u64));
            };
            let Some(slot) = self.cpu.user_read(&self.task.user, pointer, 8)? else {
                return Ok(Err(-14i64 as u64));
            };
            let value = read_u64(&slot, 0)?;
            if value == 0 {
                return Ok(Ok(result));
            }
            match self.cpu.user_string(&self.task.user, value, *remaining)? {
                UserString::Value(bytes) => {
                    *remaining -= bytes.len() + 1;
                    result.push(bytes);
                }
                UserString::Fault => return Ok(Err(-14i64 as u64)),
                UserString::TooLong => return Ok(Err(-7i64 as u64)),
            }
        }
        Ok(Err(-7i64 as u64))
    }

    pub(super) fn check_zeroed_user(&mut self, address: u64, count: u64) -> anyhow::Result<u64> {
        let bytes = self
            .cpu
            .user_read(&self.task.user, address, usize::try_from(count)?)?;
        Ok(bytes.map_or(-14i64 as u64, |bytes| {
            u64::from(bytes.iter().all(|&byte| byte == 0))
        }))
    }

    pub(super) fn process_call(
        &mut self,
        memory: &mut [u8],
        call: &str,
        args: &[u64],
    ) -> anyhow::Result<u64> {
        match (call, args) {
            ("copy_process", &[0, 0, node, request]) if node as i32 == -1 => {
                self.copy_process(memory, request)
            }
            ("add_device_randomness", &[0, 0]) => Ok(0),
            ("get_task_pid", &[task, 0]) if self.threads.pending_token(task) => Ok(task),
            ("pid_vnr", &[pid]) if self.threads.pending_token(pid) => self.threads.starting_tid(),
            ("wake_up_new_task", &[task]) if self.threads.pending_token(task) => {
                self.threads.start()?;
                Ok(0)
            }
            ("get_task_pid", &[task, 0]) => {
                let child = self.pending_child()?;
                ensure!(task == child.start.task, "Invalid guest child task pointer");
                // PID handles only pass through translated code to the callbacks below.
                Ok(child.start.pid)
            }
            ("pid_vnr", &[pid]) => {
                ensure!(
                    pid == self.pending_child()?.start.pid,
                    "Invalid guest child PID handle"
                );
                Ok(pid)
            }
            ("task_active_pid_ns", &[task]) => {
                let parent = read_u64(
                    memory,
                    self.task.current_task + fork::TASK_STRUCT_FIELD_59 as u64,
                )?;
                ensure!(
                    task != 0 && task == parent,
                    "Invalid guest PID namespace lookup"
                );
                Ok(self.pid_namespace)
            }
            ("pid_nr_ns", &[pid, namespace]) => {
                ensure!(
                    pid == self.pending_child()?.start.pid && namespace == self.pid_namespace,
                    "Invalid guest namespaced PID lookup"
                );
                Ok(pid)
            }
            ("wake_up_new_task", &[task]) => {
                let pid = self.pending_child.context("Missing guest child to wake")?;
                let child = self
                    .children
                    .get_mut(&pid)
                    .context("Missing guest child to wake")?;
                ensure!(
                    task == child.start.task && matches!(child.state, ChildState::Created),
                    "Invalid new guest task"
                );
                child.state = ChildState::Runnable;
                Ok(0)
            }
            ("__init_swait_queue_head", &[_, _, _]) => Ok(0),
            ("wait_for_completion_state", &[completion, 8450]) => {
                let child = self.pending_child()?;
                ensure!(
                    child.start.vfork
                        && matches!(child.state, ChildState::Runnable)
                        && read_u64(memory, child.start.task + fork::TASK_STRUCT_FIELD_68 as u64)?
                            == completion,
                    "Unexpected guest vfork completion"
                );
                // The CPU driver runs the queued child before resuming the guest parent.
                Ok(0)
            }
            ("find_get_pid", &[pid]) => Ok(if self.children.contains_key(&pid) {
                pid
            } else {
                0
            }),
            ("put_pid", &[_]) => Ok(0),
            ("do_wait", &[options]) => self.wait_for_child(memory, options),
            _ => bail!("Unsupported guest process operation {call}({args:?})"),
        }
    }

    fn pending_child(&self) -> anyhow::Result<&ChildProcess> {
        self.pending_child
            .and_then(|pid| self.children.get(&pid))
            .context("Missing pending guest child")
    }

    fn copy_process(&mut self, memory: &mut [u8], request: u64) -> anyhow::Result<u64> {
        let flags = read_u64(memory, request)?;
        let signal = read_u32(memory, request + fork::KERNEL_CLONE_ARGS_FIELD_5 as u64)?;
        if flags & CLONE_THREAD != 0 {
            return self.copy_thread(memory, request, flags, signal);
        }
        let vfork = flags & CLONE_VFORK != 0;
        let kind = flags & !(CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID | CLONE_PARENT_SETTID);
        let supported = kind == 0 || kind & !CLONE_CLEAR_SIGHAND == (CLONE_VM | CLONE_VFORK);
        ensure!(
            supported && signal == SIGCHLD,
            "Unsupported guest clone flags {flags:#x} or exit signal {signal}"
        );
        let Some(task) = self.child_task else {
            return Ok(-11i64 as u64);
        };
        ensure!(
            self.pending_child.is_none(),
            "Guest process creation already in progress"
        );
        let stack = read_u64(memory, request + fork::KERNEL_CLONE_ARGS_FIELD_7 as u64)?;
        let child_tid = read_u64(memory, request + fork::KERNEL_CLONE_ARGS_FIELD_2 as u64)?;
        let pid = self.next_pid.get();
        self.next_pid.set(pid + 1);
        write_u32(memory, task + fork::TASK_STRUCT_FIELD_4 as u64, 1)?;
        self.children.insert(
            pid,
            ChildProcess {
                start: ChildStart {
                    pid,
                    task,
                    stack,
                    vfork,
                    set_child_tid: if flags & CLONE_CHILD_SETTID != 0 {
                        child_tid
                    } else {
                        0
                    },
                    clear_child_tid: if flags & CLONE_CHILD_CLEARTID != 0 {
                        child_tid
                    } else {
                        0
                    },
                },
                state: ChildState::Created,
            },
        );
        self.pending_child = Some(pid);
        Ok(task)
    }

    fn wait_for_child(&mut self, memory: &mut [u8], options: u64) -> anyhow::Result<u64> {
        let kind = read_u32(memory, options + exit::WAIT_OPTS_FIELD_0 as u64)?;
        let flags = read_u32(memory, options + exit::WAIT_OPTS_FIELD_1 as u64)?;
        let pid = read_u64(memory, options + exit::WAIT_OPTS_FIELD_2 as u64)?;
        ensure!(
            flags & WEXITED != 0 && matches!(kind, 0 | 4),
            "Unsupported guest child wait options"
        );
        let mut matching = self
            .children
            .values()
            .filter(|child| kind == 4 || pid == child.start.pid)
            .peekable();
        if matching.peek().is_none() {
            return Ok(-10i64 as u64);
        }
        let Some((pid, status)) = matching.find_map(|child| match child.state {
            ChildState::Zombie(status) => Some((child.start.pid, status)),
            _ => None,
        }) else {
            self.waiting = flags & WNOHANG == 0;
            return Ok(0);
        };
        write_u32(
            memory,
            options + exit::WAIT_OPTS_FIELD_4 as u64,
            u32::from(status) << 8,
        )?;
        self.reaped_status = Some(status);
        self.children.remove(&pid);
        Ok(pid)
    }
}
