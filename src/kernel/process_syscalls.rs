use std::ops::Range;

use crate::guest::memory::write_u64;
use crate::guest::memory::{read_c_string, read_u32, read_u64, write_u32};
use anyhow::{Context as _, bail, ensure};

use super::{AT_FDCWD, PAGE, SyscallContext, UserString, exit, fork};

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
}

enum ChildState {
    Created,
    Runnable,
    Running,
    Zombie,
}

pub(super) struct ChildProcess {
    start: ChildStart,
    pid_address: u64,
    state: ChildState,
}

pub(in super::super) struct ExecRequest {
    pub path: Vec<u8>,
    pub argv: Vec<Vec<u8>>,
    pub env: Vec<Vec<u8>>,
}

impl SyscallContext<'_, '_> {
    pub(in super::super) fn reserve_child_workspace(&mut self, workspace: Range<usize>) {
        self.child_workspace = Some(workspace);
    }

    pub(in super::super) fn take_runnable_child(&mut self) -> Option<(ChildStart, Range<usize>)> {
        let child = self.child.as_mut()?;
        if !matches!(child.state, ChildState::Runnable) {
            return None;
        }
        let workspace = self.child_workspace.clone()?;
        child.state = ChildState::Running;
        Some((child.start, workspace))
    }

    pub(in super::super) fn child_exited(
        &mut self,
        memory: &mut [u8],
        pid: u64,
        status: u8,
    ) -> anyhow::Result<()> {
        let child = self.child.as_mut().context("No guest child to exit")?;
        ensure!(
            child.start.pid == pid && matches!(child.state, ChildState::Running),
            "Invalid guest child exit"
        );
        let wait_status = u32::from(status) << 8;
        child.state = ChildState::Zombie;
        write_u32(
            memory,
            child.start.task + fork::TASK_STRUCT_FIELD_46 as u64,
            wait_status,
        )?;
        if child.start.vfork {
            write_u64(
                memory,
                child.start.task + fork::TASK_STRUCT_FIELD_68 as u64,
                0,
            )?;
        }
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
        if !path.starts_with(b"/") {
            return Ok(-2i64 as u64);
        }
        let Ok((metadata, _)) = self.task.rootfs.lookup_metadata(path, true) else {
            return Ok(-2i64 as u64);
        };
        if metadata.mode & 0o170000 != 0o100000 || metadata.mode & 0o111 == 0 {
            return Ok(-13i64 as u64);
        }
        let mut remaining = MAX_ARG_STRLEN;
        let argv = match self.exec_strings(argv, &mut remaining)? {
            Ok(values) => values,
            Err(errno) => return Ok(errno),
        };
        let env = match self.exec_strings(env, &mut remaining)? {
            Ok(values) => values,
            Err(errno) => return Ok(errno),
        };
        self.pending_exec = Some(ExecRequest {
            path: path.to_vec(),
            argv,
            env,
        });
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
            ("get_task_pid", &[task, 0]) => {
                let child = self.child.as_ref().context("Guest child is missing")?;
                ensure!(task == child.start.task, "Invalid guest child task pointer");
                Ok(child.pid_address)
            }
            ("pid_vnr", &[pid]) => {
                let child = self.child.as_ref().context("Guest child is missing")?;
                ensure!(pid == child.pid_address, "Invalid guest child PID pointer");
                Ok(child.start.pid)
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
                let child = self.child.as_ref().context("Guest child is missing")?;
                ensure!(
                    pid == child.pid_address && namespace == self.pid_namespace,
                    "Invalid guest namespaced PID lookup"
                );
                Ok(child.start.pid)
            }
            ("wake_up_new_task", &[task]) => {
                let child = self.child.as_mut().context("Guest child is missing")?;
                ensure!(
                    task == child.start.task && matches!(child.state, ChildState::Created),
                    "Invalid new guest task"
                );
                child.state = ChildState::Runnable;
                Ok(0)
            }
            ("__init_swait_queue_head", &[_, _, _]) => Ok(0),
            ("wait_for_completion_state", &[completion, 8450]) => {
                let child = self
                    .child
                    .as_ref()
                    .context("Guest vfork child is missing")?;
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
            ("find_get_pid", &[pid]) => Ok(self
                .child
                .as_ref()
                .filter(|child| child.start.pid == pid)
                .map_or(0, |child| child.pid_address)),
            ("put_pid", &[_]) => Ok(0),
            ("do_wait", &[options]) => self.wait_for_child(memory, options),
            _ => bail!("Unsupported guest process operation {call}({args:?})"),
        }
    }

    fn copy_process(&mut self, memory: &mut [u8], request: u64) -> anyhow::Result<u64> {
        let flags = read_u64(memory, request)?;
        let signal = read_u32(memory, request + fork::KERNEL_CLONE_ARGS_FIELD_5 as u64)?;
        let vfork = flags & CLONE_VFORK != 0;
        let supported = flags == 0 || flags & !CLONE_CLEAR_SIGHAND == (CLONE_VM | CLONE_VFORK);
        ensure!(
            supported && signal == SIGCHLD,
            "Unsupported guest clone flags {flags:#x} or exit signal {signal}"
        );
        let workspace = self
            .child_workspace
            .as_ref()
            .context("Guest child workspace is unavailable")?;
        ensure!(
            self.child.is_none(),
            "The probe supports one uncollected child"
        );
        let task = workspace.start as u64;
        let stack = read_u64(memory, request + fork::KERNEL_CLONE_ARGS_FIELD_7 as u64)?;
        let pid = self.next_child_pid;
        self.next_child_pid += 1;
        let pid_address = self.task.arena.allocate(fork::PID_SIZE)?;
        write_u32(memory, task + fork::TASK_STRUCT_FIELD_4 as u64, 1)?;
        self.child = Some(ChildProcess {
            start: ChildStart {
                pid,
                task,
                stack,
                vfork,
            },
            pid_address,
            state: ChildState::Created,
        });
        Ok(task)
    }

    fn wait_for_child(&mut self, memory: &mut [u8], options: u64) -> anyhow::Result<u64> {
        let Some(child) = self.child.as_ref() else {
            return Ok(-10i64 as u64);
        };
        let kind = read_u32(memory, options + exit::WAIT_OPTS_FIELD_0 as u64)?;
        let flags = read_u32(memory, options + exit::WAIT_OPTS_FIELD_1 as u64)?;
        let pid = read_u64(memory, options + exit::WAIT_OPTS_FIELD_2 as u64)?;
        ensure!(
            flags & WEXITED != 0 && matches!(kind, 0 | 4),
            "Unsupported guest child wait options"
        );
        if kind == 0 && pid != child.pid_address {
            return Ok(-10i64 as u64);
        }
        if !matches!(child.state, ChildState::Zombie) {
            ensure!(flags & WNOHANG != 0, "Guest waited before its child ran");
            return Ok(0);
        }
        let status = read_u32(memory, child.start.task + fork::TASK_STRUCT_FIELD_46 as u64)?;
        write_u32(
            memory,
            options + exit::WAIT_OPTS_FIELD_4 as u64,
            status as u32,
        )?;
        self.reaped_status = Some((status >> 8) as u8);
        let pid = child.start.pid;
        self.child = None;
        Ok(pid)
    }
}
