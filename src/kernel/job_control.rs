use std::collections::BTreeMap;

use anyhow::{Context as _, ensure};

const EPERM: i32 = 1;
const ESRCH: i32 = 3;
const EACCES: i32 = 13;
const ENOTTY: i32 = 25;

pub(super) const SIGINT: u8 = 2;
pub(super) const SIGQUIT: u8 = 3;
pub(super) const SIGKILL: u8 = 9;
pub(super) const SIGALRM: u8 = 14;
pub(super) const SIGCHLD: u8 = 17;
pub(super) const SIGCONT: u8 = 18;
pub(super) const SIGSTOP: u8 = 19;
pub(super) const SIGTSTP: u8 = 20;
const STOP_SIGNALS: u64 =
    signal_bit(SIGSTOP) | signal_bit(SIGTSTP) | signal_bit(21) | signal_bit(22);

pub(super) const fn signal_bit(signal: u8) -> u64 {
    1 << (signal - 1)
}

#[derive(Clone, Copy)]
pub(super) enum ExitStatus {
    Exited(u8),
    Signaled(u8),
}

impl ExitStatus {
    pub(super) fn wait_status(self) -> u32 {
        match self {
            Self::Exited(code) => u32::from(code) << 8,
            Self::Signaled(signal) => u32::from(signal),
        }
    }

    pub(super) fn shell_status(self) -> u8 {
        match self {
            Self::Exited(code) => code,
            Self::Signaled(signal) => 128 + signal,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct SignalInfo {
    pub(super) number: u8,
    pub(super) code: i32,
    pub(super) sender_pid: u32,
    pub(super) sender_uid: u32,
    pub(super) status: u32,
}

struct ProcessGroup {
    group: u64,
    session: u64,
    parent: u64,
    execed: bool,
    pending: BTreeMap<u8, SignalInfo>,
    signal_revision: u64,
}

impl ProcessGroup {
    fn queue(&mut self, signal: SignalInfo) {
        if signal.number == SIGCONT {
            self.pending
                .retain(|&number, _| signal_bit(number) & STOP_SIGNALS == 0);
        } else if signal_bit(signal.number) & STOP_SIGNALS != 0 {
            self.pending.remove(&SIGCONT);
        }
        if let std::collections::btree_map::Entry::Vacant(entry) = self.pending.entry(signal.number)
        {
            entry.insert(signal);
            self.signal_revision = self.signal_revision.wrapping_add(1);
        }
    }
}

struct Terminal {
    session: u64,
    foreground: u64,
}

#[derive(Default)]
pub(super) struct JobControl {
    processes: BTreeMap<u64, ProcessGroup>,
    terminal: Option<Terminal>,
}

impl JobControl {
    pub(super) fn start(&mut self, pid: u64, tty: bool) {
        self.processes.insert(
            pid,
            ProcessGroup {
                group: pid,
                session: pid,
                parent: 0,
                execed: true,
                pending: BTreeMap::new(),
                signal_revision: 0,
            },
        );
        if tty {
            self.terminal = Some(Terminal {
                session: pid,
                foreground: pid,
            });
        }
    }

    pub(super) fn fork(&mut self, parent: u64, child: u64) -> anyhow::Result<()> {
        let process = self
            .processes
            .get(&parent)
            .context("Missing parent process group")?;
        let process = ProcessGroup {
            group: process.group,
            session: process.session,
            parent,
            execed: false,
            pending: BTreeMap::new(),
            signal_revision: 0,
        };
        ensure!(
            self.processes.insert(child, process).is_none(),
            "Duplicate PID in process groups"
        );
        Ok(())
    }

    pub(super) fn exec(&mut self, pid: u64) -> anyhow::Result<()> {
        self.processes
            .get_mut(&pid)
            .context("Missing process group for exec")?
            .execed = true;
        Ok(())
    }

    pub(super) fn reap(&mut self, pid: u64) {
        self.processes.remove(&pid);
    }

    pub(super) fn parent(&self, pid: u64) -> u64 {
        self.processes.get(&pid).map_or(0, |process| process.parent)
    }

    pub(super) fn reparent(&mut self, pid: u64, parent: u64) {
        if let Some(process) = self.processes.get_mut(&pid) {
            process.parent = parent;
        }
    }

    pub(super) fn group(&self, pid: u64) -> Result<u64, i32> {
        self.processes
            .get(&pid)
            .map(|process| process.group)
            .ok_or(ESRCH)
    }

    pub(super) fn session(&self, pid: u64) -> Result<u64, i32> {
        self.processes
            .get(&pid)
            .map(|process| process.session)
            .ok_or(ESRCH)
    }

    pub(super) fn group_exists(&self, group: u64) -> bool {
        self.processes
            .values()
            .any(|process| process.group == group)
    }

    pub(super) fn set_group(
        &mut self,
        caller: u64,
        target: u64,
        child: bool,
        group: u64,
    ) -> Result<u64, i32> {
        let session = self.session(caller)?;
        let process = self.processes.get(&target).ok_or(ESRCH)?;
        if target != caller {
            if !child {
                return Err(ESRCH);
            }
            if process.session != session {
                return Err(EPERM);
            }
            if process.execed {
                return Err(EACCES);
            }
        }
        if process.session == target
            || (group != target
                && !self
                    .processes
                    .values()
                    .any(|entry| entry.group == group && entry.session == session))
        {
            return Err(EPERM);
        }
        self.processes.get_mut(&target).ok_or(ESRCH)?.group = group;
        Ok(0)
    }

    pub(super) fn set_session(&mut self, pid: u64) -> Result<u64, i32> {
        if self.session(pid)? == pid || self.group_exists(pid) {
            return Err(EPERM);
        }
        let process = self.processes.get_mut(&pid).ok_or(ESRCH)?;
        process.group = pid;
        process.session = pid;
        Ok(pid)
    }

    pub(super) fn foreground(&self, pid: u64) -> Result<u64, i32> {
        let session = self.session(pid)?;
        let terminal = self
            .terminal
            .as_ref()
            .filter(|terminal| terminal.session == session)
            .ok_or(ENOTTY)?;
        Ok(terminal.foreground)
    }

    pub(super) fn set_foreground(&mut self, pid: u64, group: u64) -> Result<(), i32> {
        let session = self.session(pid)?;
        let terminal = self
            .terminal
            .as_mut()
            .filter(|terminal| terminal.session == session)
            .ok_or(ENOTTY)?;
        let Some(member) = self.processes.values().find(|member| member.group == group) else {
            return Err(ESRCH);
        };
        if member.session != session {
            return Err(EPERM);
        }
        terminal.foreground = group;
        Ok(())
    }

    pub(super) fn signal(
        &mut self,
        caller: u64,
        uid: u32,
        target: i32,
        signal: u8,
    ) -> Result<(), i32> {
        let caller_group = self.group(caller)?;
        let mut found = false;
        for (&pid, process) in &mut self.processes {
            let matches = match target {
                -1 => pid != caller && pid != 1,
                0 => process.group == caller_group,
                target if target < -1 => process.group == u64::from(target.unsigned_abs()),
                target => pid == target as u64,
            };
            if matches {
                found = true;
                if signal != 0 {
                    process.queue(SignalInfo {
                        number: signal,
                        code: 0, // SI_USER
                        sender_pid: caller as u32,
                        sender_uid: uid,
                        status: 0,
                    });
                }
            }
        }
        if found { Ok(()) } else { Err(ESRCH) }
    }

    pub(super) fn signal_foreground(&mut self, signal: u8) {
        if let Some(terminal) = &self.terminal {
            for process in self
                .processes
                .values_mut()
                .filter(|p| p.group == terminal.foreground)
            {
                process.queue(SignalInfo {
                    number: signal,
                    code: 128, // SI_KERNEL
                    sender_pid: 0,
                    sender_uid: 0,
                    status: 0,
                });
            }
        }
    }

    pub(super) fn queue_process_signal(&mut self, pid: u64, info: SignalInfo) {
        if let Some(process) = self.processes.get_mut(&pid) {
            process.queue(info);
        }
    }

    pub(super) fn take_signal(
        &mut self,
        pid: u64,
        blocked: u64,
        stopped: bool,
    ) -> Option<SignalInfo> {
        let process = self.processes.get_mut(&pid)?;
        let unmaskable = signal_bit(SIGKILL) | signal_bit(SIGSTOP);
        let selected = if process.pending.contains_key(&SIGKILL) {
            SIGKILL
        } else if stopped {
            SIGCONT
        } else {
            let available = !blocked | unmaskable;
            *process
                .pending
                .keys()
                .find(|&&number| signal_bit(number) & available != 0)?
        };
        process.pending.remove(&selected)
    }

    pub(super) fn pending_signal(&self, pid: u64, mask: u64) -> Option<SignalInfo> {
        let process = self.processes.get(&pid)?;
        process
            .pending
            .values()
            .find(|info| signal_bit(info.number) & mask != 0)
            .copied()
    }

    pub(super) fn signal_revision(&self, pid: u64) -> u64 {
        self.processes
            .get(&pid)
            .map_or(0, |process| process.signal_revision)
    }

    pub(super) fn take_pending_signal(&mut self, pid: u64, mask: u64) -> Option<SignalInfo> {
        let number = self.pending_signal(pid, mask)?.number;
        self.processes.get_mut(&pid)?.pending.remove(&number)
    }
}
