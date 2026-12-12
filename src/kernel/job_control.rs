use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::rc::{Rc, Weak};

use anyhow::{Context as _, ensure};

const EPERM: i32 = 1;
const ESRCH: i32 = 3;
const EAGAIN: i32 = 11;
const EACCES: i32 = 13;
const ENOTTY: i32 = 25;

pub(super) const SIGINT: u8 = 2;
pub(super) const SIGQUIT: u8 = 3;
pub(super) const SIGILL: u8 = 4;
pub(super) const SIGKILL: u8 = 9;
pub(super) const SIGSEGV: u8 = 11;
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

// Linux reserves the first 31 signal numbers for standard signals. libc
// may reserve some additional real-time signals for its own thread runtime.
const SIGRTMIN: u8 = 32;
pub(super) const MAX_QUEUED_SIGNALS: u64 = 1024;

struct PendingSignal {
    first: SignalInfo,
    more: VecDeque<SignalInfo>,
}

struct ProcessGroup {
    real_uid: u32,
    pending_limit: u64,
    group: u64,
    session: u64,
    parent: u64,
    execed: bool,
    exit_signal: u8,
    // Open process descriptors observe exit through a weak reference.
    // Dropping the process at reap disconnects all of them permanently.
    exited: Rc<Cell<bool>>,
    // TID zero denotes a process-directed signal. A single number may be
    // pending independently for the process and for each of its threads.
    pending: BTreeMap<(u64, u8), PendingSignal>,
    signal_revision: u64,
}

impl ProcessGroup {
    fn queue(&mut self, signal: SignalInfo) {
        self.queue_for(0, signal, false);
    }

    fn queue_for(&mut self, tid: u64, signal: SignalInfo, repeat: bool) {
        if signal.number == SIGCONT {
            self.pending
                .retain(|&(_, number), _| signal_bit(number) & STOP_SIGNALS == 0);
        } else if signal_bit(signal.number) & STOP_SIGNALS != 0 {
            self.pending.retain(|&(_, number), _| number != SIGCONT);
        }
        use std::collections::btree_map::Entry;
        match self.pending.entry((tid, signal.number)) {
            Entry::Vacant(entry) => {
                entry.insert(PendingSignal {
                    first: signal,
                    more: VecDeque::new(),
                });
            }
            Entry::Occupied(mut entry) if repeat => entry.get_mut().more.push_back(signal),
            Entry::Occupied(_) => return,
        }
        self.signal_revision = self.signal_revision.wrapping_add(1);
    }

    fn dequeue(&mut self, key: (u64, u8)) -> Option<SignalInfo> {
        let pending = self.pending.get_mut(&key)?;
        if let Some(next) = pending.more.pop_front() {
            return Some(std::mem::replace(&mut pending.first, next));
        }
        Some(self.pending.remove(&key)?.first)
    }
}

#[derive(Clone, Copy)]
pub(super) struct PendingSignals<'a> {
    process: Option<&'a ProcessGroup>,
    tid: u64,
}

impl PendingSignals<'_> {
    fn first(&self, mask: u64) -> Option<(u64, u8)> {
        let pending = &self.process?.pending;
        // Linux checks the caller's private queue before shared_pending.
        [self.tid, 0].into_iter().find_map(|owner| {
            pending
                .keys()
                .copied()
                .find(|&(tid, number)| tid == owner && signal_bit(number) & mask != 0)
        })
    }

    pub(super) fn has(self, mask: u64) -> bool {
        self.first(mask).is_some()
    }

    pub(super) fn mask(self) -> u64 {
        let Some(process) = self.process else {
            return 0;
        };
        process
            .pending
            .keys()
            .filter(|&&(tid, _)| tid == 0 || tid == self.tid)
            .fold(0, |bits, &(_, number)| bits | signal_bit(number))
    }

    pub(super) fn revision(self) -> u64 {
        self.process.map_or(0, |process| process.signal_revision)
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
    pub(super) fn start(&mut self, pid: u64, real_uid: u32, tty: bool) {
        self.processes.insert(
            pid,
            ProcessGroup {
                real_uid,
                pending_limit: MAX_QUEUED_SIGNALS,
                group: pid,
                session: pid,
                parent: 0,
                execed: true,
                exit_signal: SIGCHLD,
                exited: Rc::default(),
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

    pub(super) fn fork(&mut self, parent: u64, child: u64, exit_signal: u8) -> anyhow::Result<()> {
        let process = self
            .processes
            .get(&parent)
            .context("Missing parent process group")?;
        let process = ProcessGroup {
            real_uid: process.real_uid,
            pending_limit: process.pending_limit,
            group: process.group,
            session: process.session,
            parent,
            execed: false,
            exit_signal,
            exited: Rc::default(),
            pending: BTreeMap::new(),
            signal_revision: 0,
        };
        ensure!(
            self.processes.insert(child, process).is_none(),
            "Duplicate PID in process groups"
        );
        Ok(())
    }

    pub(super) fn exec(&mut self, pid: u64, tid: u64) -> anyhow::Result<()> {
        let process = self
            .processes
            .get_mut(&pid)
            .context("Missing process group for exec")?;
        process.execed = true;
        process.exit_signal = SIGCHLD;
        // Only the calling thread survives exec and it becomes the leader.
        if !process.pending.is_empty() {
            process.pending = std::mem::take(&mut process.pending)
                .into_iter()
                .filter_map(|((owner, number), info)| match owner {
                    0 => Some(((0, number), info)),
                    id if id == tid => Some(((pid, number), info)),
                    _ => None,
                })
                .collect();
        }
        Ok(())
    }

    pub(super) fn reap(&mut self, pid: u64) {
        self.processes.remove(&pid);
    }

    // The process group survives until wait, but the CPU slot is reusable
    // immediately on exit. Only live processes have a readable address space.
    pub(super) fn mark_exited(&mut self, pid: u64) -> anyhow::Result<()> {
        let process = self
            .processes
            .get_mut(&pid)
            .context("Missing exiting guest process")?;
        process.exited.set(true);
        process.pending.clear();
        Ok(())
    }

    pub(super) fn live_pids(&self) -> impl Iterator<Item = u64> + '_ {
        self.processes
            .iter()
            .filter_map(|(&pid, process)| (!process.exited.get()).then_some(pid))
    }

    pub(super) fn exit_state(&self, pid: u64) -> Option<Weak<Cell<bool>>> {
        self.processes.get(&pid).map(|p| Rc::downgrade(&p.exited))
    }

    pub(super) fn exit_signal(&self, pid: u64) -> Option<u8> {
        self.processes.get(&pid).map(|p| p.exit_signal)
    }

    pub(super) fn real_uid(&self, pid: u64) -> Option<u32> {
        self.processes.get(&pid).map(|p| p.real_uid)
    }

    pub(super) fn is_live(&self, pid: u64) -> bool {
        self.processes
            .get(&pid)
            .is_some_and(|process| !process.exited.get())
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
        let info = SignalInfo {
            number: signal,
            code: 0, // SI_USER
            sender_pid: caller as u32,
            sender_uid: uid,
            status: 0,
        };
        if target > 0 {
            let pid = target as u64;
            if !self.processes.contains_key(&pid) {
                return Err(ESRCH);
            }
            if signal != 0 {
                self.queue_process_signal(pid, info);
            }
            return Ok(());
        }
        let targets = self
            .processes
            .iter()
            .filter_map(|(&pid, process)| {
                let matches = match target {
                    -1 => pid != caller && pid != 1,
                    0 => process.group == caller_group,
                    target => process.group == u64::from(target.unsigned_abs()),
                };
                matches.then_some(pid)
            })
            .collect::<Vec<_>>();
        if targets.is_empty() {
            return Err(ESRCH);
        }
        if signal != 0 {
            for pid in targets {
                self.queue_process_signal(pid, info);
            }
        }
        Ok(())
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

    pub(super) fn update_signal_limits(&mut self, pid: u64, real_uid: u32, limit: u64) {
        if let Some(process) = self.processes.get_mut(&pid) {
            process.real_uid = real_uid;
            process.pending_limit = limit.min(MAX_QUEUED_SIGNALS);
        }
    }

    // Only real-time sends need to count queued entries. Count the receiving
    // user's pending signals across this guest, never across host processes.
    fn queue_full(&self, pid: u64) -> bool {
        let Some(target) = self.processes.get(&pid) else {
            return true;
        };
        let used: u64 = self
            .processes
            .values()
            .filter(|p| p.real_uid == target.real_uid)
            .flat_map(|p| p.pending.values())
            .map(|q| 1 + q.more.len() as u64)
            .sum();
        used >= target.pending_limit
    }

    pub(super) fn queue_process_signal(&mut self, pid: u64, info: SignalInfo) {
        // kill() can coalesce real-time signals when the queue is full.
        let repeat = info.number >= SIGRTMIN && !self.queue_full(pid);
        if let Some(process) = self.processes.get_mut(&pid)
            && !process.exited.get()
        {
            process.queue_for(0, info, repeat);
        }
    }

    pub(super) fn queue_thread_signal(
        &mut self,
        pid: u64,
        tid: u64,
        info: SignalInfo,
    ) -> Result<(), i32> {
        let repeat = info.number >= SIGRTMIN;
        if repeat && self.queue_full(pid) {
            return Err(EAGAIN);
        }
        self.processes
            .get_mut(&pid)
            .ok_or(ESRCH)?
            .queue_for(tid, info, repeat);
        Ok(())
    }

    pub(super) fn drop_thread_signals(&mut self, pid: u64, tid: u64) {
        if let Some(process) = self.processes.get_mut(&pid) {
            process.pending.retain(|&(owner, _), _| owner != tid);
        }
    }

    pub(super) fn discard_signals(&mut self, pid: u64, mask: u64) {
        if let Some(process) = self.processes.get_mut(&pid) {
            process
                .pending
                .retain(|&(_, number), _| signal_bit(number) & mask == 0);
        }
    }

    pub(super) fn take_signal(
        &mut self,
        pid: u64,
        stopped: bool,
        mut recipient: impl FnMut(u64, u8) -> Option<u64>,
    ) -> Option<(u64, SignalInfo)> {
        let process = self.processes.get_mut(&pid)?;
        if process.pending.is_empty() {
            return None;
        }
        let keys = process.pending.keys().copied();
        let (key, tid) = if let Some(key) = keys.clone().find(|&(_, number)| number == SIGKILL) {
            (key, pid)
        } else if stopped {
            (keys.clone().find(|&(_, number)| number == SIGCONT)?, pid)
        } else {
            // A thread-directed signal cannot be consumed by another thread,
            // even if that thread has the same signal unblocked.
            keys.clone()
                .filter(|&(owner, _)| owner != 0)
                .chain(keys.take_while(|&(owner, _)| owner == 0))
                .find_map(|key| recipient(key.0, key.1).map(|tid| (key, tid)))?
        };
        Some((tid, process.dequeue(key)?))
    }

    pub(super) fn signals(&self, pid: u64, tid: u64) -> PendingSignals<'_> {
        PendingSignals {
            process: self.processes.get(&pid),
            tid,
        }
    }

    pub(super) fn take_pending_signal(
        &mut self,
        pid: u64,
        tid: u64,
        mask: u64,
    ) -> Option<SignalInfo> {
        let key = self.signals(pid, tid).first(mask)?;
        self.processes.get_mut(&pid)?.dequeue(key)
    }
}
