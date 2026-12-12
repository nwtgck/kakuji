use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;

use super::credentials::{Ids, TaskCredentials};

use anyhow::{Context as _, ensure};

#[path = "posix_timers.rs"]
mod posix_timers;
pub(super) use posix_timers::Notification;
use posix_timers::PosixTimers;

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
    pub(super) origin: SignalOrigin,
}

#[derive(Clone, Copy)]
pub(super) enum SignalOrigin {
    Sender { pid: u32, uid: u32, status: u32 },
    Timer { id: u32, overrun: u32, value: u64 },
}

// Linux reserves the first 31 signal numbers for standard signals. libc
// may reserve some additional real-time signals for its own thread runtime.
const SIGRTMIN: u8 = 32;
pub(super) const MAX_QUEUED_SIGNALS: u64 = 1024;

struct PendingSignal {
    first: SignalInfo,
    more: VecDeque<SignalInfo>,
}

// Descriptors may outlive the zombie. Retain only the exit status once
// the scheduler has discarded the rest of the process.
#[derive(Clone, Copy, Default)]
pub(super) enum JobState {
    #[default]
    Running,
    Zombie(u32),
    Reaped(Option<u32>),
}

impl JobState {
    pub(super) fn status(self) -> Option<u32> {
        match self {
            Self::Running => None,
            Self::Zombie(status) => Some(status),
            Self::Reaped(status) => status,
        }
    }
}

struct ProcessGroup {
    user: Ids,
    group_ids: Ids,
    pending_limit: u64,
    // A zombie retains its limits until wait, even after its slot is reused.
    zombie_limits: Option<Box<[u8]>>,
    timers: PosixTimers,
    group: u64,
    session: u64,
    parent: u64,
    execed: bool,
    exit_signal: u8,
    state: Rc<Cell<JobState>>,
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
            self.discard(STOP_SIGNALS, false);
        } else if signal_bit(signal.number) & STOP_SIGNALS != 0 {
            self.discard(signal_bit(SIGCONT), false);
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

    fn discard(&mut self, mask: u64, ignored: bool) {
        self.pending
            .retain(|&(_, number), _| signal_bit(number) & mask == 0);
        self.timers.discard(mask, ignored);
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
    pub(super) ptys: super::pty::Terminals,
}

impl JobControl {
    pub(super) fn start(&mut self, pid: u64, credentials: &TaskCredentials, tty: bool) {
        self.processes.insert(
            pid,
            ProcessGroup {
                user: credentials.user,
                group_ids: credentials.group,
                pending_limit: MAX_QUEUED_SIGNALS,
                zombie_limits: None,
                group: pid,
                session: pid,
                parent: 0,
                execed: true,
                exit_signal: SIGCHLD,
                state: Rc::default(),
                pending: BTreeMap::new(),
                signal_revision: 0,
                timers: PosixTimers::default(),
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
            user: process.user,
            group_ids: process.group_ids,
            pending_limit: process.pending_limit,
            zombie_limits: None,
            group: process.group,
            session: process.session,
            parent,
            execed: false,
            exit_signal,
            state: Rc::default(),
            pending: BTreeMap::new(),
            signal_revision: 0,
            timers: PosixTimers::default(),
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
        process.clear_timers();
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
        if let Some(process) = self.processes.remove(&pid) {
            process
                .state
                .set(JobState::Reaped(process.state.get().status()));
        }
    }

    // The process group survives until wait, but the CPU slot is reusable
    // immediately on exit. Only live processes have a readable address space.
    pub(super) fn zombie_limits(&mut self, pid: u64) -> Option<&mut [u8]> {
        self.processes.get_mut(&pid)?.zombie_limits.as_deref_mut()
    }

    pub(super) fn mark_exited(
        &mut self,
        pid: u64,
        status: ExitStatus,
        limits: &[u8],
    ) -> anyhow::Result<()> {
        let process = self
            .processes
            .get_mut(&pid)
            .context("Missing exiting guest process")?;
        process.timers = PosixTimers::default();
        process.state.set(JobState::Zombie(status.wait_status()));
        process.zombie_limits = Some(limits.into());
        process.pending.clear();
        // Losing the session leader releases the controlling terminal even
        // while another process still holds a descriptor to its slave.
        if process.session == pid
            && let Some(pair) = self.ptys.controlling(pid)
            && let Some(control) = pair.control.take()
        {
            self.signal_group(control.group, 1); // SIGHUP
        }
        Ok(())
    }

    pub(super) fn live_pids(&self) -> impl Iterator<Item = u64> + '_ {
        self.processes.iter().filter_map(|(&pid, process)| {
            matches!(process.state.get(), JobState::Running).then_some(pid)
        })
    }

    pub(super) fn exit_state(&self, pid: u64) -> Option<Rc<Cell<JobState>>> {
        self.processes.get(&pid).map(|p| p.state.clone())
    }

    pub(super) fn ids(&self, pid: u64) -> Option<(Ids, Ids)> {
        self.processes.get(&pid).map(|p| (p.user, p.group_ids))
    }

    pub(super) fn exit_signal(&self, pid: u64) -> Option<u8> {
        self.processes.get(&pid).map(|p| p.exit_signal)
    }

    pub(super) fn real_uid(&self, pid: u64) -> Option<u32> {
        self.processes.get(&pid).map(|p| p.user.real)
    }

    pub(super) fn is_live(&self, pid: u64) -> bool {
        self.processes
            .get(&pid)
            .is_some_and(|process| matches!(process.state.get(), JobState::Running))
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

    pub(super) fn attach_pty(&self, pid: u64, pty: &super::pty::Pty) -> Result<(), i32> {
        let session = self.session(pid)?;
        if pid != session || self.foreground(pid).is_ok() {
            return Err(EPERM);
        }
        if let Some(current) = pty.control.get() {
            return if current.session == session {
                Ok(())
            } else {
                Err(EPERM)
            };
        }
        if self.ptys.controlling(session).is_some() {
            return Err(EPERM);
        }
        pty.control.set(Some(super::pty::Control {
            session,
            group: self.group(pid)?,
        }));
        Ok(())
    }

    pub(super) fn set_pty_group(
        &self,
        pid: u64,
        pty: &super::pty::Pty,
        group: u64,
    ) -> Result<(), i32> {
        let session = self.session(pid)?;
        let mut control = pty
            .control
            .get()
            .filter(|c| c.session == session)
            .ok_or(ENOTTY)?;
        let member = self
            .processes
            .values()
            .find(|member| member.group == group)
            .ok_or(ESRCH)?;
        if member.session != session {
            return Err(EPERM);
        }
        control.group = group;
        pty.control.set(Some(control));
        Ok(())
    }

    pub(super) fn controlling_pty(&self, pid: u64) -> Option<Rc<super::pty::Pty>> {
        self.ptys.controlling(self.session(pid).ok()?)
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
            origin: SignalOrigin::Sender {
                pid: caller as u32,
                uid,
                status: 0,
            },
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

    pub(super) fn signal_io(&mut self, owner: i32, user: Ids) {
        let id = u64::from(owner.unsigned_abs());
        for (&pid, process) in &mut self.processes {
            let selected = if owner < 0 {
                process.group == id
            } else {
                pid == id
            };
            let recipients = [process.user.real, process.user.saved];
            if selected
                && matches!(process.state.get(), JobState::Running)
                && (user.effective == 0
                    || recipients.contains(&user.real)
                    || recipients.contains(&user.effective))
            {
                process.queue(SignalInfo {
                    number: 29, // SIGIO
                    code: 128,  // SI_KERNEL
                    origin: SignalOrigin::Sender {
                        pid: 0,
                        uid: 0,
                        status: 0,
                    },
                });
            }
        }
    }

    pub(super) fn signal_foreground(&mut self, signal: u8) {
        if let Some(terminal) = &self.terminal {
            self.signal_group(terminal.foreground, signal);
        }
    }

    pub(super) fn signal_group(&mut self, group: u64, signal: u8) {
        for process in self.processes.values_mut().filter(|p| p.group == group) {
            process.queue(SignalInfo {
                number: signal,
                code: 128, // SI_KERNEL
                origin: SignalOrigin::Sender {
                    pid: 0,
                    uid: 0,
                    status: 0,
                },
            });
        }
    }

    pub(super) fn update_signal_limits(
        &mut self,
        pid: u64,
        credentials: &TaskCredentials,
        limit: u64,
    ) {
        if let Some(process) = self.processes.get_mut(&pid) {
            process.user = credentials.user;
            process.group_ids = credentials.group;
            self.set_pending_limit(pid, limit);
        }
    }

    pub(super) fn set_pending_limit(&mut self, pid: u64, limit: u64) {
        if let Some(process) = self.processes.get_mut(&pid) {
            process.pending_limit = limit.min(MAX_QUEUED_SIGNALS);
        }
    }

    // Linux reserves a pending signal per POSIX timer at creation. Its
    // notification does not consume an extra slot when actually queued.
    fn queue_full(&self, pid: u64) -> bool {
        let Some(target) = self.processes.get(&pid) else {
            return true;
        };
        let used: u64 = self
            .processes
            .values()
            .filter(|p| p.user.real == target.user.real)
            .map(|p| {
                let pending = p
                    .pending
                    .values()
                    .flat_map(|q| std::iter::once(&q.first).chain(&q.more));
                p.timers.len()
                    + pending
                        .filter(|info| matches!(info.origin, SignalOrigin::Sender { .. }))
                        .count() as u64
            })
            .sum();
        used >= target.pending_limit
    }

    pub(super) fn queue_process_signal(&mut self, pid: u64, info: SignalInfo) {
        // kill() can coalesce real-time signals when the queue is full.
        let repeat = info.number >= SIGRTMIN && !self.queue_full(pid);
        if let Some(process) = self.processes.get_mut(&pid)
            && matches!(process.state.get(), JobState::Running)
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
            process.timers.drop_thread(tid);
        }
    }

    pub(super) fn discard_signals(&mut self, pid: u64, mask: u64) {
        if let Some(process) = self.processes.get_mut(&pid) {
            process.discard(mask, true);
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
        let mut info = self.processes.get_mut(&pid)?.dequeue(key)?;
        self.finish_timer_signal(pid, &mut info, false);
        Some(info)
    }
}
