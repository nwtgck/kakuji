use crate::diagnostic::{DiagnosticError, Required as _};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::{Rc, Weak};

use super::credentials::{Ids, TaskCredentials};
use super::initramfs::WorkingDirectory;
use super::timer::RealTimer;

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
pub(super) const SIGTRAP: u8 = 5;
pub(super) const SIGBUS: u8 = 7;
pub(super) const SIGKILL: u8 = 9;
pub(super) const SIGSEGV: u8 = 11;
pub(super) const SIGALRM: u8 = 14;
pub(super) const SIGCHLD: u8 = 17;
pub(super) const SIGCONT: u8 = 18;
pub(super) const SIGSTOP: u8 = 19;
pub(super) const SIGTSTP: u8 = 20;
pub(super) const SIGTTIN: u8 = 21;
pub(super) const SIGTTOU: u8 = 22;
const STOP_SIGNALS: u64 =
    signal_bit(SIGSTOP) | signal_bit(SIGTSTP) | signal_bit(SIGTTIN) | signal_bit(SIGTTOU);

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
    Sender {
        pid: u32,
        uid: u32,
    },
    Child {
        pid: u32,
        uid: u32,
        status: u32,
        user_ticks: u64,
        system_ticks: u64,
    },
    Timer {
        id: u32,
        overrun: u32,
        value: u64,
    },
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

// Keep only the fields still observable through procfs and prlimit after
// the exiting task releases its CPU slot, address space and descriptors.
#[derive(Default)]
pub(super) struct Zombie {
    pub(super) limits: Box<[u8]>,
    pub(super) name: [u8; 16],
    pub(super) dump_restricted: bool,
    pub(super) no_new_privileges: bool,
    pub(super) started: u64,
    pub(super) ticks: [u64; 4],
}

struct ProcessGroup {
    user: Ids,
    group_ids: Ids,
    cwd: Weak<WorkingDirectory>,
    program: Weak<super::GuestProgram>,
    dump_restricted: bool,
    // Only non-leaders need an entry. The leader remains visible through wait.
    threads: BTreeSet<u64>,
    pending_limit: u64,
    zombie: Option<Zombie>,
    timers: PosixTimers,
    group: u64,
    session: u64,
    // A process may detach from the terminal without leaving its session.
    controlling_pty: Weak<super::pty::Pty>,
    parent: u64,
    execed: bool,
    exit_signal: u8,
    state: Rc<Cell<JobState>>,
    // TID zero denotes a process-directed signal. A single number may be
    // pending independently for the process and for each of its threads.
    pending: BTreeMap<(u64, u8), PendingSignal>,
    signal_notifications: SignalNotifications,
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
        self.signal_notifications.wake();
    }

    fn discard(&mut self, mask: u64, ignored: bool) {
        self.pending
            .retain(|&(_, number), _| signal_bit(number) & mask == 0);
        self.timers.discard(mask, ignored);
    }

    fn dequeue(&mut self, key: (u64, u8), alarm: &mut RealTimer) -> Option<SignalInfo> {
        let pending = self.pending.get_mut(&key)?;
        if key == (0, SIGALRM) {
            alarm.on_dequeue();
        }
        if let Some(next) = pending.more.pop_front() {
            return Some(std::mem::replace(&mut pending.first, next));
        }
        Some(self.pending.remove(&key)?.first)
    }
}

// An epoll registration retains its original signalfd wait queue across
// fork. Only the notification counter needs to outlive the process.
#[derive(Clone, Default)]
pub(super) struct SignalNotifications(Rc<Cell<u64>>);

impl SignalNotifications {
    pub(super) fn wake(&self) {
        self.0.set(self.0.get().wrapping_add(1));
    }

    pub(super) fn revision(&self) -> u64 {
        self.0.get()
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

    pub(super) fn notifications(self) -> SignalNotifications {
        self.process
            .map(|process| process.signal_notifications.clone())
            .unwrap_or_default()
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
                cwd: Weak::new(),
                program: Weak::new(),
                dump_restricted: true,
                threads: BTreeSet::new(),
                pending_limit: MAX_QUEUED_SIGNALS,
                zombie: None,
                group: pid,
                session: pid,
                controlling_pty: Weak::new(),
                parent: 0,
                execed: true,
                exit_signal: SIGCHLD,
                state: Rc::default(),
                pending: BTreeMap::new(),
                signal_notifications: SignalNotifications::default(),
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

    pub(super) fn fork(
        &mut self,
        parent: u64,
        child: u64,
        exit_signal: u8,
    ) -> Result<(), DiagnosticError> {
        let process = self
            .processes
            .get(&parent)
            .or_invariant("Missing parent process group")?;
        let process = ProcessGroup {
            user: process.user,
            group_ids: process.group_ids,
            cwd: process.cwd.clone(),
            program: process.program.clone(),
            dump_restricted: process.dump_restricted,
            threads: BTreeSet::new(),
            pending_limit: process.pending_limit,
            zombie: None,
            group: process.group,
            session: process.session,
            controlling_pty: process.controlling_pty.clone(),
            parent,
            execed: false,
            exit_signal,
            state: Rc::default(),
            pending: BTreeMap::new(),
            signal_notifications: SignalNotifications::default(),
            timers: PosixTimers::default(),
        };
        let std::collections::btree_map::Entry::Vacant(slot) = self.processes.entry(child) else {
            return Err(DiagnosticError::new(
                "Duplicate PID in process groups".into(),
            ));
        };
        slot.insert(process);
        Ok(())
    }

    pub(super) fn exec(&mut self, pid: u64, tid: u64) -> Result<(), DiagnosticError> {
        let process = self
            .processes
            .get_mut(&pid)
            .or_invariant("Missing process group for exec")?;
        process.clear_timers();
        process.threads.clear();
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
        Some(&mut self.processes.get_mut(&pid)?.zombie.as_mut()?.limits)
    }

    pub(super) fn zombie(&self, pid: u64) -> Option<&Zombie> {
        self.processes.get(&pid)?.zombie.as_ref()
    }

    pub(super) fn mark_exited(
        &mut self,
        pid: u64,
        status: ExitStatus,
        zombie: Zombie,
    ) -> Result<(), DiagnosticError> {
        let process = self
            .processes
            .get_mut(&pid)
            .or_invariant("Missing exiting guest process")?;
        process.timers = PosixTimers::default();
        process.state.set(JobState::Zombie(status.wait_status()));
        process.threads.clear();
        process.zombie = Some(zombie);
        process.pending.clear();
        // signalfd_cleanup wakes remaining epoll waiters as the queue goes away.
        process.signal_notifications.wake();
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

    pub(super) fn visible_pids(&self) -> impl Iterator<Item = u64> + '_ {
        self.processes.keys().copied()
    }

    pub(super) fn exit_state(&self, pid: u64) -> Option<Rc<Cell<JobState>>> {
        self.processes.get(&pid).map(|p| p.state.clone())
    }

    pub(super) fn ids(&self, pid: u64) -> Option<(Ids, Ids)> {
        self.processes.get(&pid).map(|p| (p.user, p.group_ids))
    }

    // Follow renames without pinning a directory or an executable once
    // the process exits. Fork initially shares both targets.
    pub(super) fn publish_proc_links(
        &mut self,
        pid: u64,
        cwd: &Rc<WorkingDirectory>,
        program: &Rc<super::GuestProgram>,
        dump_restricted: bool,
    ) {
        if let Some(process) = self.processes.get_mut(&pid) {
            process.cwd = Rc::downgrade(cwd);
            process.program = Rc::downgrade(program);
            process.dump_restricted = dump_restricted;
        }
    }

    pub(super) fn peer_directory(
        &self,
        pid: u64,
        caller: &TaskCredentials,
    ) -> Result<Rc<WorkingDirectory>, i32> {
        self.readable_peer(pid, caller)?.cwd.upgrade().ok_or(2)
    }

    pub(super) fn peer_program(
        &self,
        pid: u64,
        caller: &TaskCredentials,
    ) -> Result<Rc<super::GuestProgram>, i32> {
        self.readable_peer(pid, caller)?.program.upgrade().ok_or(2)
    }

    pub(super) fn check_peer(&self, pid: u64, caller: &TaskCredentials) -> Result<(), i32> {
        self.readable_peer(pid, caller).map(|_| ())
    }

    fn readable_peer(&self, pid: u64, caller: &TaskCredentials) -> Result<&ProcessGroup, i32> {
        let process = self.processes.get(&pid).ok_or(2)?;
        if process.zombie.is_some() {
            return Err(2);
        }
        // PTRACE_MODE_READ_FSCREDS. Guest capability sets are empty.
        let (uid, gid) = caller.effective();
        if process.dump_restricted
            || process.user != Ids::all(uid)
            || process.group_ids != Ids::all(gid)
        {
            return Err(EACCES);
        }
        Ok(process)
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

    pub(super) fn group_is_orphaned(&self, pid: u64) -> Result<bool, DiagnosticError> {
        let group = self
            .processes
            .get(&pid)
            .or_invariant("Missing guest signal recipient")?
            .group;
        Ok(self.orphaned(group))
    }

    pub(super) fn orphaned(&self, group: u64) -> bool {
        // A parent in another group of the same session can continue a
        // stopped job. The guest init and dead members do not count.
        !self.processes.values().any(|member| {
            member.group == group
                && member.parent != 1
                && matches!(member.state.get(), JobState::Running)
                && self
                    .processes
                    .get(&member.parent)
                    .is_some_and(|parent| parent.group != group && parent.session == member.session)
        })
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
        process.controlling_pty = Weak::new();
        Ok(pid)
    }

    pub(super) fn attach_pty(&mut self, pid: u64, pty: &Rc<super::pty::Pty>) -> Result<(), i32> {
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
        let leader = self.processes.get_mut(&pid).ok_or(ESRCH)?;
        leader.controlling_pty = Rc::downgrade(pty);
        pty.control.set(Some(super::pty::Control {
            session,
            group: leader.group,
        }));
        Ok(())
    }

    pub(super) fn detach_pty(&mut self, pid: u64, pty: &super::pty::Pty) -> Result<(), i32> {
        let control = self.pty_control(pid, pty).ok_or(ENOTTY)?;
        if control.session == pid {
            // A session leader disassociates the entire session.
            pty.control.set(None);
            for member in self.processes.values_mut().filter(|p| p.session == pid) {
                member.controlling_pty = Weak::new();
            }
            self.signal_group(control.group, 1); // SIGHUP
            self.signal_group(control.group, SIGCONT);
        } else {
            self.processes.get_mut(&pid).ok_or(ESRCH)?.controlling_pty = Weak::new();
        }
        Ok(())
    }

    fn pty_control(&self, pid: u64, pty: &super::pty::Pty) -> Option<super::pty::Control> {
        let attached = self.controlling_pty(pid)?;
        if !std::ptr::eq(&*attached, pty) {
            return None;
        }
        pty.control.get()
    }

    pub(super) fn background_group(&self, pid: u64, pty: &super::pty::Pty) -> Option<u64> {
        let foreground = self.pty_control(pid, pty)?.group;
        let group = self.processes.get(&pid)?.group;
        (group != foreground).then_some(group)
    }

    pub(super) fn set_pty_group(
        &self,
        pid: u64,
        pty: &super::pty::Pty,
        group: u64,
    ) -> Result<(), i32> {
        let mut control = self.pty_control(pid, pty).ok_or(ENOTTY)?;
        let member = self
            .processes
            .values()
            .find(|member| member.group == group)
            .ok_or(ESRCH)?;
        if member.session != control.session {
            return Err(EPERM);
        }
        control.group = group;
        pty.control.set(Some(control));
        Ok(())
    }

    pub(super) fn controlling_pty(&self, pid: u64) -> Option<Rc<super::pty::Pty>> {
        let process = self.processes.get(&pid)?;
        let pty = process.controlling_pty.upgrade()?;
        (pty.control.get()?.session == process.session).then_some(pty)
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
                    origin: SignalOrigin::Sender { pid: 0, uid: 0 },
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
                origin: SignalOrigin::Sender { pid: 0, uid: 0 },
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
                        .filter(|info| match info.origin {
                            SignalOrigin::Sender { .. } | SignalOrigin::Child { .. } => true,
                            SignalOrigin::Timer { .. } => false,
                        })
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

    pub(super) fn thread_group(&self, tid: u64) -> Option<u64> {
        if self.processes.contains_key(&tid) {
            return Some(tid);
        }
        self.processes
            .iter()
            .find_map(|(&pid, process)| process.threads.contains(&tid).then_some(pid))
    }

    pub(super) fn thread_ids(&self, pid: u64) -> impl Iterator<Item = u64> + '_ {
        self.processes
            .get(&pid)
            .into_iter()
            .flat_map(move |process| std::iter::once(pid).chain(process.threads.iter().copied()))
    }

    pub(super) fn start_thread(&mut self, pid: u64, tid: u64) {
        if let Some(process) = self.processes.get_mut(&pid) {
            process.threads.insert(tid);
        }
    }

    pub(super) fn exit_thread(&mut self, pid: u64, tid: u64) {
        if let Some(process) = self.processes.get_mut(&pid) {
            process.threads.remove(&tid);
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
        alarm: &mut RealTimer,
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
            // Resume the group even if SIGCONT is blocked. Keep the original
            // signal queued for normal delivery after the state transition.
            let key = keys.clone().find(|&(_, number)| number == SIGCONT)?;
            return Some((pid, process.pending[&key].first));
        } else {
            // A thread-directed signal cannot be consumed by another thread,
            // even if that thread has the same signal unblocked.
            keys.clone()
                .filter(|&(owner, _)| owner != 0)
                .chain(keys.take_while(|&(owner, _)| owner == 0))
                .find_map(|key| recipient(key.0, key.1).map(|tid| (key, tid)))?
        };
        Some((tid, process.dequeue(key, alarm)?))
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
        alarm: &mut RealTimer,
    ) -> Option<SignalInfo> {
        let key = self.signals(pid, tid).first(mask)?;
        let mut info = self.processes.get_mut(&pid)?.dequeue(key, alarm)?;
        self.finish_timer_signal(pid, &mut info, false);
        Some(info)
    }
}

#[test]
fn a_duplicate_child_keeps_the_original_job_and_its_observers() -> anyhow::Result<()> {
    let mut jobs = JobControl::default();
    jobs.start(1, &TaskCredentials::default(), false);
    jobs.fork(1, 2, SIGCHLD)?;
    let original = jobs.exit_state(2).unwrap();
    assert!(jobs.fork(1, 2, 0).is_err());
    assert!(Rc::ptr_eq(&original, &jobs.exit_state(2).unwrap()));
    assert_eq!(jobs.exit_signal(2), Some(SIGCHLD));
    jobs.fork(1, 3, SIGCHLD)?;
    assert_eq!(jobs.parent(3), 1);
    Ok(())
}
