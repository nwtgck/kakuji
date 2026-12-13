use crate::diagnostic::{DiagnosticError, Required as _};
use crate::guest::memory::KernelMemoryError;
use crate::image::FileData;
use crate::kernel::KernelResult;
use crate::kernel::{GUEST_CPU_ID, address_space::PAGE, job_control::Zombie};

use super::super::{limit, mmap, read_u64, translated};
use super::{SyscallContext, TaskFile, TaskView, ThreadInfo, ThreadState};

// The translated ELF loader sets these mm_struct fields at exec. Fork
// preserves the layout even when the child's kernel memory is rebuilt.
#[derive(Clone, Copy)]
pub(in crate::kernel::run) struct ExecLayout {
    start_code: u64,
    end_code: u64,
    start_data: u64,
    end_data: u64,
    pub(super) start_brk: u64,
    pub(super) start_stack: u64,
    arg_start: u64,
    arg_end: u64,
    env_start: u64,
    env_end: u64,
}

impl ExecLayout {
    pub(in super::super) fn read(memory: &[u8], mm: u64) -> Result<Self, KernelMemoryError> {
        let field = |offset: usize| read_u64(memory, mm + offset as u64);
        Ok(Self {
            start_code: field(translated::ANON_12_FIELD_28)?,
            end_code: field(translated::ANON_12_FIELD_29)?,
            start_data: field(translated::ANON_12_FIELD_30)?,
            end_data: field(translated::ANON_12_FIELD_31)?,
            start_brk: field(translated::ANON_12_FIELD_32)?,
            start_stack: field(translated::ANON_12_FIELD_34)?,
            arg_start: field(translated::ANON_12_FIELD_35)?,
            arg_end: field(translated::ANON_12_FIELD_36)?,
            env_start: field(translated::ANON_12_FIELD_37)?,
            env_end: field(translated::ANON_12_FIELD_38)?,
        })
    }
}

impl ThreadInfo {
    // Linux exposes raw bytes, which may end in a partial UTF-8 character.
    pub(super) fn comm(&self) -> &[u8] {
        self.controls
            .name
            .split(|&b| b == 0)
            .next()
            .unwrap_or_default()
    }
}

impl ThreadState {
    pub(super) fn code(self) -> u8 {
        self.description().as_bytes()[0]
    }

    fn description(self) -> &'static str {
        match self {
            Self::Running => "R (running)",
            Self::Sleeping | Self::Futex => "S (sleeping)",
            Self::Stopped => "T (stopped)",
            Self::Zombie => "Z (zombie)",
        }
    }
}

enum StatusTask<'a> {
    Live(&'a ThreadInfo),
    Exited(u64, &'a Zombie),
}

impl SyscallContext<'_, '_> {
    pub(in crate::kernel::run) fn zombie_snapshot(&self, memory: &[u8]) -> KernelResult<Zombie> {
        let controls = self
            .threads
            .info(self.task.pid)
            .or_invariant("Missing exiting guest leader")?
            .controls;
        let system = self.threads.process_system_time;
        let user = self.threads.process_user_time;
        let ticks = [
            user,
            system,
            self.reaped_usage.user_time,
            self.reaped_usage.system_time,
        ]
        .map(|d| (d.as_millis() / 10) as u64);
        Ok(Zombie {
            name: controls.name,
            dump_restricted: self.task.user.dump_restricted,
            started: (controls.started.as_millis() / 10) as u64,
            no_new_privileges: controls.no_new_privileges,
            ticks,
            limits: Box::new(self.saved_limits(memory)?),
        })
    }

    pub(super) fn zombie_data(
        &self,
        pid: u64,
        zombie: &Zombie,
        kind: TaskFile,
    ) -> KernelResult<FileData<'static>> {
        let name = zombie.name.split(|&b| b == 0).next().unwrap_or_default();
        let bytes = match kind {
            TaskFile::Cmdline => Vec::new(),
            TaskFile::Limits => limits(&zombie.limits)?,
            TaskFile::Wchan => b"0".to_vec(),
            TaskFile::Comm => [name, b"\n"].concat(),
            TaskFile::Status => self.proc_status(name, StatusTask::Exited(pid, zombie))?,
            TaskFile::Statm => b"0 0 0 0 0 0 0\n".to_vec(),
            TaskFile::Stat => {
                let mut fields = [0i128; 53];
                for (field, ticks) in fields[14..=17].iter_mut().zip(zombie.ticks) {
                    *field = ticks.into();
                }
                fields[20] = 1;
                fields[22] = zombie.started.into();
                fields[25] = read_u64(&zombie.limits, (5 * mmap::RLIMIT_SIZE) as u64)?.into();
                let jobs = self.task.rootfs.jobs.borrow();
                if jobs.parent(pid) == self.task.pid {
                    fields[52] = jobs
                        .exit_state(pid)
                        .and_then(|s| s.get().status())
                        .unwrap_or_default()
                        .into();
                }
                self.stat_line(pid, pid, name, ThreadState::Zombie, fields)?
            }
        };
        Ok(FileData::generated(bytes))
    }

    pub(super) fn task_data(
        &mut self,
        memory: &[u8],
        thread: &ThreadInfo,
        kind: TaskFile,
        view: TaskView,
    ) -> KernelResult<FileData<'static>> {
        let name = thread.comm();
        let bytes = match kind {
            TaskFile::Cmdline => self.proc_cmdline()?,
            TaskFile::Limits => limits(&self.saved_limits(memory)?)?,
            // Report only known guest wait locations. No host stack is read.
            TaskFile::Wchan => match thread.state {
                ThreadState::Futex => b"futex_wait".to_vec(),
                _ => b"0".to_vec(),
            },
            TaskFile::Comm => [name, b"\n"].concat(),
            TaskFile::Status => self.proc_status(name, StatusTask::Live(thread))?,
            TaskFile::Statm => self.proc_statm().into_bytes(),
            TaskFile::Stat => self.proc_stat(memory, thread, view, name)?,
        };
        Ok(FileData::generated(bytes))
    }

    // Snapshot the live argument bytes, including embedded NULs.
    fn proc_cmdline(&mut self) -> KernelResult<Vec<u8>> {
        let start = self.layout.arg_start;
        let end = self.layout.arg_end;
        let size = end.saturating_sub(start);
        if size == 0 || size > crate::kernel::USER_STACK_BYTES {
            return Ok(Vec::new());
        }
        let Some(args) = self.cpu.user_read(&self.task.user, start, size as usize)? else {
            return Ok(Vec::new());
        };
        if args.last() == Some(&0) {
            return Ok(args);
        }
        // Linux recognizes setproctitle when the last argument's NUL was
        // overwritten. Only then may the title extend into the contiguous
        // guest environment. Include the first NUL and stop at one page.
        let limit = if self.layout.env_start == end && self.layout.env_end >= end {
            self.layout.env_end - start
        } else {
            size
        }
        .min(PAGE as u64) as usize;
        let Some(mut title) = self.cpu.user_string_prefix(&self.task.user, start, limit)? else {
            return Ok(Vec::new());
        };
        if title.len() < limit {
            title.push(0);
        }
        Ok(title)
    }

    fn proc_statm(&self) -> String {
        let vm = &self.task.user;
        let pages = vm.page_counts();
        let rss = self.cpu.resident_pages();
        let shared = self.cpu.shareable_pages(vm);
        let text = self
            .layout
            .end_code
            .div_ceil(PAGE as u64)
            .saturating_sub(self.layout.start_code / PAGE as u64);
        let data = pages.data + pages.stack;
        format!("{} {rss} {shared} {text} 0 {data} 0\n", pages.total)
    }

    fn proc_stat(
        &self,
        memory: &[u8],
        thread: &ThreadInfo,
        view: TaskView,
        name: &[u8],
    ) -> KernelResult<Vec<u8>> {
        let pid = self.task.pid;
        let (user, system) = match view {
            TaskView::Thread | TaskView::PeerThread => (thread.user_time, thread.system_time),
            TaskView::Process | TaskView::Peer => (
                self.threads.process_user_time,
                self.threads.process_system_time,
            ),
        };
        let signal = read_u64(
            memory,
            self.task.current_task + mmap::TASK_STRUCT_FIELD_93 as u64,
        )?;
        let rss_limit = signal + (mmap::SIGNAL_STRUCT_FIELD_54 + 5 * mmap::RLIMIT_SIZE) as u64;
        // Use the one-based field numbers from Linux do_task_stat. Counters
        // that the guest does not track stay zero. USER_HZ is 100 on arm64.
        let mut fields = [0i128; 53];
        fields[14] = user.as_millis() as i128 / 10;
        fields[15] = system.as_millis() as i128 / 10;
        fields[16] = self.reaped_usage.user_time.as_millis() as i128 / 10;
        fields[17] = self.reaped_usage.system_time.as_millis() as i128 / 10;
        fields[20] = self.threads.count() as i128;
        fields[22] = thread.controls.started.as_millis() as i128 / 10;
        fields[23] = i128::from(self.task.user.page_counts().total) * PAGE as i128;
        fields[24] = self.cpu.resident_pages() as i128;
        fields[25] = read_u64(memory, rss_limit)?.into();
        if matches!(view, TaskView::Peer | TaskView::PeerThread) {
            // Use Linux's restricted view until guest ptrace access checks exist.
            fields[26] = 1;
            fields[27] = 1;
        } else {
            fields[26] = self.layout.start_code.into();
            fields[27] = self.layout.end_code.into();
            fields[28] = self.layout.start_stack.into();
            fields[45] = self.layout.start_data.into();
            fields[46] = self.layout.end_data.into();
            fields[47] = self.layout.start_brk.into();
            fields[48] = self.layout.arg_start.into();
            fields[49] = self.layout.arg_end.into();
            fields[50] = self.layout.env_start.into();
            fields[51] = self.layout.env_end.into();
        }
        self.stat_line(pid, thread.tid, name, thread.state, fields)
    }

    fn stat_line(
        &self,
        pid: u64,
        tid: u64,
        name: &[u8],
        state: ThreadState,
        mut fields: [i128; 53],
    ) -> KernelResult<Vec<u8>> {
        use std::io::Write as _;
        let mut bytes = format!("{tid} (").into_bytes();
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(b") ");
        bytes.push(state.description().as_bytes()[0]);
        let jobs = self.task.rootfs.jobs.borrow();
        fields[4] = jobs.parent(pid).into();
        fields[5] = jobs.group(pid).unwrap_or_default().into();
        fields[6] = jobs.session(pid).unwrap_or_default().into();
        fields[8] = -1;
        if let Some(pty) = jobs.controlling_pty(pid)
            && let Some(control) = pty.control.get()
        {
            fields[7] = ((136 << 8) | pty.id).into();
            fields[8] = control.group.into();
        } else if let Ok(group) = jobs.foreground(pid) {
            fields[7] = 5 << 8; // /dev/tty in the userspace dev_t format
            fields[8] = group.into();
        }
        fields[18] = 20; // SCHED_OTHER, nice 0
        fields[38] = if tid == pid {
            jobs.exit_signal(pid).unwrap_or_default().into()
        } else {
            -1
        };
        fields[39] = GUEST_CPU_ID as i128;
        for value in &fields[4..] {
            write!(bytes, " {value}").map_err(crate::kernel::KernelError::Io)?;
        }
        bytes.push(b'\n');
        Ok(bytes)
    }

    fn proc_status(&self, name: &[u8], task: StatusTask<'_>) -> Result<Vec<u8>, DiagnosticError> {
        let jobs = self.task.rootfs.jobs.borrow();
        let (pid, tid, state, privileges, user, group, threads) = match task {
            StatusTask::Live(thread) => (
                self.task.pid,
                thread.tid,
                thread.state,
                thread.controls.no_new_privileges,
                self.task.credentials.user,
                self.task.credentials.group,
                self.threads.count(),
            ),
            StatusTask::Exited(pid, zombie) => {
                let (user, group) = jobs
                    .ids(pid)
                    .or_invariant("Missing exited task credentials")?;
                (
                    pid,
                    pid,
                    ThreadState::Zombie,
                    zombie.no_new_privileges,
                    user,
                    group,
                    1,
                )
            }
        };
        let parent = jobs.parent(pid);
        let state = state.description();
        let no_new_privs = u8::from(privileges);
        let mut bytes = b"Name:\t".to_vec();
        for &byte in name {
            match byte {
                b'\n' => bytes.extend_from_slice(b"\\n"),
                b'\\' => bytes.extend_from_slice(b"\\\\"),
                _ => bytes.push(byte),
            }
        }
        bytes.extend_from_slice(
            format!(
                "\nState:\t{state}\nTgid:\t{pid}\nPid:\t{tid}\nPPid:\t{parent}\n\
             Uid:\t{}\t{}\t{}\t{}\nGid:\t{}\t{}\t{}\t{}\n",
                user.real,
                user.effective,
                user.saved,
                user.effective,
                group.real,
                group.effective,
                group.saved,
                group.effective,
            )
            .as_bytes(),
        );
        // Exited processes have no mm, even if their former execution slot
        // has already been assigned to a different guest task.
        if matches!(task, StatusTask::Live(_)) {
            let pages = self.task.user.page_counts();
            let kb = PAGE as u64 / 1024;
            bytes.extend_from_slice(
                format!(
                    "VmSize:\t{:8} kB\nVmLck:\t{:8} kB\nVmHWM:\t{:8} kB\nVmRSS:\t{:8} kB\n\
                 VmData:\t{:8} kB\nVmStk:\t{:8} kB\n",
                    pages.total * kb,
                    pages.locked * kb,
                    self.cpu.peak_resident_pages as u64 * kb,
                    self.cpu.resident_pages() as u64 * kb,
                    pages.data * kb,
                    pages.stack * kb,
                )
                .as_bytes(),
            );
        }
        bytes.extend_from_slice(format!(
            "Threads:\t{threads}\nNoNewPrivs:\t{no_new_privs}\nCpus_allowed:\t1\nCpus_allowed_list:\t{GUEST_CPU_ID}\n"
        ).as_bytes());
        Ok(bytes)
    }
}

// Linux fs/proc/base.c prints these rows in the order of signal_struct.rlim.
// Use the same translated fields as prlimit64, including RLIM_INFINITY.
fn limits(data: &[u8]) -> Result<Vec<u8>, KernelMemoryError> {
    const ROWS: [(&str, &str); 16] = [
        ("Max cpu time", "seconds"),
        ("Max file size", "bytes"),
        ("Max data size", "bytes"),
        ("Max stack size", "bytes"),
        ("Max core file size", "bytes"),
        ("Max resident set", "bytes"),
        ("Max processes", "processes"),
        ("Max open files", "files"),
        ("Max locked memory", "bytes"),
        ("Max address space", "bytes"),
        ("Max file locks", "locks"),
        ("Max pending signals", "signals"),
        ("Max msgqueue size", "bytes"),
        ("Max nice priority", ""),
        ("Max realtime priority", ""),
        ("Max realtime timeout", "us"),
    ];
    fn value(n: u64) -> String {
        match n {
            u64::MAX => "unlimited".into(),
            n => n.to_string(),
        }
    }
    let mut text = String::with_capacity((ROWS.len() + 1) * 79);
    text.push_str(
        "Limit                     Soft Limit           Hard Limit           Units     \n",
    );
    for (i, (name, unit)) in ROWS.iter().enumerate() {
        let offset = i * limit::RLIMIT_SIZE;
        let soft = value(read_u64(data, (offset + limit::RLIMIT_FIELD_0) as u64)?);
        let hard = value(read_u64(data, (offset + limit::RLIMIT_FIELD_1) as u64)?);
        let width = if unit.is_empty() { 0 } else { 10 };
        text.push_str(&format!(
            "{name:<25} {soft:<20} {hard:<20} {unit:<width$}\n"
        ));
    }
    Ok(text.into_bytes())
}
