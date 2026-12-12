use crate::image::FileData;
use crate::kernel::{GUEST_CPU_ID, address_space::PAGE};

use super::super::{mmap, read_u64, translated};
use super::{SyscallContext, TaskFile, TaskView, ThreadInfo, ThreadState};

// The translated ELF loader sets these mm_struct fields at exec. Fork
// preserves the layout even when the child's kernel memory is rebuilt.
#[derive(Clone, Copy)]
pub(in crate::kernel::run) struct ExecLayout {
    start_code: u64,
    end_code: u64,
    start_data: u64,
    end_data: u64,
    start_brk: u64,
    start_stack: u64,
    arg_start: u64,
    arg_end: u64,
    env_start: u64,
    env_end: u64,
}

impl ExecLayout {
    pub(in super::super) fn read(memory: &[u8], mm: u64) -> anyhow::Result<Self> {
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
            Self::Sleeping => "S (sleeping)",
            Self::Stopped => "T (stopped)",
            Self::Zombie => "Z (zombie)",
        }
    }
}

impl SyscallContext<'_, '_> {
    pub(super) fn task_data(
        &mut self,
        memory: &[u8],
        thread: &ThreadInfo,
        kind: TaskFile,
        view: TaskView,
    ) -> anyhow::Result<FileData<'static>> {
        let name = thread.comm();
        let bytes = match kind {
            TaskFile::Cmdline => self.proc_cmdline()?,
            TaskFile::Comm => [name, b"\n"].concat(),
            TaskFile::Status => self.proc_status(thread, name),
            TaskFile::Statm => self.proc_statm().into_bytes(),
            TaskFile::Stat => self.proc_stat(memory, thread, view, name)?,
        };
        Ok(FileData::Generated(bytes.into()))
    }

    // Snapshot the live argument bytes, including embedded NULs and any
    // edits made since exec. Never extend this read into the environment.
    fn proc_cmdline(&mut self) -> anyhow::Result<Vec<u8>> {
        let start = self.layout.arg_start;
        let size = self.layout.arg_end.saturating_sub(start);
        if size == 0 || size > crate::kernel::USER_STACK_BYTES {
            return Ok(Vec::new());
        }
        Ok(self
            .cpu
            .user_read(&self.task.user, start, size as usize)?
            .unwrap_or_default())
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
    ) -> anyhow::Result<Vec<u8>> {
        use std::io::Write as _;
        let mut bytes = format!("{} (", thread.tid).into_bytes();
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(b") ");
        bytes.push(thread.state.code());
        let pid = self.task.pid;
        let jobs = self.task.rootfs.jobs.borrow();
        let (cpu, system) = match view {
            TaskView::Thread => (thread.cpu_time, thread.system_time),
            TaskView::Process | TaskView::Peer => (
                self.threads.process_cpu_time,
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
        fields[14] = (cpu - system).as_millis() as i128 / 10;
        fields[15] = system.as_millis() as i128 / 10;
        fields[16] = self.reaped_usage.user_time.as_millis() as i128 / 10;
        fields[17] = self.reaped_usage.system_time.as_millis() as i128 / 10;
        fields[18] = 20; // SCHED_OTHER, nice 0
        fields[20] = self.threads.count() as i128;
        fields[22] = thread.controls.started.as_millis() as i128 / 10;
        fields[23] = i128::from(self.task.user.page_counts().total) * PAGE as i128;
        fields[24] = self.cpu.resident_pages() as i128;
        fields[25] = read_u64(memory, rss_limit)?.into();
        fields[38] = if thread.tid == pid {
            crate::kernel::job_control::SIGCHLD.into()
        } else {
            -1
        };
        fields[39] = GUEST_CPU_ID as i128;
        if matches!(view, TaskView::Peer) {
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
        for value in &fields[4..] {
            write!(bytes, " {value}")?;
        }
        bytes.push(b'\n');
        Ok(bytes)
    }

    fn proc_status(&self, thread: &ThreadInfo, name: &[u8]) -> Vec<u8> {
        let tid = thread.tid;
        let state = thread.state.description();
        let no_new_privs = u8::from(thread.controls.no_new_privileges);
        let mut bytes = b"Name:\t".to_vec();
        for &byte in name {
            match byte {
                b'\n' => bytes.extend_from_slice(b"\\n"),
                b'\\' => bytes.extend_from_slice(b"\\\\"),
                _ => bytes.push(byte),
            }
        }
        let pid = self.task.pid;
        let parent = self.task.rootfs.jobs.borrow().parent(pid);
        let user = self.task.credentials.user;
        let group = self.task.credentials.group;
        let pages = self.task.user.page_counts();
        let kb = PAGE as u64 / 1024;
        bytes.extend_from_slice(
            format!(
                "\nState:\t{state}\nTgid:\t{pid}\nPid:\t{tid}\nPPid:\t{parent}\n\
             Uid:\t{}\t{}\t{}\t{}\nGid:\t{}\t{}\t{}\t{}\n\
             VmSize:\t{:8} kB\nVmLck:\t{:8} kB\nVmHWM:\t{:8} kB\nVmRSS:\t{:8} kB\n\
             VmData:\t{:8} kB\nVmStk:\t{:8} kB\nThreads:\t{}\n\
             NoNewPrivs:\t{no_new_privs}\nCpus_allowed:\t1\nCpus_allowed_list:\t{GUEST_CPU_ID}\n",
                user.real,
                user.effective,
                user.saved,
                user.effective,
                group.real,
                group.effective,
                group.saved,
                group.effective,
                pages.total * kb,
                pages.locked * kb,
                self.cpu.peak_resident_pages as u64 * kb,
                self.cpu.resident_pages() as u64 * kb,
                pages.data * kb,
                pages.stack * kb,
                self.threads.count(),
            )
            .as_bytes(),
        );
        bytes
    }
}
