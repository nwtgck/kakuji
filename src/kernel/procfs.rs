use std::borrow::Cow;

use crate::image::FileData;
use crate::kernel::GUEST_CPU_ID;
use crate::kernel::initramfs::{DirectoryEntry, FileMetadata, Filesystem};
use anyhow::Context as _;

use super::SyscallContext;
use super::threads::{ThreadInfo, ThreadState};

#[path = "procfs/mounts.rs"]
mod mounts;
#[path = "procfs/task.rs"]
mod task;
pub(in crate::kernel::run) use task::ExecLayout;

#[derive(Clone, Copy)]
pub(super) enum TaskView {
    Thread,
    Process,
    Peer,
}

const PROC_INODE_BASE: u64 = 1 << 60;
const DIRECTORY: u16 = 0o040555;
const SYMLINK: u16 = 0o120777;
const SELF_INODE: u64 = PROC_INODE_BASE + 4;
const THREAD_SELF_INODE: u64 = PROC_INODE_BASE + 5;
const MEMINFO_INODE: u64 = PROC_INODE_BASE + (1 << 47);
const CPUINFO_INODE: u64 = MEMINFO_INODE + 1;
const STAT_INODE: u64 = MEMINFO_INODE + 2;
const MOUNTS_INODE: u64 = MEMINFO_INODE + 3;
const MOUNTINFO_INODE: u64 = MEMINFO_INODE + 4;
const UPTIME_INODE: u64 = MEMINFO_INODE + 5;
const LOADAVG_INODE: u64 = MEMINFO_INODE + 6;
const VMSTAT_INODE: u64 = MEMINFO_INODE + 7;

// Read-only sysctls reflect the limits enforced by the guest itself.
const SYS_FS_FILES: &[(&[u8], u64, u64)] = &[
    (
        b"pipe-max-size",
        MEMINFO_INODE + 10,
        super::descriptors::MAX_PIPE_SIZE as u64,
    ),
    (
        b"nr_open",
        MEMINFO_INODE + 11,
        super::FILE_TABLE_SIZE as u64,
    ),
];

const SYS_KERNEL_FILES: &[(&[u8], u64, u64)] = &[(
    b"pid_max",
    MEMINFO_INODE + 13,
    super::process_syscalls::PID_MAX,
)];

const ROOT_FILES: &[(&[u8], u64)] = &[
    (b"cpuinfo", CPUINFO_INODE),
    (b"stat", STAT_INODE),
    (b"mounts", MOUNTS_INODE),
    (b"uptime", UPTIME_INODE),
    (b"loadavg", LOADAVG_INODE),
    (b"meminfo", MEMINFO_INODE),
    (b"vmstat", VMSTAT_INODE),
];

#[derive(Clone, Copy)]
pub(super) enum TaskFile {
    Comm,
    Status,
    Statm,
    Stat,
    Cmdline,
}

const TASK_FILES: &[(&[u8], TaskFile)] = &[
    (b"cmdline", TaskFile::Cmdline),
    (b"comm", TaskFile::Comm),
    (b"status", TaskFile::Status),
    (b"statm", TaskFile::Statm),
    (b"stat", TaskFile::Stat),
];

#[derive(Clone, Copy)]
pub(super) enum DeferredSnapshot {
    Peer { pid: u64, kind: TaskFile },
    LoadAverage,
    CpuStatistics,
}

pub(super) enum ProcFile {
    FdInfo {
        inode: u64,
        fd: u32,
    },
    Sysctl {
        inode: u64,
        value: u64,
    },
    Task {
        inode: u64,
        thread: ThreadInfo,
        view: TaskView,
        kind: TaskFile,
    },
    Deferred {
        inode: u64,
        request: DeferredSnapshot,
    },
    Uptime,
    VmStatistics {
        free: u64,
        released: u64,
    },
    Mounts,
    MountInfo,
    MemoryInfo {
        total: u64,
        free: u64,
    },
    CpuInfo {
        sha2: bool,
    },
}

impl ProcFile {
    pub(super) fn metadata(&self) -> FileMetadata {
        FileMetadata {
            inode: match self {
                Self::FdInfo { inode, .. }
                | Self::Sysctl { inode, .. }
                | Self::Task { inode, .. }
                | Self::Deferred { inode, .. } => *inode,
                Self::Mounts => MOUNTS_INODE,
                Self::MountInfo => MOUNTINFO_INODE,
                Self::MemoryInfo { .. } => MEMINFO_INODE,
                Self::CpuInfo { .. } => CPUINFO_INODE,
                Self::Uptime => UPTIME_INODE,
                Self::VmStatistics { .. } => VMSTAT_INODE,
            },
            mode: 0o100444,
            owner: (0, 0),
            links: 1,
            size: 0,
            device: 0,
            filesystem: Filesystem::Proc,
            ..FileMetadata::default()
        }
    }

    pub(super) fn data(
        &self,
        context: &mut SyscallContext<'_, '_>,
        memory: &[u8],
    ) -> anyhow::Result<FileData<'static>> {
        let contents = match self {
            Self::Task {
                kind, thread, view, ..
            } => return context.task_data(memory, thread, *kind, *view),
            Self::Deferred { request, .. } => {
                // Only the scheduler can inspect other processes. It fills
                // this handle before returning to the guest.
                context.pending_proc = Some(*request);
                return Ok(FileData::Bytes(b""));
            }
            Self::FdInfo { fd, .. } => context.proc_fd_info(memory, *fd)?,
            Self::Sysctl { value, .. } => format!("{value}\n"),
            Self::Mounts | Self::MountInfo => {
                let detail = matches!(self, Self::MountInfo);
                let table = mounts::table(context.task.rootfs, detail);
                return Ok(FileData::Generated(table.into()));
            }
            Self::MemoryInfo { total, free } => {
                let total = total / 1024;
                let free = free / 1024;
                format!(
                    "MemTotal:       {total:8} kB\nMemFree:        {free:8} kB\nMemAvailable:   {free:8} kB\nBuffers:               0 kB\nCached:                0 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n"
                )
            }
            Self::CpuInfo { sha2 } => format!(
                "processor\t: {}\nFeatures\t: fp asimd crc32{}\nCPU architecture: 8\n\n",
                GUEST_CPU_ID,
                if *sha2 { " sha2" } else { "" },
            ),
            Self::Uptime => {
                let (user, system, idle) = context.cpu_ticks();
                let uptime = user + system + idle;
                format!(
                    "{}.{:02} {}.{:02}\n",
                    uptime / 100,
                    uptime % 100,
                    idle / 100,
                    idle % 100
                )
            }
            // There is no guest swap or block-device paging.
            Self::VmStatistics { free, released } => format!(
                "nr_free_pages {free}\npgpgin 0\npgpgout 0\npswpin 0\npswpout 0\npgfree {released}\n"
            ),
        };
        Ok(FileData::Generated(contents.into_bytes().into()))
    }
}

#[derive(Clone, Copy)]
pub(super) enum ProcDirectory {
    Root,
    Sys,
    SysFs,
    SysKernel,
    Process(u64),
    Peer(u64),
    Tasks(u64),
    Thread(u64, u64),
    Fds(u64),
    FdInfo(u64),
}

impl ProcDirectory {
    fn inode(self) -> u64 {
        PROC_INODE_BASE
            + match self {
                Self::Root => 0,
                Self::Sys => (1 << 47) + 8,
                Self::SysFs => (1 << 47) + 9,
                Self::SysKernel => (1 << 47) + 12,
                Self::Process(pid) | Self::Peer(pid) => pid * 8 + 1,
                Self::Tasks(pid) => pid * 8 + 2,
                Self::Thread(_, tid) => tid * 8 + 3,
                Self::Fds(pid) => pid * 8 + 5,
                Self::FdInfo(pid) => pid * 8 + 6,
            }
    }

    fn task_file_inode(self, kind: TaskFile) -> u64 {
        self.inode() + ((1 + kind as u64) << 44)
    }

    fn parent(self) -> Self {
        match self {
            Self::Root | Self::Sys | Self::Process(_) | Self::Peer(_) => Self::Root,
            Self::SysFs | Self::SysKernel => Self::Sys,
            Self::Tasks(pid) | Self::Fds(pid) | Self::FdInfo(pid) => Self::Process(pid),
            Self::Thread(pid, _) => Self::Tasks(pid),
        }
    }

    pub(super) fn path(self) -> Vec<u8> {
        match self {
            Self::Root => b"/proc".to_vec(),
            Self::Sys => b"/proc/sys".to_vec(),
            Self::SysFs => b"/proc/sys/fs".to_vec(),
            Self::SysKernel => b"/proc/sys/kernel".to_vec(),
            Self::Process(pid) | Self::Peer(pid) => format!("/proc/{pid}").into_bytes(),
            Self::Tasks(pid) => format!("/proc/{pid}/task").into_bytes(),
            Self::Thread(pid, tid) => format!("/proc/{pid}/task/{tid}").into_bytes(),
            Self::Fds(pid) => format!("/proc/{pid}/fd").into_bytes(),
            Self::FdInfo(pid) => format!("/proc/{pid}/fdinfo").into_bytes(),
        }
    }

    pub(super) fn metadata(self, threads: usize) -> FileMetadata {
        FileMetadata {
            inode: self.inode(),
            mode: DIRECTORY,
            owner: (0, 0),
            links: match self {
                Self::Root => 4,
                Self::Sys => 4,
                Self::SysFs | Self::SysKernel => 2,
                Self::Process(_) => 5,
                Self::Tasks(_) => 2 + threads as u32,
                Self::Thread(_, _) | Self::Fds(_) | Self::FdInfo(_) | Self::Peer(_) => 2,
            },
            size: 0,
            device: 0,
            filesystem: Filesystem::Proc,
            ..FileMetadata::default()
        }
    }
}

pub(super) enum ProcEntry {
    File(ProcFile),
    Directory(ProcDirectory),
    Fd(u32),
}

impl super::super::Process<'_, '_> {
    fn process_leader(&self) -> anyhow::Result<ThreadInfo> {
        let pid = self.kernel.task.pid;
        let mut thread = self
            .kernel
            .threads
            .info(pid)
            .context("Missing process leader")?;
        if self.stopped {
            thread.state = ThreadState::Stopped;
        } else if self.vfork_result.is_some() {
            thread.state = ThreadState::Sleeping;
        } else if self.kernel.threads.tid() == pid {
            thread.state = self.stop.state();
        }
        Ok(thread)
    }

    pub(in super::super) fn command_and_state(&self) -> anyhow::Result<(String, String)> {
        let leader = self.process_leader()?;
        Ok((
            String::from_utf8_lossy(leader.comm()).into_owned(),
            char::from(leader.state.code()).to_string(),
        ))
    }
}

impl SyscallContext<'_, '_> {
    fn cpu_ticks(&self) -> (u128, u128, u128) {
        // The guest has one logical CPU. AArch64 reports 100 ticks per second.
        let user = self.task.rootfs.cpu_time.get().as_millis() / 10;
        let system = self.task.rootfs.system_time.get().as_millis() / 10;
        let uptime = self.clocks.elapsed().as_millis() / 10;
        (user, system, uptime.saturating_sub(user + system))
    }

    // Tools such as vmstat keep proc descriptors open and rewind them
    // between samples. Preserve a single snapshot across partial reads.
    pub(in super::super) fn rewind_proc(
        &mut self,
        memory: &[u8],
        peers: &mut [Option<super::super::Process<'_, '_>>],
        fd: u32,
    ) -> anyhow::Result<()> {
        let Some(file) = self.descriptor_file(fd) else {
            return Ok(());
        };
        let Some(metadata) = self.task.file(file)?.metadata else {
            return Ok(());
        };
        if matches!(metadata.filesystem, Filesystem::Proc)
            && let Some(info) = self.root_file(metadata.inode)
        {
            let data = info.data(self, memory)?;
            if self.pending_proc.is_some() {
                return self.finish_proc_snapshot(memory, peers, u64::from(fd));
            }
            self.task
                .files
                .get_mut(&file)
                .context("Missing guest procfs handle")?
                .data = data;
        }
        Ok(())
    }

    pub(in super::super) fn finish_proc_snapshot(
        &mut self,
        memory: &[u8],
        peers: &mut [Option<super::super::Process<'_, '_>>],
        fd: u64,
    ) -> anyhow::Result<()> {
        let Some(request) = self.pending_proc.take() else {
            return Ok(());
        };
        if (fd as i64) < 0 {
            return Ok(());
        }
        let data = match request {
            DeferredSnapshot::Peer { pid, kind } => {
                // The scheduler cannot switch guests or drop a process during open.
                let peer = peers
                    .iter_mut()
                    .flatten()
                    .find(|p| p.kernel.task.pid == pid)
                    .context("Missing live guest process for procfs")?;
                let thread = peer.process_leader()?;
                peer.kernel
                    .task_data(memory, &thread, kind, TaskView::Peer)?
            }
            DeferredSnapshot::LoadAverage | DeferredSnapshot::CpuStatistics => {
                // The scheduler took the calling process out of the peer array.
                let (running, total) = super::super::task_counts(peers);
                let running = running + 1 + self.threads.running_siblings();
                let last = self.next_pid.get() - 1;
                let text = if matches!(request, DeferredSnapshot::LoadAverage) {
                    let total = total + self.threads.count();
                    let [one, five, fifteen] = self
                        .task
                        .rootfs
                        .load
                        .hundredths()
                        .map(|value| format!("{}.{:02}", value / 100, value % 100));
                    format!("{one} {five} {fifteen} {running}/{total} {last}\n")
                } else {
                    let (user, system, idle) = self.cpu_ticks();
                    let counters = format!("{user} 0 {system} {idle} 0 0 0 0 0 0");
                    let boot = self.clocks.boot_seconds;
                    format!(
                        "cpu  {counters}\ncpu{GUEST_CPU_ID} {counters}\nbtime {boot}\nprocesses {last}\nprocs_running {running}\nprocs_blocked 0\n"
                    )
                };
                FileData::Generated(text.into_bytes().into())
            }
        };
        let file = self
            .descriptor_file(u32::try_from(fd)?)
            .context("Missing guest procfs descriptor")?;
        self.task
            .files
            .get_mut(&file)
            .context("Missing guest procfs handle")?
            .data = data;
        Ok(())
    }

    fn root_file(&self, inode: u64) -> Option<ProcFile> {
        match inode {
            CPUINFO_INODE => Some(ProcFile::CpuInfo {
                sha2: self.task.hwcap & super::super::ELF_HWCAP_SHA2 != 0,
            }),
            STAT_INODE => Some(ProcFile::Deferred {
                inode: STAT_INODE,
                request: DeferredSnapshot::CpuStatistics,
            }),
            UPTIME_INODE => Some(ProcFile::Uptime),
            LOADAVG_INODE => Some(ProcFile::Deferred {
                inode: LOADAVG_INODE,
                request: DeferredSnapshot::LoadAverage,
            }),
            VMSTAT_INODE => {
                let budget = self.task.rootfs.memory_budget.as_ref()?;
                Some(ProcFile::VmStatistics {
                    free: (budget.capacity() - budget.used()) / super::PAGE as u64,
                    released: budget.released_pages(),
                })
            }
            MEMINFO_INODE => {
                let budget = self.task.rootfs.memory_budget.as_ref()?;
                Some(ProcFile::MemoryInfo {
                    total: budget.capacity(),
                    free: budget.capacity() - budget.used(),
                })
            }
            MOUNTS_INODE => Some(ProcFile::Mounts),
            _ => None,
        }
    }

    pub(super) fn proc_file(&self, path: &[u8]) -> Option<ProcFile> {
        if let Some(name) = path
            .strip_prefix(b"/proc/")
            .or_else(|| path.strip_prefix(b"proc/"))
        {
            if let Some(&(_, inode)) = ROOT_FILES.iter().find(|&&(leaf, _)| leaf == name) {
                return self.root_file(inode);
            }
            if let Some(ProcEntry::File(file)) = self.proc_entry(path, true) {
                return Some(file);
            }
        }
        match path {
            _ if path.starts_with(b"/proc/") || path.starts_with(b"proc/") => {
                let mut parts = path.rsplitn(2, |&b| b == b'/');
                let leaf = parts.next()?;
                let &(_, kind) = TASK_FILES.iter().find(|&&(name, _)| name == leaf)?;
                let dir = self.proc_directory(parts.next()?, true)?;
                let tid = match dir {
                    ProcDirectory::Peer(pid) => {
                        return Some(ProcFile::Deferred {
                            inode: dir.task_file_inode(kind),
                            request: DeferredSnapshot::Peer { pid, kind },
                        });
                    }
                    ProcDirectory::Process(pid) => pid,
                    ProcDirectory::Thread(_, tid) => tid,
                    _ => return None,
                };
                Some(ProcFile::Task {
                    thread: self.threads.info(tid)?,
                    view: if matches!(dir, ProcDirectory::Process(_)) {
                        TaskView::Process
                    } else {
                        TaskView::Thread
                    },
                    kind,
                    inode: dir.task_file_inode(kind),
                })
            }
            _ => None,
        }
    }

    pub(super) fn proc_entry(&self, path: &[u8], follow: bool) -> Option<ProcEntry> {
        use ProcEntry::{Directory, Fd};
        let mut components = path
            .split(|&byte| byte == b'/')
            .filter(|component| !matches!(*component, b"" | b"."));
        match components.next()? {
            b"dev" => {
                // These four symlinks are also in the image tree for
                // readlink, lstat and directory enumeration. Resolve the
                // final symlink only when requested by the caller.
                return match (components.next()?, components.next(), components.next()) {
                    (b"fd", None, _) if follow => {
                        Some(Directory(ProcDirectory::Fds(self.task.pid)))
                    }
                    (b"fd", Some(fd), None) => Some(Fd(parse_id(fd)?.try_into().ok()?)),
                    (b"stdin", None, _) if follow => Some(Fd(0)),
                    (b"stdout", None, _) if follow => Some(Fd(1)),
                    (b"stderr", None, _) if follow => Some(Fd(2)),
                    _ => None,
                };
            }
            b"proc" => {}
            _ => return None,
        }
        let Some(process) = components.next() else {
            return Some(Directory(ProcDirectory::Root));
        };
        if process == b"sys" {
            return match (components.next(), components.next(), components.next()) {
                (None, None, None) => Some(Directory(ProcDirectory::Sys)),
                (Some(b"fs"), None, None) => Some(Directory(ProcDirectory::SysFs)),
                (Some(b"kernel"), None, None) => Some(Directory(ProcDirectory::SysKernel)),
                (Some(directory), Some(name), None) => {
                    let files = match directory {
                        b"fs" => SYS_FS_FILES,
                        b"kernel" => SYS_KERNEL_FILES,
                        _ => return None,
                    };
                    let &(_, inode, value) = files.iter().find(|&&(leaf, _, _)| name == leaf)?;
                    Some(ProcEntry::File(ProcFile::Sysctl { inode, value }))
                }
                _ => None,
            };
        }
        let pid = self.task.pid;
        if process == b"thread-self" && components.next().is_none() {
            return Some(Directory(ProcDirectory::Thread(pid, self.threads.tid())));
        }
        if process != b"self" {
            let target = parse_id(process)?;
            if target != pid {
                // A peer has its own file table and thread IDs. Never resolve
                // those subdirectories against the caller's resources.
                return (components.next().is_none()
                    && self.task.rootfs.jobs.borrow().is_live(target))
                .then_some(Directory(ProcDirectory::Peer(target)));
            }
        }
        match (components.next(), components.next(), components.next()) {
            (None, None, None) => Some(Directory(ProcDirectory::Process(pid))),
            (Some(b"mounts"), None, None) => Some(ProcEntry::File(ProcFile::Mounts)),
            (Some(b"mountinfo"), None, None) => Some(ProcEntry::File(ProcFile::MountInfo)),
            (Some(b"task"), None, None) => Some(Directory(ProcDirectory::Tasks(pid))),
            (Some(b"fd"), None, None) => Some(Directory(ProcDirectory::Fds(pid))),
            (Some(b"fdinfo"), None, None) => Some(Directory(ProcDirectory::FdInfo(pid))),
            (Some(b"fdinfo"), Some(fd), None) => {
                let fd = u32::try_from(parse_id(fd)?).ok()?;
                self.descriptor_file(fd)?;
                Some(ProcEntry::File(ProcFile::FdInfo {
                    inode: self.proc_fdinfo_inode(fd),
                    fd,
                }))
            }
            (Some(b"task"), Some(tid), None) => {
                let tid = parse_id(tid)?;
                self.threads
                    .ids()
                    .any(|id| id == tid)
                    .then_some(Directory(ProcDirectory::Thread(pid, tid)))
            }
            (Some(b"fd"), Some(fd), None) => Some(Fd(u32::try_from(parse_id(fd)?).ok()?)),
            _ => None,
        }
    }

    pub(super) fn proc_directory(&self, path: &[u8], follow: bool) -> Option<ProcDirectory> {
        match self.proc_entry(path, follow)? {
            ProcEntry::Directory(dir) => Some(dir),
            ProcEntry::File(_) | ProcEntry::Fd(_) => None,
        }
    }

    pub(super) fn proc_fd(&self, path: &[u8], follow: bool) -> Option<u32> {
        match self.proc_entry(path, follow)? {
            ProcEntry::Directory(_) | ProcEntry::File(_) => None,
            ProcEntry::Fd(fd) => Some(fd),
        }
    }

    fn proc_fd_inode(&self, fd: u32) -> u64 {
        PROC_INODE_BASE + (1 << 48) + (self.task.pid << 16) + u64::from(fd)
    }

    fn proc_fdinfo_inode(&self, fd: u32) -> u64 {
        self.proc_fd_inode(fd) + (1 << 49)
    }

    fn proc_fd_info(&self, memory: &[u8], fd: u32) -> anyhow::Result<String> {
        let slot = self.files.get(&fd).context("Missing guest descriptor")?;
        let file = slot.file.context("Missing guest file")?;
        let mut flags = self.file_flags(memory, file)?;
        if slot.close_on_exec {
            flags |= super::O_CLOEXEC;
        }
        let position = super::read_u64(memory, file + super::io::FILE_FIELD_12 as u64)?;
        let metadata = self.file_metadata(file)?;
        let handle = self.task.file(file)?;
        let mount = handle
            .binding
            .mount_id()
            .or_else(|| {
                handle
                    .temporary
                    .as_ref()
                    .and_then(|node| node.host_mount_id())
            })
            .unwrap_or(metadata.filesystem as u64);
        let mut data = format!(
            "pos:\t{position}\nflags:\t0{flags:o}\nmnt_id:\t{mount}\nino:\t{}\n",
            metadata.inode
        );
        if let Some(handle) = self.pidfd(fd) {
            let pid = if handle.attached() {
                handle.pid as i64
            } else {
                -1
            };
            data.push_str(&format!("Pid:\t{pid}\nNSpid:\t{pid}\n"));
        }
        Ok(data)
    }

    pub(super) fn proc_fd_link(
        &self,
        fd: u32,
        file: u64,
    ) -> anyhow::Result<(FileMetadata, Option<Vec<u8>>)> {
        let handle = self.task.file(file)?;
        let entry = self.file_metadata(file)?;
        let path = if let Some(path) = &handle.directory_path {
            Some(path.clone())
        } else if let Some(node) = &handle.temporary {
            if let Some(name) = node.memfd_name() {
                Some([b"/memfd:", name, b" (deleted)"].concat())
            } else {
                self.task
                    .rootfs
                    .temporary
                    .borrow()
                    .absolute_path(node, true)
            }
        } else if self.sockets.contains_key(&file) {
            Some(format!("socket:[{}]", entry.inode).into_bytes())
        } else if matches!(self.stream(file), Some(super::Stream::Terminal)) {
            Some(b"/dev/tty".to_vec())
        } else if self.pipes.contains_key(&file) || self.stream_files.contains_key(&file) {
            Some(format!("pipe:[{}]", entry.inode).into_bytes())
        } else if let Some(event) = self.event_files.get(&file) {
            Some(event.proc_link())
        } else {
            self.task.rootfs.path_for_inode(entry.inode)
        }
        .map(|path| handle.binding.visible(Cow::Owned(path)).into_owned());
        Ok((
            FileMetadata {
                inode: self.proc_fd_inode(fd),
                mode: 0o120700,
                owner: (0, 0),
                links: 1,
                size: path.as_ref().map_or(0, |path| path.len() as u64),
                device: 0,
                filesystem: Filesystem::Proc,
                ..FileMetadata::default()
            },
            path,
        ))
    }

    pub(super) fn proc_self_link(&self, path: &[u8]) -> Option<(FileMetadata, Vec<u8>)> {
        let pid = self.task.pid;
        let (inode, target) = match path {
            b"/proc/self" | b"proc/self" => (SELF_INODE, pid.to_string()),
            b"/proc/thread-self" | b"proc/thread-self" => (
                THREAD_SELF_INODE,
                format!("{pid}/task/{}", self.threads.tid()),
            ),
            _ => return None,
        };
        let metadata = FileMetadata {
            inode,
            mode: SYMLINK,
            owner: (0, 0),
            links: 1,
            size: target.len() as u64,
            device: 0,
            filesystem: Filesystem::Proc,
            ..FileMetadata::default()
        };
        Some((metadata, target.into_bytes()))
    }

    pub(super) fn proc_entries(&self, dir: ProcDirectory) -> Vec<DirectoryEntry<'static>> {
        let directory_entry = |name, dir: ProcDirectory| DirectoryEntry {
            name,
            inode: dir.inode(),
            kind: u64::from(DIRECTORY >> 12),
        };
        let mut entries = vec![
            directory_entry(Cow::Borrowed(b".".as_slice()), dir),
            directory_entry(Cow::Borrowed(b"..".as_slice()), dir.parent()),
        ];
        if matches!(
            dir,
            ProcDirectory::Process(_) | ProcDirectory::Peer(_) | ProcDirectory::Thread(_, _)
        ) {
            entries.extend(TASK_FILES.iter().map(|&(name, kind)| DirectoryEntry {
                name: Cow::Borrowed(name),
                inode: dir.task_file_inode(kind),
                kind: 8, // DT_REG
            }));
        }
        match dir {
            ProcDirectory::Sys => {
                entries.push(directory_entry(Cow::Borrowed(b"fs"), ProcDirectory::SysFs));
                entries.push(directory_entry(
                    Cow::Borrowed(b"kernel"),
                    ProcDirectory::SysKernel,
                ));
            }
            ProcDirectory::SysFs | ProcDirectory::SysKernel => {
                let files = if matches!(dir, ProcDirectory::SysFs) {
                    SYS_FS_FILES
                } else {
                    SYS_KERNEL_FILES
                };
                entries.extend(files.iter().map(|&(name, inode, _)| DirectoryEntry {
                    name: Cow::Borrowed(name),
                    inode,
                    kind: 8, // DT_REG
                }));
            }
            ProcDirectory::Root => {
                entries.push(directory_entry(Cow::Borrowed(b"sys"), ProcDirectory::Sys));
                entries.extend(self.task.rootfs.jobs.borrow().live_pids().map(|pid| {
                    directory_entry(
                        Cow::Owned(pid.to_string().into_bytes()),
                        ProcDirectory::Process(pid),
                    )
                }));
                entries.push(DirectoryEntry {
                    name: Cow::Borrowed(b"self"),
                    inode: SELF_INODE,
                    kind: u64::from(SYMLINK >> 12),
                });
                entries.push(DirectoryEntry {
                    name: Cow::Borrowed(b"thread-self"),
                    inode: THREAD_SELF_INODE,
                    kind: u64::from(SYMLINK >> 12),
                });
                for &(name, inode) in ROOT_FILES {
                    if self.root_file(inode).is_none() {
                        continue;
                    }
                    entries.push(DirectoryEntry {
                        name: Cow::Borrowed(name),
                        inode,
                        kind: 8, // DT_REG
                    });
                }
            }
            ProcDirectory::Process(pid) => {
                entries.push(DirectoryEntry {
                    name: Cow::Borrowed(b"mounts"),
                    inode: MOUNTS_INODE,
                    kind: 8, // DT_REG
                });
                entries.push(DirectoryEntry {
                    name: Cow::Borrowed(b"mountinfo"),
                    inode: MOUNTINFO_INODE,
                    kind: 8, // DT_REG
                });
                entries.push(directory_entry(
                    Cow::Borrowed(b"fd"),
                    ProcDirectory::Fds(pid),
                ));
                entries.push(directory_entry(
                    Cow::Borrowed(b"fdinfo"),
                    ProcDirectory::FdInfo(pid),
                ));
                entries.push(directory_entry(
                    Cow::Borrowed(b"task"),
                    ProcDirectory::Tasks(pid),
                ));
            }
            ProcDirectory::Tasks(pid) => {
                entries.extend(self.threads.ids().map(|tid| {
                    directory_entry(
                        Cow::Owned(tid.to_string().into_bytes()),
                        ProcDirectory::Thread(pid, tid),
                    )
                }));
                entries[2..].sort_unstable_by(|left, right| left.name.cmp(&right.name));
            }
            ProcDirectory::Thread(_, _) | ProcDirectory::Peer(_) => {}
            ProcDirectory::Fds(_) | ProcDirectory::FdInfo(_) => {
                let info = matches!(dir, ProcDirectory::FdInfo(_));
                entries.extend(
                    self.files
                        .iter()
                        .filter(|(_, slot)| slot.file.is_some())
                        .map(|(&fd, _)| DirectoryEntry {
                            name: Cow::Owned(fd.to_string().into_bytes()),
                            inode: if info {
                                self.proc_fdinfo_inode(fd)
                            } else {
                                self.proc_fd_inode(fd)
                            },
                            kind: if info { 8 } else { u64::from(SYMLINK >> 12) },
                        }),
                );
            }
        }
        entries
    }
}

fn parse_id(name: &[u8]) -> Option<u64> {
    if (name.len() > 1 && name.first() == Some(&b'0')) || !name.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(name).ok()?.parse().ok()
}
