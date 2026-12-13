use crate::diagnostic::DiagnosticError;
use crate::diagnostic::Required as _;
use crate::kernel::{KernelError, KernelResult};
use std::borrow::Cow;

use crate::image::FileData;
use crate::kernel::initramfs::{DirectoryEntry, FileMetadata, Filesystem};
use crate::kernel::{GUEST_CPU_ID, sysv_msg, sysv_sem};

use super::threads::{ThreadInfo, ThreadState};
use super::{Peers, SyscallContext};

#[path = "procfs/inventory.rs"]
mod inventory;
#[path = "procfs/links.rs"]
mod links;
pub(super) use links::TaskLink;
#[path = "procfs/maps.rs"]
mod maps;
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
    PeerThread,
}

const PROC_INODE_BASE: u64 = 1 << 60;
// A task inode encodes a file kind, a guest PID or TID, and a directory
// tag. Keep it below the fixed proc entries and the per-descriptor ranges.
const TASK_FILE_STRIDE: u64 = 1 << 32;
const TASK_ID_STRIDE: u64 = 8;
const PROCESS_DIR: u64 = 1;
const THREAD_DIR: u64 = 3;
const _: () = assert!(super::process_syscalls::PID_MAX * TASK_ID_STRIDE <= TASK_FILE_STRIDE);
const _: () =
    assert!(PROC_INODE_BASE + (TASK_FILES.len() as u64 + 4) * TASK_FILE_STRIDE <= MEMINFO_INODE);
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
const NET_DEV_INODE: u64 = MEMINFO_INODE + 23;
const FILESYSTEMS_INODE: u64 = MEMINFO_INODE + 24;
const DEVICES_INODE: u64 = MEMINFO_INODE + 25;
const PROTOCOLS_INODE: u64 = MEMINFO_INODE + 26;
const VERSION_INODE: u64 = MEMINFO_INODE + 27;
const SWAPS_INODE: u64 = MEMINFO_INODE + 28;
const UNIX_INODE: u64 = MEMINFO_INODE + 35;
const NET_FILES: &[(&[u8], u64)] = &[
    (b"dev", NET_DEV_INODE),
    (b"protocols", PROTOCOLS_INODE),
    (b"unix", UNIX_INODE),
];
// Field order in struct new_utsname, shared with uname(2).
const UTS_FILES: &[(&[u8], u64, usize)] = &[
    (b"ostype", MEMINFO_INODE + 29, 0),
    (b"hostname", MEMINFO_INODE + 30, 1),
    (b"osrelease", MEMINFO_INODE + 31, 2),
    (b"version", MEMINFO_INODE + 32, 3),
    (b"domainname", MEMINFO_INODE + 33, 5),
];
const LOCKS_INODE: u64 = MEMINFO_INODE + 34;
const VMSTAT_INODE: u64 = MEMINFO_INODE + 7;

// Read-only sysctls reflect the limits enforced by the guest itself.
type Sysctl = (&'static [u8], u64, &'static [u64]);
const SYS_FS_FILES: &[Sysctl] = &[
    (
        b"pipe-max-size",
        MEMINFO_INODE + 10,
        &[super::descriptors::MAX_PIPE_SIZE as u64],
    ),
    (
        b"nr_open",
        MEMINFO_INODE + 11,
        &[super::FILE_TABLE_SIZE as u64],
    ),
];
const SYS_KERNEL_FILES: &[Sysctl] = &[
    (
        b"pid_max",
        MEMINFO_INODE + 13,
        &[super::process_syscalls::PID_MAX],
    ),
    (
        b"msgmax",
        MEMINFO_INODE + 14,
        &[sysv_msg::MAX_MESSAGE as u64],
    ),
    (
        b"msgmnb",
        MEMINFO_INODE + 15,
        &[sysv_msg::DEFAULT_BYTES as u64],
    ),
    (
        b"msgmni",
        MEMINFO_INODE + 16,
        &[sysv_msg::MAX_QUEUES as u64],
    ),
    (
        b"sem",
        MEMINFO_INODE + 17,
        &[
            sysv_sem::MAX_PER_SET as u64,
            sysv_sem::MAX_TOTAL as u64,
            sysv_sem::MAX_OPS as u64,
            sysv_sem::MAX_SETS as u64,
        ],
    ),
];

#[derive(Clone, Copy)]
pub(super) enum IpcTable {
    Messages,
    Semaphores,
    SharedMemory,
}

const IPC_FILES: &[(&[u8], IpcTable)] = &[
    (b"msg", IpcTable::Messages),
    (b"sem", IpcTable::Semaphores),
    (b"shm", IpcTable::SharedMemory),
];

impl IpcTable {
    fn inode(self) -> u64 {
        MEMINFO_INODE + 19 + self as u64
    }
}

struct TableSnapshot {
    bytes: Vec<u8>,
    _charge: crate::kernel::sysv_ipc::Charge,
}

impl TableSnapshot {
    fn data(
        context: &SyscallContext<'_, '_>,
        bytes: Vec<u8>,
    ) -> Result<FileData<'static>, ProcDataError> {
        let charge = context
            .task
            .rootfs
            .ipc_storage
            .charge(bytes.capacity())
            .map_err(ProcDataError::Guest)?;
        Ok(FileData::generated(Self {
            bytes,
            _charge: charge,
        }))
    }
}

impl AsRef<[u8]> for TableSnapshot {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

const ROOT_FILES: &[(&[u8], u64)] = &[
    (b"cpuinfo", CPUINFO_INODE),
    (b"filesystems", FILESYSTEMS_INODE),
    (b"devices", DEVICES_INODE),
    (b"swaps", SWAPS_INODE),
    (b"locks", LOCKS_INODE),
    (b"version", VERSION_INODE),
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
    Wchan,
    Limits,
}

#[derive(Clone, Copy)]
enum TaskEntry {
    Task(TaskFile),
    Maps(maps::Report),
}

const TASK_FILES: &[(&[u8], TaskEntry)] = &[
    (b"cmdline", TaskEntry::Task(TaskFile::Cmdline)),
    (b"comm", TaskEntry::Task(TaskFile::Comm)),
    (b"status", TaskEntry::Task(TaskFile::Status)),
    (b"statm", TaskEntry::Task(TaskFile::Statm)),
    (b"stat", TaskEntry::Task(TaskFile::Stat)),
    (b"wchan", TaskEntry::Task(TaskFile::Wchan)),
    (b"limits", TaskEntry::Task(TaskFile::Limits)),
    (b"maps", TaskEntry::Maps(maps::Report::Maps)),
    (b"smaps", TaskEntry::Maps(maps::Report::Smaps)),
    (b"smaps_rollup", TaskEntry::Maps(maps::Report::Rollup)),
];

#[derive(Clone, Copy)]
pub(super) enum DeferredSnapshot {
    Peer {
        pid: u64,
        tid: Option<u64>,
        kind: TaskFile,
    },
    LoadAverage,
    CpuStatistics,
    Protocols,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum ProcDataError {
    #[error("Cannot read a guest proc snapshot (errno {0})")]
    Guest(i32),
    #[error(transparent)]
    Internal(KernelError),
}

pub(super) enum ProcFile {
    Filesystems,
    Devices,
    Version,
    Swaps,
    Locks,
    Uts {
        inode: u64,
        field: usize,
    },
    NetDev,
    UnixSockets,
    Sysv(IpcTable),
    Maps {
        inode: u64,
        pid: u64,
        report: maps::Report,
    },
    FdInfo {
        pid: u64,
        fd: u32,
    },
    Sysctl {
        inode: u64,
        values: &'static [u64],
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
                Self::FdInfo { pid, fd } => fdinfo_inode(*pid, *fd),
                Self::Sysctl { inode, .. }
                | Self::Maps { inode, .. }
                | Self::Task { inode, .. }
                | Self::Deferred { inode, .. } => *inode,
                Self::NetDev => NET_DEV_INODE,
                Self::UnixSockets => UNIX_INODE,
                Self::Filesystems => FILESYSTEMS_INODE,
                Self::Devices => DEVICES_INODE,
                Self::Version => VERSION_INODE,
                Self::Swaps => SWAPS_INODE,
                Self::Locks => LOCKS_INODE,
                Self::Uts { inode, .. } => *inode,
                Self::Sysv(table) => table.inode(),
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

    pub(super) fn data<'a, 'image>(
        &self,
        context: &mut SyscallContext<'a, 'image>,
        peers: Peers<'_, 'a, 'image>,
        memory: &[u8],
    ) -> Result<FileData<'static>, ProcDataError> {
        let contents = match self {
            Self::Filesystems => mounts::filesystems(),
            Self::Devices => inventory::devices(),
            Self::Version => {
                return Ok(FileData::Bytes(crate::kernel::initramfs::version_banner()));
            }
            Self::Swaps => {
                return Ok(FileData::Bytes(
                    b"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n",
                ));
            }
            Self::Uts { field, .. } => {
                use crate::kernel::initramfs::UTS_FIELD_BYTES;
                let name = context
                    .task
                    .rootfs
                    .uts_name()
                    .map_err(ProcDataError::Internal)?;
                let data = &name[field * UTS_FIELD_BYTES..(field + 1) * UTS_FIELD_BYTES];
                let mut bytes = data.split(|&b| b == 0).next().unwrap_or_default().to_vec();
                bytes.push(b'\n');
                return Ok(FileData::generated(bytes));
            }
            Self::UnixSockets => {
                return TableSnapshot::data(context, context.unix_sockets.listing());
            }
            Self::NetDev => context
                .network
                .as_ref()
                .map(|net| net.borrow().tun.listing())
                .unwrap_or_default(),
            Self::Locks => {
                let rootfs = context.task.rootfs;
                let jobs = rootfs.jobs.borrow();
                rootfs
                    .record_locks
                    .listing(|pid| jobs.ids(pid).is_some())
                    .map_err(|e| ProcDataError::Internal(KernelError::Format(e)))?
            }
            Self::Sysv(table) => {
                let rootfs = context.task.rootfs;
                match table {
                    IpcTable::Messages => rootfs.sysv_msg.borrow().listing(),
                    IpcTable::Semaphores => rootfs.sysv_sem.borrow().listing(),
                    IpcTable::SharedMemory => rootfs.sysv_shm.borrow().listing(),
                }
                .map_err(|e| ProcDataError::Internal(KernelError::Format(e)))?
            }
            Self::Task {
                kind, thread, view, ..
            } => {
                return context
                    .task_data(memory, thread, *kind, *view)
                    .map_err(ProcDataError::Internal);
            }
            Self::Deferred { request, .. } => {
                // Only the scheduler can inspect other processes. It fills
                // this handle before returning to the guest.
                context.pending_proc = Some(*request);
                return Ok(FileData::Bytes(b""));
            }
            Self::Maps { pid, report, .. } => {
                if context.task.rootfs.jobs.borrow().zombie(*pid).is_some() {
                    return Ok(FileData::Bytes(b""));
                }
                let owner = context
                    .proc_owner(peers, *pid)
                    .map_err(ProcDataError::Guest)?;
                let source = owner
                    .vm_source(context, peers)
                    .map_err(|e| ProcDataError::Internal(KernelError::Diagnostic(e)))?;
                let data = report.snapshot(source, context, peers, memory)?;
                return TableSnapshot::data(context, data);
            }
            Self::FdInfo { pid, fd } => context
                .proc_owner(peers, *pid)
                .map_err(ProcDataError::Guest)?
                .proc_fd_info(memory, *pid, *fd)?,
            Self::Sysctl { values, .. } => {
                let fields = values.iter().map(u64::to_string).collect::<Vec<_>>();
                format!("{}\n", fields.join("\t"))
            }
            Self::Mounts | Self::MountInfo => {
                let detail = matches!(self, Self::MountInfo);
                let table = mounts::table(context.task.rootfs, detail);
                return Ok(FileData::generated(table));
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
        let bytes = contents.into_bytes();
        // Each descriptor can retain a table of thousands of entries.
        if matches!(self, Self::Sysv(_) | Self::Locks | Self::FdInfo { .. }) {
            return TableSnapshot::data(context, bytes);
        }
        Ok(FileData::generated(bytes))
    }
}

#[derive(Clone, Copy)]
pub(super) enum ProcDirectory {
    Root,
    Sys,
    SysFs,
    SysKernel,
    Sysvipc,
    Net,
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
                Self::Sysvipc => (1 << 47) + 18,
                Self::Net => (1 << 47) + 22,
                Self::Process(pid) | Self::Peer(pid) => pid * TASK_ID_STRIDE + PROCESS_DIR,
                Self::Tasks(pid) => pid * TASK_ID_STRIDE + 2,
                Self::Thread(_, tid) => tid * TASK_ID_STRIDE + THREAD_DIR,
                Self::Fds(pid) => pid * TASK_ID_STRIDE + 5,
                Self::FdInfo(pid) => pid * TASK_ID_STRIDE + 6,
            }
    }

    fn task_file_inode(self, index: usize) -> u64 {
        self.inode() + (1 + index as u64) * TASK_FILE_STRIDE
    }

    fn parent(self, context: &SyscallContext<'_, '_>) -> Self {
        match self {
            Self::Root
            | Self::Sys
            | Self::Net
            | Self::Sysvipc
            | Self::Process(_)
            | Self::Peer(_) => Self::Root,
            Self::SysFs | Self::SysKernel => Self::Sys,
            Self::Tasks(pid) => Self::Process(pid),
            Self::Fds(tid) | Self::FdInfo(tid) => {
                match context.task.rootfs.jobs.borrow().thread_group(tid) {
                    Some(pid) if pid != tid => Self::Thread(pid, tid),
                    _ => Self::Process(tid),
                }
            }
            Self::Thread(pid, _) => Self::Tasks(pid),
        }
    }

    pub(super) fn path(self) -> Vec<u8> {
        match self {
            Self::Root => b"/proc".to_vec(),
            Self::Sys => b"/proc/sys".to_vec(),
            Self::Net => b"/proc/net".to_vec(),
            Self::Sysvipc => b"/proc/sysvipc".to_vec(),
            Self::SysFs => b"/proc/sys/fs".to_vec(),
            Self::SysKernel => b"/proc/sys/kernel".to_vec(),
            Self::Process(pid) | Self::Peer(pid) => format!("/proc/{pid}").into_bytes(),
            Self::Tasks(pid) => format!("/proc/{pid}/task").into_bytes(),
            Self::Thread(pid, tid) => format!("/proc/{pid}/task/{tid}").into_bytes(),
            Self::Fds(pid) => format!("/proc/{pid}/fd").into_bytes(),
            Self::FdInfo(pid) => format!("/proc/{pid}/fdinfo").into_bytes(),
        }
    }

    pub(super) fn metadata(self, caller: &SyscallContext<'_, '_>) -> FileMetadata {
        FileMetadata {
            inode: self.inode(),
            mode: if matches!(self, Self::Fds(_)) {
                0o040500
            } else {
                DIRECTORY
            },
            owner: match self {
                Self::Fds(tid) | Self::FdInfo(tid) if caller.threads.file_table(tid).is_some() => {
                    caller.task.credentials.effective()
                }
                Self::Fds(tid) | Self::FdInfo(tid) => {
                    let jobs = caller.task.rootfs.jobs.borrow();
                    jobs.thread_group(tid)
                        .and_then(|pid| jobs.ids(pid))
                        .map_or((0, 0), |(uid, gid)| (uid.effective, gid.effective))
                }
                _ => (0, 0),
            },
            links: match self {
                Self::Root => 6,
                Self::Sys => 4,
                Self::SysFs | Self::SysKernel | Self::Sysvipc | Self::Net => 2,
                Self::Process(_) => 5,
                Self::Tasks(pid) => {
                    2 + caller.task.rootfs.jobs.borrow().thread_ids(pid).count() as u32
                }
                Self::Peer(_) => 5,
                Self::Thread(_, _) => 4,
                Self::Fds(_) | Self::FdInfo(_) => 2,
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
    Fd(u64, u32),
}

impl super::super::Process<'_, '_> {
    fn process_thread(&self, tid: u64) -> Result<ThreadInfo, DiagnosticError> {
        let mut thread = self
            .kernel
            .threads
            .info(tid)
            .or_invariant("Missing scheduled guest thread")?;
        if self.stopped {
            thread.state = ThreadState::Stopped;
        } else if self.snapshot_vfork.is_some() {
            thread.state = ThreadState::Sleeping;
        } else if self.kernel.threads.tid() == tid {
            thread.state = self.stop.state();
        }
        Ok(thread)
    }

    pub(in super::super) fn command_and_state(&self) -> Result<(String, String), DiagnosticError> {
        let leader = self.process_thread(self.kernel.task.pid)?;
        Ok((
            String::from_utf8_lossy(leader.comm()).into_owned(),
            char::from(leader.state.code()).to_string(),
        ))
    }
}

const FD_BASE: u64 = PROC_INODE_BASE + (1 << 48);
const FDINFO_BASE: u64 = FD_BASE + (1 << 49);

fn fdinfo_inode(pid: u64, fd: u32) -> u64 {
    FDINFO_BASE + (pid << 16) + u64::from(fd)
}

impl<'a, 'image> SyscallContext<'a, 'image> {
    pub(super) fn proc_owner<'call>(
        &'call self,
        peers: Peers<'call, 'a, 'image>,
        pid: u64,
    ) -> Result<&'call Self, i32> {
        if pid == self.task.pid {
            return Ok(self);
        }
        let jobs = self.task.rootfs.jobs.borrow();
        let pid = jobs.thread_group(pid).ok_or(2)?;
        if pid == self.task.pid {
            return Ok(self);
        }
        jobs.check_peer(pid, &self.task.credentials)?;
        peers
            .iter()
            .flatten()
            .map(|peer| &peer.kernel)
            .find(|kernel| kernel.task.pid == pid)
            .ok_or(2)
    }

    // A blocked syscall may retain a description after its fd was closed.
    // Only the live descriptor table is visible in procfs.
    pub(super) fn proc_descriptor(&self, tid: u64, fd: u32) -> Option<u64> {
        self.files_for_thread(tid)?
            .get(&fd)?
            .file
            .filter(|file| self.control_file != Some(*file))
    }

    fn fdinfo_by_inode(inode: u64) -> Option<ProcFile> {
        let id = inode.checked_sub(FDINFO_BASE)?;
        let pid = id >> 16;
        (pid <= super::process_syscalls::PID_MAX).then_some(ProcFile::FdInfo {
            pid,
            fd: (id & 0xffff) as u32,
        })
    }

    fn cpu_ticks(&self) -> (u128, u128, u128) {
        // The guest has one logical CPU. AArch64 reports 100 ticks per second.
        let user = self.task.rootfs.user_time.get().as_millis() / 10;
        let system = self.task.rootfs.system_time.get().as_millis() / 10;
        let uptime = self.clocks.elapsed().as_millis() / 10;
        (user, system, uptime.saturating_sub(user + system))
    }

    pub(super) fn maps_image(
        &self,
        peers: Peers<'_, 'a, 'image>,
        pid: u64,
    ) -> std::rc::Weak<crate::kernel::GuestProgram> {
        let target = if pid == self.task.pid {
            Some(&self.task.program)
        } else {
            peers
                .iter()
                .flatten()
                .find(|p| p.kernel.task.pid == pid)
                .map(|p| &p.kernel.task.program)
        };
        target.map(std::rc::Rc::downgrade).unwrap_or_default()
    }

    // Tools such as vmstat keep proc descriptors open and rewind them
    // between samples. Preserve a single snapshot across partial reads.
    pub(super) fn rewind_proc(
        &mut self,
        peers: Peers<'_, 'a, 'image>,
        memory: &mut [u8],
        file: u64,
        inode: u64,
        previous: u64,
    ) -> KernelResult<u64> {
        let info = self
            .root_file(inode)
            .or_else(|| self.task_file_by_inode(inode))
            .or_else(|| Self::fdinfo_by_inode(inode));
        if let Some(image) = &self.task.file(file)?.maps_image
            && !matches!(info, Some(ProcFile::Maps { pid, .. })
                if image.ptr_eq(&self.maps_image(peers, pid)))
        {
            // Linux keeps a reference to the original mm. It reads as EOF
            // once that address space is gone, even across fork and exec.
            self.task
                .files
                .get_mut(&file)
                .or_invariant("Missing guest maps handle")?
                .data = FileData::Bytes(b"");
            return Ok(0);
        }
        if let Some(info) = info {
            let data = match info.data(self, peers, memory) {
                Ok(data) => data,
                Err(ProcDataError::Guest(errno)) => {
                    // The Linux seek helper already reset f_pos. Keep the old
                    // snapshot and its offset together on a failed refresh.
                    super::write_u64(memory, file + super::io::FILE_FIELD_12 as u64, previous)?;
                    return Ok(-i64::from(errno) as u64);
                }
                Err(ProcDataError::Internal(error)) => return Err(error),
            };
            if self.pending_proc.is_some() {
                // Cross-process snapshots are filled in by the scheduler.
                return Ok(0);
            }
            self.task
                .files
                .get_mut(&file)
                .or_invariant("Missing guest procfs handle")?
                .data = data;
        }
        Ok(0)
    }

    pub(in super::super) fn finish_proc_snapshot(
        &mut self,
        memory: &[u8],
        peers: &mut [Option<super::super::Process<'a, 'image>>],
        fd: u64,
    ) -> KernelResult<()> {
        let Some(request) = self.pending_proc.take() else {
            return Ok(());
        };
        if (fd as i64) < 0 {
            return Ok(());
        }
        let data = match request {
            DeferredSnapshot::Peer { pid, kind, .. }
                if let Some(zombie) = self.task.rootfs.jobs.borrow().zombie(pid) =>
            {
                self.zombie_data(pid, zombie, kind)?
            }
            DeferredSnapshot::Peer { pid, tid, kind } => {
                // The scheduler cannot switch guests or drop a process during open.
                let index = peers
                    .iter()
                    .position(|p| p.as_ref().is_some_and(|p| p.kernel.task.pid == pid))
                    .or_invariant("Missing live guest process for procfs")?;
                let (left, rest) = peers.split_at_mut(index);
                let (slot, right) = rest
                    .split_first_mut()
                    .or_invariant("Invalid procfs process index")?;
                let peer = slot.as_mut().or_invariant("Missing procfs process")?;
                let thread = peer.process_thread(tid.unwrap_or(pid))?;
                let view = if tid.is_some() {
                    TaskView::PeerThread
                } else {
                    TaskView::Peer
                };
                let holder = peer.kernel.vm.holder.get();
                if holder == pid {
                    peer.kernel.task_data(memory, &thread, kind, view)?
                } else {
                    let owner = if holder == self.task.pid {
                        &mut *self
                    } else {
                        left.iter_mut()
                            .chain(right)
                            .flatten()
                            .map(|p| &mut p.kernel)
                            .find(|p| p.task.pid == holder)
                            .or_invariant("Missing shared guest memory for procfs")?
                    };
                    // Borrow the live mappings for this snapshot. Keep the
                    // target's PID, thread state, resource limits and times.
                    let target = &mut peer.kernel;
                    std::mem::swap(&mut target.cpu, &mut owner.cpu);
                    std::mem::swap(&mut target.task.user, &mut owner.task.user);
                    let data = target.task_data(memory, &thread, kind, view);
                    std::mem::swap(&mut target.task.user, &mut owner.task.user);
                    std::mem::swap(&mut target.cpu, &mut owner.cpu);
                    data?
                }
            }
            DeferredSnapshot::Protocols => FileData::generated(inventory::protocols(self, peers)),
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
                FileData::generated(text.into_bytes())
            }
        };
        let file = u32::try_from(fd)
            .ok()
            .and_then(|fd| self.descriptor_file(fd))
            .or_invariant("Missing guest procfs descriptor")?;
        self.task
            .files
            .get_mut(&file)
            .or_invariant("Missing guest procfs handle")?
            .data = data;
        Ok(())
    }

    fn root_file(&self, inode: u64) -> Option<ProcFile> {
        match inode {
            FILESYSTEMS_INODE => Some(ProcFile::Filesystems),
            DEVICES_INODE => Some(ProcFile::Devices),
            VERSION_INODE => Some(ProcFile::Version),
            SWAPS_INODE => Some(ProcFile::Swaps),
            LOCKS_INODE => Some(ProcFile::Locks),
            NET_DEV_INODE => Some(ProcFile::NetDev),
            UNIX_INODE => Some(ProcFile::UnixSockets),
            PROTOCOLS_INODE => Some(ProcFile::Deferred {
                inode,
                request: DeferredSnapshot::Protocols,
            }),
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
            _ => IPC_FILES
                .iter()
                .find(|(_, table)| table.inode() == inode)
                .map(|&(_, table)| ProcFile::Sysv(table)),
        }
    }

    // A descriptor can be inherited. Recover its original process or
    // thread from the inode, even if it was opened through /proc/self.
    fn task_file_by_inode(&self, inode: u64) -> Option<ProcFile> {
        let key = inode.checked_sub(PROC_INODE_BASE)?;
        let index = (key / TASK_FILE_STRIDE).checked_sub(1)? as usize;
        let id = (key % TASK_FILE_STRIDE) / TASK_ID_STRIDE;
        let dir = match key % TASK_ID_STRIDE {
            PROCESS_DIR if id == self.task.pid => ProcDirectory::Process(id),
            PROCESS_DIR if self.task.rootfs.jobs.borrow().ids(id).is_some() => {
                ProcDirectory::Peer(id)
            }
            THREAD_DIR => {
                ProcDirectory::Thread(self.task.rootfs.jobs.borrow().thread_group(id)?, id)
            }
            _ => return None,
        };
        self.task_file(dir, index)
    }

    fn task_file(&self, dir: ProcDirectory, index: usize) -> Option<ProcFile> {
        let inode = dir.task_file_inode(index);
        let kind = match TASK_FILES.get(index)?.1 {
            TaskEntry::Task(kind) => kind,
            TaskEntry::Maps(report) => {
                let pid = match dir {
                    ProcDirectory::Process(pid)
                    | ProcDirectory::Peer(pid)
                    | ProcDirectory::Thread(pid, _) => pid,
                    _ => return None,
                };
                return Some(ProcFile::Maps { inode, pid, report });
            }
        };
        let tid = match dir {
            ProcDirectory::Peer(pid) | ProcDirectory::Thread(pid, _) if pid != self.task.pid => {
                let tid = match dir {
                    ProcDirectory::Thread(_, tid) => Some(tid),
                    _ => None,
                };
                return Some(ProcFile::Deferred {
                    inode,
                    request: DeferredSnapshot::Peer { pid, tid, kind },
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
            inode,
        })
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
                let index = TASK_FILES.iter().position(|&(name, _)| name == leaf)?;
                let dir = self.proc_directory(parts.next()?, true)?;
                self.task_file(dir, index)
            }
            _ => None,
        }
    }

    // Walk up through the same directories that supply getdents' "..".
    // A lexical pop would skip checks on nonexistent entries and regular
    // files, and would take /dev/fd/.. to /dev instead of /proc/<pid>.
    pub(super) fn proc_parents<'path>(
        &self,
        path: Cow<'path, [u8]>,
    ) -> Result<Cow<'path, [u8]>, i32> {
        let name = path.strip_prefix(b"/").unwrap_or(&path);
        if !(name.starts_with(b"proc/") || name.starts_with(b"dev/fd/"))
            || !name.split(|&b| b == b'/').any(|part| part == b"..")
        {
            return Ok(path);
        }
        let mut prefix = Vec::new();
        for part in name.split(|&b| b == b'/') {
            match part {
                b"" | b"." => {}
                b".." if prefix.is_empty() => {}
                b".."
                    if prefix.starts_with(b"/proc/")
                        || prefix == b"/proc"
                        || prefix == b"/dev/fd" =>
                {
                    match self.proc_directory(&prefix, true) {
                        Some(ProcDirectory::Root) => prefix.clear(),
                        Some(ProcDirectory::Net) => {
                            prefix = ProcDirectory::Process(self.task.pid).path()
                        }
                        Some(directory) => prefix = directory.parent(self).path(),
                        None if self.proc_file(&prefix).is_some() => return Err(20),
                        None => return Err(2),
                    }
                }
                _ => {
                    prefix.push(b'/');
                    prefix.extend_from_slice(part);
                }
            }
        }
        if prefix.is_empty() || path.ends_with(b"/") {
            prefix.push(b'/');
        }
        Ok(Cow::Owned(prefix))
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
                    (b"fd", None, _) if follow || path.ends_with(b"/") || path.ends_with(b"/.") => {
                        Some(Directory(ProcDirectory::Fds(self.task.pid)))
                    }
                    (b"fd", Some(fd), None) => {
                        Some(Fd(self.task.pid, parse_id(fd)?.try_into().ok()?))
                    }
                    (b"stdin", None, _) if follow => Some(Fd(self.task.pid, 0)),
                    (b"stdout", None, _) if follow => Some(Fd(self.task.pid, 1)),
                    (b"stderr", None, _) if follow => Some(Fd(self.task.pid, 2)),
                    _ => None,
                };
            }
            b"proc" => {}
            _ => return None,
        }
        let Some(process) = components.next() else {
            return Some(Directory(ProcDirectory::Root));
        };
        if process == b"net" || (process == b"self" && components.clone().next() == Some(b"net")) {
            if process == b"self" {
                components.next();
            }
            return match (components.next(), components.next()) {
                (None, _) => Some(Directory(ProcDirectory::Net)),
                (Some(name), None) => {
                    let &(_, inode) = NET_FILES.iter().find(|&&(leaf, _)| leaf == name)?;
                    self.root_file(inode).map(ProcEntry::File)
                }
                _ => None,
            };
        }
        if process == b"sysvipc" {
            return match (components.next(), components.next()) {
                (None, _) => Some(Directory(ProcDirectory::Sysvipc)),
                (Some(name), None) => {
                    let &(_, table) = IPC_FILES.iter().find(|&&(leaf, _)| leaf == name)?;
                    Some(ProcEntry::File(ProcFile::Sysv(table)))
                }
                _ => None,
            };
        }
        if process == b"sys" {
            return match (components.next(), components.next(), components.next()) {
                (None, None, None) => Some(Directory(ProcDirectory::Sys)),
                (Some(b"fs"), None, None) => Some(Directory(ProcDirectory::SysFs)),
                (Some(b"kernel"), None, None) => Some(Directory(ProcDirectory::SysKernel)),
                (Some(directory), Some(name), None) => {
                    if directory == b"kernel"
                        && let Some(&(_, inode, field)) =
                            UTS_FILES.iter().find(|&&(leaf, _, _)| name == leaf)
                    {
                        return Some(ProcEntry::File(ProcFile::Uts { inode, field }));
                    }
                    let files = match directory {
                        b"fs" => SYS_FS_FILES,
                        b"kernel" => SYS_KERNEL_FILES,
                        _ => return None,
                    };
                    let &(_, inode, values) = files.iter().find(|&&(leaf, _, _)| name == leaf)?;
                    Some(ProcEntry::File(ProcFile::Sysctl { inode, values }))
                }
                _ => None,
            };
        }
        // /proc/self addresses the thread-group leader, even when the
        // calling thread has unshared its file table. A thread can also be
        // named directly by TID or through /proc/<pid>/task/<tid>.
        let mut target = match process {
            b"self" => self.task.pid,
            b"thread-self" => self.threads.tid(),
            name => parse_id(name)?,
        };
        let group = |tid| {
            if tid == self.task.pid || tid == self.threads.tid() {
                Some(self.task.pid)
            } else {
                self.task.rootfs.jobs.borrow().thread_group(tid)
            }
        };
        let pid = group(target)?;
        let mut thread = process == b"thread-self" || target != pid;
        let mut leaf = components.next();
        if leaf == Some(b"task") && !thread {
            let Some(name) = components.next() else {
                return Some(Directory(ProcDirectory::Tasks(pid)));
            };
            target = parse_id(name)?;
            if group(target) != Some(pid) {
                return None;
            }
            thread = true;
            leaf = components.next();
        }
        match (leaf, components.next(), components.next()) {
            (None, None, None) => Some(Directory(if thread {
                ProcDirectory::Thread(pid, target)
            } else if pid == self.task.pid {
                ProcDirectory::Process(pid)
            } else {
                ProcDirectory::Peer(pid)
            })),
            (Some(b"mounts"), None, None) if !thread && pid == self.task.pid => {
                Some(ProcEntry::File(ProcFile::Mounts))
            }
            (Some(b"mountinfo"), None, None) if !thread && pid == self.task.pid => {
                Some(ProcEntry::File(ProcFile::MountInfo))
            }
            (Some(b"fd"), None, None) => Some(Directory(ProcDirectory::Fds(target))),
            (Some(b"fdinfo"), None, None) => Some(Directory(ProcDirectory::FdInfo(target))),
            (Some(b"fdinfo"), Some(fd), None) => Some(ProcEntry::File(ProcFile::FdInfo {
                pid: target,
                fd: parse_id(fd)?.try_into().ok()?,
            })),
            (Some(b"fd"), Some(fd), None) => Some(Fd(target, parse_id(fd)?.try_into().ok()?)),
            _ => None,
        }
    }

    pub(super) fn proc_directory(&self, path: &[u8], follow: bool) -> Option<ProcDirectory> {
        match self.proc_entry(path, follow)? {
            ProcEntry::Directory(dir) => Some(dir),
            ProcEntry::File(_) | ProcEntry::Fd(..) => None,
        }
    }

    pub(super) fn proc_fd_file(&self, path: &[u8], follow: bool) -> Option<u64> {
        match self.proc_entry(path, follow)? {
            ProcEntry::Directory(_) | ProcEntry::File(_) => None,
            ProcEntry::Fd(tid, fd) => self.proc_descriptor(tid, fd),
        }
    }

    fn proc_fd_inode(tid: u64, fd: u32) -> u64 {
        FD_BASE + (tid << 16) + u64::from(fd)
    }

    fn proc_fd_info(&self, memory: &[u8], tid: u64, fd: u32) -> Result<String, ProcDataError> {
        let Some(file) = self.proc_descriptor(tid, fd) else {
            return Err(ProcDataError::Guest(2));
        };
        self.describe_fd(memory, tid, fd, file)
            .map_err(ProcDataError::Internal)
    }

    fn describe_fd(&self, memory: &[u8], tid: u64, fd: u32, file: u64) -> KernelResult<String> {
        let slot = self
            .files_for_thread(tid)
            .and_then(|table| table.get(&fd))
            .or_invariant("Missing live procfs descriptor")?;
        let mut flags = self.file_flags(memory, file)?;
        if slot.close_on_exec {
            flags |= super::O_CLOEXEC;
        }
        let position = match self.shared_file_states.get(&file) {
            Some(state) => state.position.get(),
            None => super::read_u64(memory, file + super::io::FILE_FIELD_12 as u64)?,
        };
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
        if let Some(key) = handle.lock_key()
            && let Some(state) = self.shared_file_states.get(&file)
        {
            let rootfs = self.task.rootfs;
            let jobs = rootfs.jobs.borrow();
            data.push_str(
                &rootfs
                    .record_locks
                    .fd_info(
                        key,
                        state,
                        &self
                            .files_for_thread(tid)
                            .or_invariant("Missing fdinfo table")?
                            .owner
                            .key,
                        |pid| jobs.ids(pid).is_some(),
                    )
                    .map_err(KernelError::Format)?,
            );
        }
        if let Some(super::EventFile::Process(handle)) = self.event_files.get(&file) {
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
        memory: &[u8],
        tid: u64,
        fd: u32,
        file: u64,
    ) -> Result<(FileMetadata, Option<Vec<u8>>), DiagnosticError> {
        let mode =
            super::read_u32(memory, file + super::io::FILE_FIELD_1 as u64).map_err(|error| {
                DiagnosticError::new(format!("Reading guest descriptor mode: {error}"))
            })? as u32;
        let read = u16::from(mode & super::FMODE_READ != 0) * 0o500;
        let write = u16::from(mode & super::FMODE_WRITE != 0) * 0o300;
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
        } else if matches!(handle.data, FileData::Input(_)) {
            // The source has no guest path. Keep its host path private.
            Some(b"/dev/stdin".to_vec())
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
                inode: Self::proc_fd_inode(tid, fd),
                mode: 0o120000 | read | write,
                owner: self.task.credentials.effective(),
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
            directory_entry(Cow::Borrowed(b"..".as_slice()), dir.parent(self)),
        ];
        if matches!(
            dir,
            ProcDirectory::Process(_) | ProcDirectory::Peer(_) | ProcDirectory::Thread(_, _)
        ) {
            entries.extend(TASK_FILES.iter().enumerate().map(|(index, &(name, _))| {
                DirectoryEntry {
                    name: Cow::Borrowed(name),
                    inode: dir.task_file_inode(index),
                    kind: 8, // DT_REG
                }
            }));
            entries.extend(links::entries(dir));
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
                    entries.extend(UTS_FILES.iter().map(|&(name, inode, _)| DirectoryEntry {
                        name: Cow::Borrowed(name),
                        inode,
                        kind: 8,
                    }));
                    SYS_KERNEL_FILES
                };
                entries.extend(files.iter().map(|&(name, inode, _)| DirectoryEntry {
                    name: Cow::Borrowed(name),
                    inode,
                    kind: 8, // DT_REG
                }));
            }
            ProcDirectory::Net => {
                entries.extend(NET_FILES.iter().map(|&(name, inode)| DirectoryEntry {
                    name: Cow::Borrowed(name),
                    inode,
                    kind: 8,
                }))
            }
            ProcDirectory::Sysvipc => {
                entries.extend(IPC_FILES.iter().map(|&(name, table)| DirectoryEntry {
                    name: Cow::Borrowed(name),
                    inode: table.inode(),
                    kind: 8, // DT_REG
                }));
            }
            ProcDirectory::Root => {
                entries.push(directory_entry(Cow::Borrowed(b"net"), ProcDirectory::Net));
                entries.push(directory_entry(Cow::Borrowed(b"sys"), ProcDirectory::Sys));
                entries.push(directory_entry(
                    Cow::Borrowed(b"sysvipc"),
                    ProcDirectory::Sysvipc,
                ));
                entries.extend(self.task.rootfs.jobs.borrow().visible_pids().map(|pid| {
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
            ProcDirectory::Process(pid) | ProcDirectory::Peer(pid) => {
                if matches!(dir, ProcDirectory::Process(_)) {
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
                }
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
                entries.extend(self.task.rootfs.jobs.borrow().thread_ids(pid).map(|tid| {
                    directory_entry(
                        Cow::Owned(tid.to_string().into_bytes()),
                        ProcDirectory::Thread(pid, tid),
                    )
                }));
                entries[2..].sort_unstable_by(|left, right| left.name.cmp(&right.name));
            }
            ProcDirectory::Thread(_, tid) => {
                entries.push(directory_entry(
                    Cow::Borrowed(b"fd"),
                    ProcDirectory::Fds(tid),
                ));
                entries.push(directory_entry(
                    Cow::Borrowed(b"fdinfo"),
                    ProcDirectory::FdInfo(tid),
                ));
            }
            ProcDirectory::Fds(tid) | ProcDirectory::FdInfo(tid) => {
                let info = matches!(dir, ProcDirectory::FdInfo(_));
                entries.extend(
                    self.files_for_thread(tid)
                        .into_iter()
                        .flat_map(|table| table.iter())
                        .filter(|(_, slot)| slot.file.is_some() && slot.file != self.control_file)
                        .map(|(&fd, _)| DirectoryEntry {
                            name: Cow::Owned(fd.to_string().into_bytes()),
                            inode: if info {
                                fdinfo_inode(tid, fd)
                            } else {
                                Self::proc_fd_inode(tid, fd)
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
