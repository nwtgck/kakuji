use std::cell::Cell;
use std::collections::BTreeMap;
use std::io::{self as host_io, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::FileExt as _;
use std::rc::Rc;

use crate::guest::io::GuestInput;
use crate::guest::memory::{
    MemoryFault, move_bytes, read_c_string, read_u32, read_u64, write_u16, write_u32, write_u64,
};
use crate::image::{Device, FileData};
use crate::kernel::{credentials, tmpfs::TempNode};
use anyhow::{Context as _, bail, ensure};

use super::super::address_space::{
    MAP_FIXED_NOREPLACE, MAP_PRIVATE, PAGE, PRIVATE_MEMORY_LIMIT, READ, WRITE,
};
use super::super::initramfs::{FileMetadata, GuestPath, WorkingDirectory};
use super::super::{
    DEFAULT_NOFILE, ElfLoader, FILE_TABLE_SIZE, PT_REGS_PC, PT_REGS_SP, Symbols, USER_STACK_BYTES,
    destination, translated,
};
use super::tcp_loopback::{SharedNetwork, TcpSocket};
use super::unix_socket::UnixSocketRegistry;
use super::{CpuProbe, UserString};

#[path = "async_io.rs"]
mod async_io;
#[path = "clock_syscalls.rs"]
mod clock_syscalls;
#[path = "vm_syscalls.rs"]
mod vm_syscalls;
use clock_syscalls::GuestClocks;
#[path = "cwd_syscall.rs"]
mod cwd_syscall;
use cwd_syscall::GuestCwd;
#[path = "descriptors.rs"]
mod descriptors;
#[path = "event_syscalls.rs"]
mod event_syscalls;
#[path = "interval_timer.rs"]
mod interval_timer;
#[path = "timerfd.rs"]
mod timerfd;
use crate::kernel::timer::IntervalTimer;
use descriptors::PipeEnd;
pub(super) use descriptors::{ControlIo, OpenFile};
pub(in crate::kernel) use descriptors::{FileState, Pipe};
use event_syscalls::EventFile;
pub(super) use process_syscalls::PID_MAX;
#[path = "pidfd.rs"]
mod pidfd;
#[path = "poll_syscall.rs"]
mod poll_syscall;
#[path = "posix_timer_syscalls.rs"]
mod posix_timer_syscalls;
#[path = "process_syscalls.rs"]
mod process_syscalls;
#[path = "procfs.rs"]
mod procfs;
#[path = "pty_syscalls.rs"]
mod pty_syscalls;
#[path = "resource_limits.rs"]
mod resource_limits;
#[path = "shm_syscalls.rs"]
mod shm_syscalls;
#[path = "signal_syscalls.rs"]
mod signal_syscalls;
pub(super) use signal_syscalls::Delivery;
#[path = "socket_receive.rs"]
mod socket_receive;
#[path = "socket_syscalls.rs"]
mod socket_syscalls;
pub(super) use socket_syscalls::Socket;
#[path = "mount_syscalls.rs"]
mod mount_syscalls;
#[path = "record_lock_syscalls.rs"]
mod record_lock_syscalls;
#[path = "statfs_syscalls.rs"]
mod statfs_syscalls;
#[path = "terminal_syscall.rs"]
mod terminal_syscall;
#[path = "threads.rs"]
mod threads;
#[path = "tmpfs_syscalls.rs"]
mod tmpfs_syscalls;
#[path = "transfer.rs"]
mod transfer;
#[path = "unix_socket_syscalls.rs"]
mod unix_socket_syscalls;
#[path = "xattr_syscalls.rs"]
mod xattr_syscalls;
pub(super) use poll_syscall::PollWait;
use process_syscalls::ChildProcess;
pub(super) use process_syscalls::ChildStart;
pub(super) use process_syscalls::ExecRequest;
pub(super) use threads::ThreadStop;
use threads::Threads;

#[allow(dead_code)]
mod generated {
    crate::artifacts::source!("syscalls.rs");
}

#[cfg(test)]
pub(super) use generated::numbers::SYS_BRK;
use generated::numbers::*;
pub(super) use generated::numbers::{
    SYS_EXIT, SYS_LSEEK, SYS_OPENAT, SYS_PRCTL, SYS_PRLIMIT64, SYS_RT_SIGRETURN, SYS_SCHED_YIELD,
    SYS_SYSINFO, SYS_TGKILL, SYS_TKILL,
};
#[cfg(test)]
pub(super) use generated::readdir::{
    LINUX_DIRENT64_FIELD_1, LINUX_DIRENT64_FIELD_2, LINUX_DIRENT64_FIELD_4,
};
#[cfg(test)]
pub(super) use generated::stat::{STAT_FIELD_1, STAT_FIELD_2, STAT_FIELD_8, STAT_SIZE};
use generated::{
    SYS_CALL_TABLE, WEAK_RSEQ, arch, clock, cwd, entry, exec_svc, exit, fork, futex, io, iter,
    limit, mmap, mprotect, mremap, msync, open, poll, random, readdir, sched, signal, stat, statfs,
    time, unimplemented, util, utimes, vma,
};

pub(super) fn name_of(number: u64) -> anyhow::Result<&'static str> {
    SYS_CALL_TABLE
        .get(usize::try_from(number)?)
        .copied()
        .context("Unknown Linux syscall table entry")
}

pub(super) fn table_size() -> u32 {
    SYS_CALL_TABLE.len() as u32
}

pub(super) fn short_name(number: u32) -> Option<&'static str> {
    SYS_CALL_TABLE
        .get(number as usize)?
        .strip_prefix("__arm64_sys_")
        .filter(|name| *name != "ni_syscall")
}

fn dispatch(
    memory: &mut [u8],
    symbols: &Symbols,
    loader: &mut SyscallContext<'_, '_>,
    target: u64,
    regs: u64,
) -> anyhow::Result<u64> {
    let index = target
        .checked_sub(1)
        .context("Null Linux syscall table entry")?;
    ensure!(
        index < SYS_CALL_TABLE.len() as u64,
        "Unknown Linux syscall table entry"
    );
    match index {
        SYS_BRK => mmap::__arm64_sys_brk(memory, symbols, loader, regs),
        SYS_MMAP => arch::__arm64_sys_mmap(memory, symbols, loader, regs),
        SYS_MUNMAP => mmap::__arm64_sys_munmap(memory, symbols, loader, regs),
        SYS_MPROTECT => mprotect::__arm64_sys_mprotect(memory, symbols, loader, regs),
        SYS_MREMAP => mremap::__arm64_sys_mremap(memory, symbols, loader, regs),
        SYS_MSYNC => msync::__arm64_sys_msync(memory, symbols, loader, regs),
        SYS_MADVISE => loader.madvise(memory, regs),
        SYS_SHMGET | SYS_SHMAT | SYS_SHMDT | SYS_SHMCTL => loader.shm_call(memory, regs, index),
        SYS_SET_TID_ADDRESS => fork::__arm64_sys_set_tid_address(memory, symbols, loader, regs),
        SYS_CLONE => fork::__arm64_sys_clone(memory, symbols, loader, regs),
        SYS_CLONE3 => fork::__arm64_sys_clone3(memory, symbols, loader, regs),
        SYS_WAITID => exit::__arm64_sys_waitid(memory, symbols, loader, regs),
        SYS_PIDFD_OPEN => loader.pidfd_open(memory, regs),
        SYS_PIDFD_SEND_SIGNAL => loader.pidfd_send_signal(memory, regs),
        SYS_WAIT4 => exit::__arm64_sys_wait4(memory, symbols, loader, regs),
        SYS_EXECVE => exec_svc::__arm64_sys_execve(memory, symbols, loader, regs),
        SYS_SET_ROBUST_LIST => futex::__arm64_sys_set_robust_list(memory, symbols, loader, regs),
        SYS_FUTEX => futex::__arm64_sys_futex(memory, symbols, loader, regs),
        SYS_PRLIMIT64 => {
            let result = limit::__arm64_sys_prlimit64(memory, symbols, loader, regs)?;
            // Linux installs the new limit before copying out the old one,
            // so even a final EFAULT may have changed the target.
            loader.finish_prlimit(memory)?;
            Ok(result)
        }
        SYS_GETRLIMIT | SYS_SETRLIMIT => {
            let result = loader.legacy_rlimit(memory, symbols, regs, index)?;
            if result == 0 && index == SYS_SETRLIMIT {
                loader.update_signal_limits(memory)?;
            }
            Ok(result)
        }
        SYS_GETPID => limit::__arm64_sys_getpid(memory, symbols, loader, regs),
        SYS_GETPPID => Ok(loader.task.rootfs.jobs.borrow().parent(loader.task.pid)),
        SYS_GETCPU => loader.get_cpu(memory, regs),
        SYS_GETPGID | SYS_GETSID | SYS_SETPGID | SYS_SETSID => {
            loader.process_group_call(memory, regs, index)
        }
        SYS_TGKILL => signal::__arm64_sys_tgkill(memory, symbols, loader, regs),
        SYS_TKILL => signal::__arm64_sys_tkill(memory, symbols, loader, regs),
        SYS_KILL => loader.kill(memory, regs),
        SYS_GETTID => limit::__arm64_sys_gettid(memory, symbols, loader, regs),
        SYS_GETUID => limit::__arm64_sys_getuid(memory, symbols, loader, regs),
        SYS_GETEUID => limit::__arm64_sys_geteuid(memory, symbols, loader, regs),
        SYS_GETGID => limit::__arm64_sys_getgid(memory, symbols, loader, regs),
        SYS_GETEGID => limit::__arm64_sys_getegid(memory, symbols, loader, regs),
        SYS_GETRESUID => loader.get_res_ids(memory, symbols, regs, false),
        SYS_GETRESGID => loader.get_res_ids(memory, symbols, regs, true),
        SYS_SETUID | SYS_SETGID | SYS_SETREUID | SYS_SETREGID | SYS_SETRESUID | SYS_SETRESGID => {
            loader.set_ids(memory, regs, index)
        }
        SYS_SETGROUPS | SYS_GETGROUPS => loader.group_list(memory, regs, index == SYS_SETGROUPS),
        SYS_CAPGET | SYS_CAPSET => loader.capability_call(memory, regs, index == SYS_CAPSET),
        SYS_SCHED_YIELD => Ok(0),
        SYS_SCHED_GET_PRIORITY_MIN => {
            sched::__arm64_sys_sched_get_priority_min(memory, symbols, loader, regs)
        }
        SYS_SCHED_GET_PRIORITY_MAX => {
            sched::__arm64_sys_sched_get_priority_max(memory, symbols, loader, regs)
        }
        SYS_SCHED_GETSCHEDULER
        | SYS_SCHED_GETPARAM
        | SYS_SCHED_GETAFFINITY
        | SYS_SCHED_SETAFFINITY => loader.scheduler_call(memory, regs, index),
        SYS_NEWUNAME => {
            let address = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)?;
            let name = super::super::initramfs::guest_uts_name()?;
            Ok(if loader.store_user(address, &name)? == 0 {
                0
            } else {
                -14i64 as u64
            })
        }
        SYS_CLOCK_GETTIME => clock::__arm64_sys_clock_gettime(memory, symbols, loader, regs),
        SYS_CLOCK_GETRES => clock::__arm64_sys_clock_getres(memory, symbols, loader, regs),
        SYS_NANOSLEEP | SYS_CLOCK_NANOSLEEP => {
            loader.sleep_call(memory, regs, index == SYS_CLOCK_NANOSLEEP)
        }
        SYS_TIMER_CREATE | SYS_TIMER_GETTIME | SYS_TIMER_GETOVERRUN | SYS_TIMER_SETTIME
        | SYS_TIMER_DELETE => loader.posix_timer_call(memory, index, regs),
        SYS_SETITIMER | SYS_GETITIMER => {
            loader.interval_timer(memory, regs, index == SYS_SETITIMER)
        }
        SYS_GETTIMEOFDAY => time::__arm64_sys_gettimeofday(memory, symbols, loader, regs),
        SYS_SYSINFO => loader.system_info(memory, regs),
        SYS_GETRUSAGE => limit::__arm64_sys_getrusage(memory, symbols, loader, regs),
        SYS_PRCTL => loader.process_control(memory, regs),
        SYS_GETCWD if loader.working_directory.path(loader.task.rootfs).is_none() => {
            Ok(-2i64 as u64) // ENOENT
        }
        SYS_GETCWD => cwd::__arm64_sys_getcwd(memory, symbols, loader, regs),
        SYS_CHDIR | SYS_FCHDIR => loader.change_directory(memory, regs, index == SYS_FCHDIR),
        SYS_GETRANDOM => random::__arm64_sys_getrandom(memory, symbols, loader, regs),
        SYS_RSEQ if WEAK_RSEQ => unimplemented::__arm64_sys_rseq(memory, symbols, loader, regs),
        SYS_TIMERFD_CREATE | SYS_TIMERFD_SETTIME | SYS_TIMERFD_GETTIME => {
            loader.timerfd_call(memory, index, regs)
        }
        SYS_INOTIFY_INIT1 | SYS_INOTIFY_ADD_WATCH | SYS_INOTIFY_RM_WATCH => {
            loader.inotify_call(memory, index, regs)
        }
        SYS_EVENTFD2 | SYS_SIGNALFD4 | SYS_EPOLL_CREATE1 | SYS_EPOLL_CTL | SYS_EPOLL_PWAIT
        | SYS_EPOLL_PWAIT2 => loader.event_syscall(memory, index, regs),
        SYS_SOCKET | SYS_SOCKETPAIR | SYS_BIND | SYS_LISTEN | SYS_CONNECT | SYS_ACCEPT
        | SYS_ACCEPT4 | SYS_GETSOCKNAME | SYS_GETPEERNAME | SYS_GETSOCKOPT | SYS_SETSOCKOPT
        | SYS_SHUTDOWN | SYS_SENDMSG | SYS_RECVMSG | SYS_SENDTO | SYS_RECVFROM | SYS_SENDMMSG => {
            loader.socket_call(memory, index, regs)
        }
        SYS_MOUNT | SYS_UMOUNT => loader.mount_call(memory, regs, index),
        SYS_SYMLINKAT => loader.symlink_at(memory, regs),
        SYS_LINKAT => loader.link_at(memory, regs),
        SYS_READLINKAT => stat::__arm64_sys_readlinkat(memory, symbols, loader, regs),
        SYS_STATFS => statfs::__arm64_sys_statfs(memory, symbols, loader, regs),
        SYS_FSTATFS => statfs::__arm64_sys_fstatfs(memory, symbols, loader, regs),
        SYS_NEWFSTAT => stat::__arm64_sys_newfstat(memory, symbols, loader, regs),
        SYS_NEWFSTATAT => stat::__arm64_sys_newfstatat(memory, symbols, loader, regs),
        SYS_FACCESSAT => open::__arm64_sys_faccessat(memory, symbols, loader, regs),
        SYS_FACCESSAT2 => {
            // Both Linux entry points call do_faccessat. The older syscall
            // supplies zero flags while faccessat2 takes them from x3.
            let result = open::do_faccessat(
                memory,
                symbols,
                loader,
                read_u32(memory, regs)?,
                read_u64(memory, regs + 8)?,
                read_u32(memory, regs + 16)?,
                read_u32(memory, regs + 24)?,
            )?;
            Ok(i64::from(result as i32) as u64)
        }
        SYS_TRUNCATE => open::__arm64_sys_truncate(memory, symbols, loader, regs),
        SYS_UTIMENSAT => utimes::__arm64_sys_utimensat(memory, symbols, loader, regs),
        SYS_OPENAT => open::__arm64_sys_openat(memory, symbols, loader, regs),
        SYS_CLOSE => open::__arm64_sys_close(memory, symbols, loader, regs),
        SYS_READ => io::__arm64_sys_read(memory, symbols, loader, regs),
        SYS_READV | SYS_WRITEV | SYS_PREADV | SYS_PWRITEV | SYS_PREADV2 | SYS_PWRITEV2 => {
            loader.vectored_io(memory, symbols, regs, index)
        }
        SYS_WRITE if loader.temporary_fd(memory, regs)? => {
            loader.temporary_file_call(memory, symbols, index, regs)
        }
        SYS_WRITE => io::__arm64_sys_write(memory, symbols, loader, regs),
        SYS_PREAD64 => io::__arm64_sys_pread64(memory, symbols, loader, regs),
        SYS_FADVISE64_64 => loader.fadvise(memory, regs),
        // The guest has no block-device writeback. Never invoke a
        // host-wide sync on behalf of a guest.
        SYS_SYNC => Ok(0),
        SYS_SYNCFS => loader.sync_filesystem(memory, regs),
        SYS_PWRITE64 | SYS_FSYNC | SYS_FDATASYNC | SYS_FTRUNCATE | SYS_FALLOCATE => {
            loader.temporary_file_call(memory, symbols, index, regs)
        }
        SYS_MKDIRAT | SYS_MKNODAT | SYS_UNLINKAT => loader.temporary_path_call(memory, index, regs),
        SYS_FCHMOD | SYS_FCHMODAT | SYS_FCHMODAT2 | SYS_FCHOWN | SYS_FCHOWNAT => {
            loader.change_file_attributes(memory, index, regs)
        }
        SYS_SETXATTR | SYS_LSETXATTR | SYS_FSETXATTR | SYS_SETXATTRAT | SYS_GETXATTR
        | SYS_LGETXATTR | SYS_FGETXATTR | SYS_GETXATTRAT | SYS_LISTXATTR | SYS_LLISTXATTR
        | SYS_FLISTXATTR | SYS_LISTXATTRAT | SYS_REMOVEXATTR | SYS_LREMOVEXATTR
        | SYS_FREMOVEXATTR | SYS_REMOVEXATTRAT => loader.xattr_call(memory, index, regs),
        SYS_FLOCK => loader.flock(memory, regs),
        SYS_MEMFD_CREATE => loader.memfd_create(memory, regs),
        SYS_RENAMEAT | SYS_RENAMEAT2 => {
            loader.temporary_rename(memory, regs, index == SYS_RENAMEAT2)
        }
        SYS_UMASK => loader.set_umask(memory, regs),
        SYS_TEE => loader.tee(memory, regs),
        SYS_COPY_FILE_RANGE | SYS_SENDFILE64 | SYS_SPLICE => {
            loader.transfer(memory, symbols, regs, index)
        }
        SYS_LSEEK => io::__arm64_sys_lseek(memory, symbols, loader, regs),
        SYS_GETDENTS64 => readdir::__arm64_sys_getdents64(memory, symbols, loader, regs),
        SYS_FCNTL => loader.fcntl(memory, regs),
        SYS_IOCTL => loader.ioctl(memory, regs),
        SYS_PIPE2 | SYS_DUP | SYS_DUP3 | SYS_CLOSE_RANGE => {
            loader.descriptor_call(memory, index, regs)
        }
        SYS_RT_SIGACTION => {
            let result = signal::__arm64_sys_rt_sigaction(memory, symbols, loader, regs)?;
            if result == 0 && loader.has_posix_timers && read_u64(memory, regs + 8)? != 0 {
                loader.resume_timer_signals(memory, read_u32(memory, regs)? as u8)?;
            }
            Ok(result)
        }
        SYS_RT_SIGPROCMASK => signal::__arm64_sys_rt_sigprocmask(memory, symbols, loader, regs),
        SYS_RT_SIGTIMEDWAIT => signal::__arm64_sys_rt_sigtimedwait(memory, symbols, loader, regs),
        SYS_RT_SIGPENDING => loader.signal_pending(memory, regs),
        SYS_RT_SIGSUSPEND => loader.suspend_for_signal(memory, regs),
        SYS_SIGALTSTACK => signal::__arm64_sys_sigaltstack(memory, symbols, loader, regs),
        SYS_PPOLL => loader.ppoll(memory, symbols, regs),
        SYS_PSELECT6 => loader.pselect(memory, regs),
        SYS_EXIT_GROUP => exit::__arm64_sys_exit_group(memory, symbols, loader, regs),
        SYS_EXIT => exit::__arm64_sys_exit(memory, symbols, loader, regs),
        _ => Ok(-38i64 as u64),
    }
}

const STACK_GUARD_GAP: u64 = 256 * PAGE as u64;
const DEFAULT_MMAP_MIN_ADDR: u64 = PAGE as u64;
const DEFAULT_MAX_MAP_COUNT: u32 = 65530;
const REGISTER_BYTES: u64 = 31 * 8;
const AT_FDCWD: i32 = -100;
const AT_EMPTY_PATH: u64 = 0x1000;
const DCACHE_SYMLINK_TYPE: u32 = 3 << 20;
const LOOKUP_FOLLOW: u64 = 1;
const LOOKUP_EMPTY: u64 = 1 << 3;
const MAY_WRITE: u64 = 2;
const O_CREAT: u64 = 0x40;
const O_EXCL: u64 = 0x80;
const O_DIRECTORY: u64 = 0x4000;
const O_DIRECT: u32 = 1 << 16; // Linux arm64
const O_NOFOLLOW: u64 = 0x8000;
const O_CLOEXEC: u64 = 0x80000;
const O_PATH: u64 = 0x200000;
const O_NONBLOCK: u32 = 0x800;
const O_ASYNC: u64 = 0x2000;
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_GETLK: u64 = 5;
const F_SETLK: u64 = 6;
const F_SETLKW: u64 = 7;
const F_SETOWN: u64 = 8;
const F_GETOWN: u64 = 9;
const F_SETOWN_EX: u64 = 15;
const F_GETOWN_EX: u64 = 16;
const F_OFD_GETLK: u64 = 36;
const F_OFD_SETLK: u64 = 37;
const F_OFD_SETLKW: u64 = 38;
const F_SETPIPE_SZ: u64 = 1031;
const F_GETPIPE_SZ: u64 = 1032;
const S_IFMT: u16 = 0o170000;
const S_IFLNK: u16 = 0o120000;
const S_IFREG: u16 = 0o100000;
const S_IFDIR: u16 = 0o040000;
const S_IFIFO: u16 = 0o010000;
const S_IFCHR: u16 = 0o020000;
const FMODE_READ: u32 = 1;
const FMODE_WRITE: u32 = 1 << 1;
const FMODE_LSEEK: u32 = 1 << 2;
const FMODE_PREAD: u32 = 1 << 3;
const FMODE_PWRITE: u32 = 1 << 4;
const FMODE_PATH: u32 = 1 << 14;
const FMODE_ATOMIC_POS: u32 = 1 << 15;
const FMODE_CAN_READ: u32 = 1 << 17;
const FMODE_CAN_WRITE: u32 = 1 << 18;
const FMODE_STREAM: u32 = 1 << 21;
const READ_GUEST_FILE: u64 = 1;
const SEEK_GUEST_FILE: u64 = 2;
const WRITE_GUEST_STREAM: u64 = 3;
const POLL_GUEST_STREAM: u64 = 4;
const ARM64_PREEMPT_ENABLED: u64 = 1 << 32;
#[cfg(test)]
pub(super) const INITIAL_TID: u64 = 1;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stream {
    Input,
    Output,
    Error,
    Terminal,
}

struct PathScratch {
    access_cred: u64,
    filename: u64,
    bytes: u64,
    dentry: u64,
    inode: u64,
    inode_ops: u64,
    mount: u64,
}

struct ActivePath {
    // Pure stat/access lookups do not allocate private image inodes.
    image: Option<Vec<u8>>,
    metadata: FileMetadata,
    link: Option<Vec<u8>>,
    temporary: Option<Rc<TempNode>>,
}

impl ActivePath {
    fn writable_node(
        &self,
        rootfs: &crate::kernel::initramfs::Rootfs,
    ) -> Result<Option<Rc<TempNode>>, i32> {
        if let Some(name) = &self.image {
            return rootfs.image_node(name);
        }
        Ok(self.temporary.clone())
    }
}

struct Descriptor {
    file: Option<u64>,
    close_on_exec: bool,
}

#[derive(Debug, thiserror::Error)]
#[error("Guest exited with status {0}")]
pub(super) struct GuestExit(pub(super) u8);

pub(super) struct SyscallContext<'a, 'image> {
    pub(super) task: &'a mut ElfLoader<'image>,
    pub(super) cpu: &'a mut CpuProbe,
    pub(super) layout: procfs::ExecLayout,
    scratch: PathScratch,
    transfer_scratch: Option<transfer::Scratch>,
    name_live: bool,
    path: Option<ActivePath>,
    files: BTreeMap<u32, Descriptor>,
    pipes: BTreeMap<u64, Rc<PipeEnd>>,
    fifo_waiters: BTreeMap<u64, tmpfs_syscalls::FifoOpen>,
    receives: BTreeMap<u64, socket_receive::PendingReceive<'image>>,
    pub(super) sockets: BTreeMap<u64, Rc<Socket<'image>>>,
    pub(super) async_io: Rc<async_io::AsyncIo<'image>>,
    pub(super) epolls: Rc<event_syscalls::EpollSet<'image>>,
    pub(super) unix_sockets: Rc<UnixSocketRegistry<'image>>,
    event_files: BTreeMap<u64, EventFile<'image>>,
    pub(super) network: Option<SharedNetwork>,
    shared_file_states: BTreeMap<u64, Rc<FileState>>,
    stream_files: BTreeMap<u64, Rc<Stream>>,
    stream_operations: u64,
    zero_operations: u64,
    control_file: Option<u64>,
    control: Vec<u8>,
    pub(super) stdin: Option<GuestInput>,
    #[cfg(test)]
    pub(super) stdout: Vec<u8>,
    #[cfg(test)]
    pub(super) stderr: Vec<u8>,
    vma_scratch: u64,
    msync_file: u64,
    tlb_gather: Option<u64>,
    resource_limits: u64,
    limit_task_lock: bool,
    limit_target: Option<resource_limits::Target>,
    sighand: u64,
    signal_locked: bool,
    thread_signal: Option<signal_syscalls::ThreadSignal>,
    signal_trampoline: Option<u64>,
    pub(super) alarm: IntervalTimer,
    pub(super) cpu_timers: interval_timer::CpuTimers,
    // Skip the job table lookup on the hot path for processes without timers.
    has_posix_timers: bool,
    pub(super) children: BTreeMap<u64, ChildProcess>,
    pub(super) reaped_usage: process_syscalls::ResourceUsage,
    pending_child: Option<u64>,
    child_task: Option<u64>,
    pub(super) next_pid: Rc<Cell<u64>>,
    pub(super) threads: Threads,
    pid_namespace: u64,
    pending_exec: Option<ExecRequest>,
    pending_proc: Option<procfs::DeferredSnapshot>,
    pub(super) waiting: bool,
    pub(super) poll_wait: PollWait,
    immediate_poll: u64,
    pub(super) umask: u16,
    reaped_status: Option<u8>,
    pub(super) clocks: GuestClocks,
    pub(super) guest_usage: (u64, u64, u16),
    cwd: GuestCwd,
    access_override: bool,
    pub(super) working_directory: WorkingDirectory,
}

impl<'a, 'image> SyscallContext<'a, 'image> {
    pub(super) fn events(&self) -> super::Events<'image> {
        super::Events {
            log: self
                .task
                .rootfs
                .event_log
                .as_ref()
                .filter(|log| log.enabled()),
            pid: self.task.pid,
            tid: self.threads.tid(),
        }
    }

    pub(super) fn new(
        task: &'a mut ElfLoader<'image>,
        cpu: &'a mut CpuProbe,
        memory: &mut [u8],
        symbols: &mut Symbols,
    ) -> anyhow::Result<Self> {
        ensure!(
            task.exec_finalized,
            "Guest exec must finish before starting syscall dispatch"
        );
        ensure!(
            entry::PT_REGS_SIZE == mmap::PT_REGS_SIZE
                && entry::PT_REGS_SIZE == stat::PT_REGS_SIZE
                && entry::PT_REGS_SIZE == statfs::PT_REGS_SIZE
                && entry::PT_REGS_FIELD_1 == statfs::PT_REGS_FIELD_1
                && stat::PATH_FIELD_1 == statfs::PATH_FIELD_1
                && stat::FILE_FIELD_10 == statfs::FILE_FIELD_10
                && entry::PT_REGS_SIZE == open::PT_REGS_SIZE
                && entry::PT_REGS_SIZE == utimes::PT_REGS_SIZE
                && entry::PT_REGS_SIZE == io::PT_REGS_SIZE
                && entry::PT_REGS_SIZE == arch::PT_REGS_SIZE
                && entry::PT_REGS_SIZE == mprotect::PT_REGS_SIZE
                && entry::PT_REGS_SIZE == fork::PT_REGS_SIZE
                && entry::PT_REGS_SIZE == futex::PT_REGS_SIZE
                && entry::PT_REGS_FIELD_0 == 0
                && entry::PT_REGS_FIELD_1 == mmap::PT_REGS_FIELD_1
                && entry::PT_REGS_FIELD_1 == stat::PT_REGS_FIELD_1
                && entry::PT_REGS_FIELD_1 == open::PT_REGS_FIELD_1
                && entry::PT_REGS_FIELD_1 == utimes::PT_REGS_FIELD_1
                && stat::PATH_FIELD_1 == utimes::PATH_FIELD_1
                && stat::FILE_FIELD_10 == utimes::FILE_FIELD_10
                && time::TIMESPEC64_SIZE == utimes::TIMESPEC64_SIZE
                && entry::PT_REGS_FIELD_1 == io::PT_REGS_FIELD_1
                && stat::PATH_FIELD_1 == open::PATH_FIELD_1
                && stat::DENTRY_FIELD_5 == open::DENTRY_FIELD_5
                && open::TASK_STRUCT_FIELD_86 == translated::TASK_STRUCT_FIELD_86
                && io::FILE_SIZE == translated::FILE_SIZE
                && stat::FILE_SIZE == translated::FILE_SIZE
                && io::FILE_FIELD_2 == translated::FILE_FIELD_2
                && io::FILE_OPERATIONS_SIZE == translated::FILE_OPERATIONS_SIZE
                && fork::TASK_STRUCT_SIZE == translated::TASK_STRUCT_SIZE
                && futex::TASK_STRUCT_SIZE == translated::TASK_STRUCT_SIZE
                && limit::TASK_STRUCT_SIZE == translated::TASK_STRUCT_SIZE
                && limit::SIGNAL_STRUCT_FIELD_54 == mmap::SIGNAL_STRUCT_FIELD_54
                && limit::RLIMIT_SIZE == mmap::RLIMIT_SIZE
                && random::IOV_ITER_SIZE == iter::IOV_ITER_SIZE
                && random::IOV_ITER_FIELD_4 == iter::IOV_ITER_FIELD_4
                && mmap::ANON_5_SIZE == translated::ANON_12_SIZE
                && mmap::ANON_5_SIZE == util::ANON_18_SIZE
                && mmap::ANON_5_SIZE == vma::ANON_2_SIZE
                && mmap::ANON_5_SIZE == mprotect::ANON_27_SIZE
                && mmap::ANON_5_SIZE == mremap::ANON_4_SIZE
                && mmap::VM_AREA_STRUCT_SIZE == mremap::VM_AREA_STRUCT_SIZE
                && mmap::VM_AREA_STRUCT_FIELD_3 == mremap::VM_AREA_STRUCT_FIELD_3
                && mprotect::ANON_FIELD_1 == mremap::ANON_FIELD_1
                && msync::TASK_STRUCT_FIELD_42 == translated::TASK_STRUCT_FIELD_42
                && msync::ANON_18_FIELD_12 == translated::ANON_12_FIELD_12
                && msync::VM_AREA_STRUCT_SIZE == mmap::VM_AREA_STRUCT_SIZE
                && msync::VM_AREA_STRUCT_FIELD_3 == mmap::VM_AREA_STRUCT_FIELD_3
                && msync::ANON_15_FIELD_1 == mprotect::ANON_FIELD_1
                && mmap::MA_STATE_FIELD_1 == vma::MA_STATE_FIELD_1
                && mmap::MA_STATE_FIELD_1 == mprotect::MA_STATE_FIELD_1
                && mmap::MA_STATE_FIELD_2 == mprotect::MA_STATE_FIELD_2
                && mmap::VM_AREA_STRUCT_SIZE == mprotect::VM_AREA_STRUCT_SIZE
                && mmap::VM_AREA_STRUCT_FIELD_3 == mprotect::VM_AREA_STRUCT_FIELD_3
                && mmap::ANON_5_FIELD_33 == translated::ANON_12_FIELD_33
                && mmap::TASK_STRUCT_FIELD_42 == translated::TASK_STRUCT_FIELD_42,
            "Mismatched kernel layouts in exec and syscall compilation units"
        );
        let table = task.arena.allocate(SYS_CALL_TABLE.len() * 8)?;
        symbols.0.insert("sys_call_table", table);
        for index in 0..SYS_CALL_TABLE.len() as u64 {
            write_u64(memory, table + index * 8, index + 1)?;
        }

        for (name, bytes) in [
            ("__arm64_sys_brk.frame", mmap::__ARM64_SYS_BRK_FRAME_BYTES),
            ("do_readlinkat.frame", stat::DO_READLINKAT_FRAME_BYTES),
            (
                "__arm64_sys_newfstat.frame",
                stat::__ARM64_SYS_NEWFSTAT_FRAME_BYTES,
            ),
            (
                "__arm64_sys_newfstatat.frame",
                stat::__ARM64_SYS_NEWFSTATAT_FRAME_BYTES,
            ),
            (
                "__arm64_sys_statfs.frame",
                statfs::__ARM64_SYS_STATFS_FRAME_BYTES,
            ),
            (
                "__arm64_sys_fstatfs.frame",
                statfs::__ARM64_SYS_FSTATFS_FRAME_BYTES,
            ),
            ("user_statfs.frame", statfs::USER_STATFS_FRAME_BYTES),
            (
                "do_statfs_native.frame",
                statfs::DO_STATFS_NATIVE_FRAME_BYTES,
            ),
            ("cp_new_stat.frame", stat::CP_NEW_STAT_FRAME_BYTES),
            ("vfs_statx.frame", stat::VFS_STATX_FRAME_BYTES),
            ("ksys_truncate.frame", open::KSYS_TRUNCATE_FRAME_BYTES),
            (
                "__arm64_sys_utimensat.frame",
                utimes::__ARM64_SYS_UTIMENSAT_FRAME_BYTES,
            ),
            ("do_utimes.frame", utimes::DO_UTIMES_FRAME_BYTES),
            ("do_faccessat.frame", open::DO_FACCESSAT_FRAME_BYTES),
            ("do_sys_open.frame", open::DO_SYS_OPEN_FRAME_BYTES),
            ("do_sys_openat2.frame", open::DO_SYS_OPENAT2_FRAME_BYTES),
            ("ksys_read.frame", io::KSYS_READ_FRAME_BYTES),
            ("ksys_pread64.frame", io::KSYS_PREAD64_FRAME_BYTES),
            ("vfs_read.frame", io::VFS_READ_FRAME_BYTES),
            ("ksys_write.frame", io::KSYS_WRITE_FRAME_BYTES),
            ("vfs_write.frame", io::VFS_WRITE_FRAME_BYTES),
            (
                "__arm64_sys_sendfile64.frame",
                io::__ARM64_SYS_SENDFILE64_FRAME_BYTES,
            ),
            (
                "__arm64_sys_splice.frame",
                generated::splice::__ARM64_SYS_SPLICE_FRAME_BYTES,
            ),
            ("do_sendfile.frame", io::DO_SENDFILE_FRAME_BYTES),
            (
                "__arm64_sys_copy_file_range.frame",
                io::__ARM64_SYS_COPY_FILE_RANGE_FRAME_BYTES,
            ),
            (
                "vfs_copy_file_range.frame",
                io::VFS_COPY_FILE_RANGE_FRAME_BYTES,
            ),
            ("do_mmap.frame", mmap::DO_MMAP_FRAME_BYTES),
            ("vm_mmap_pgoff.frame", util::VM_MMAP_PGOFF_FRAME_BYTES),
            ("__vm_munmap.frame", vma::__VM_MUNMAP_FRAME_BYTES),
            (
                "__arm64_sys_mremap.frame",
                mremap::__ARM64_SYS_MREMAP_FRAME_BYTES,
            ),
            ("check_prep_vma.frame", mremap::CHECK_PREP_VMA_FRAME_BYTES),
            ("mremap::check_prep_vma.__already_done", 1),
            (
                "__arm64_sys_mprotect.frame",
                mprotect::__ARM64_SYS_MPROTECT_FRAME_BYTES,
            ),
            (
                "__arm64_sys_getrusage.frame",
                limit::__ARM64_SYS_GETRUSAGE_FRAME_BYTES,
            ),
            (
                "__arm64_sys_prlimit64.frame",
                limit::__ARM64_SYS_PRLIMIT64_FRAME_BYTES,
            ),
            (
                "__arm64_sys_getrandom.frame",
                random::__ARM64_SYS_GETRANDOM_FRAME_BYTES,
            ),
            (
                "__arm64_sys_clock_gettime.frame",
                clock::__ARM64_SYS_CLOCK_GETTIME_FRAME_BYTES,
            ),
            (
                "__arm64_sys_clock_getres.frame",
                clock::__ARM64_SYS_CLOCK_GETRES_FRAME_BYTES,
            ),
            ("put_timespec64.frame", time::PUT_TIMESPEC64_FRAME_BYTES),
            ("get_timespec64.frame", time::GET_TIMESPEC64_FRAME_BYTES),
            (
                "__arm64_sys_gettimeofday.frame",
                time::__ARM64_SYS_GETTIMEOFDAY_FRAME_BYTES,
            ),
            (
                "__arm64_sys_futex.frame",
                futex::__ARM64_SYS_FUTEX_FRAME_BYTES,
            ),
            ("do_futex.frame", futex::DO_FUTEX_FRAME_BYTES),
            (
                "__arm64_sys_getcwd.frame",
                cwd::__ARM64_SYS_GETCWD_FRAME_BYTES,
            ),
            (
                "__arm64_sys_getdents64.frame",
                readdir::__ARM64_SYS_GETDENTS64_FRAME_BYTES,
            ),
            ("filldir64", 8),
            (
                "__arm64_sys_rt_sigaction.frame",
                signal::__ARM64_SYS_RT_SIGACTION_FRAME_BYTES,
            ),
            ("do_tkill.frame", signal::DO_TKILL_FRAME_BYTES),
            ("do_sigaction.frame", signal::DO_SIGACTION_FRAME_BYTES),
            (
                "__arm64_sys_rt_sigprocmask.frame",
                signal::__ARM64_SYS_RT_SIGPROCMASK_FRAME_BYTES,
            ),
            (
                "__arm64_sys_rt_sigtimedwait.frame",
                signal::__ARM64_SYS_RT_SIGTIMEDWAIT_FRAME_BYTES,
            ),
            ("sigprocmask.frame", signal::SIGPROCMASK_FRAME_BYTES),
            (
                "__set_task_blocked.frame",
                signal::__SET_TASK_BLOCKED_FRAME_BYTES,
            ),
            (
                "__arm64_sys_sigaltstack.frame",
                signal::__ARM64_SYS_SIGALTSTACK_FRAME_BYTES,
            ),
            (
                "__arm64_sys_ppoll.frame",
                poll::__ARM64_SYS_PPOLL_FRAME_BYTES,
            ),
            ("do_sys_poll.frame", poll::DO_SYS_POLL_FRAME_BYTES),
            ("__pollwait", 8),
            (
                "__arm64_sys_clone.frame",
                fork::__ARM64_SYS_CLONE_FRAME_BYTES,
            ),
            (
                "__arm64_sys_clone3.frame",
                fork::__ARM64_SYS_CLONE3_FRAME_BYTES,
            ),
            (
                "copy_clone_args_from_user.frame",
                fork::COPY_CLONE_ARGS_FROM_USER_FRAME_BYTES,
            ),
            ("kernel_clone.frame", fork::KERNEL_CLONE_FRAME_BYTES),
            ("fork::init_completion.__key", 8),
            (
                "__arm64_sys_wait4.frame",
                exit::__ARM64_SYS_WAIT4_FRAME_BYTES,
            ),
            (
                "__arm64_sys_waitid.frame",
                exit::__ARM64_SYS_WAITID_FRAME_BYTES,
            ),
            (
                "kernel_waitid_prepare.frame",
                exit::KERNEL_WAITID_PREPARE_FRAME_BYTES,
            ),
            ("kernel_wait4.frame", exit::KERNEL_WAIT4_FRAME_BYTES),
        ] {
            symbols.0.insert(name, task.arena.allocate(bytes)?);
        }
        for &(name, bytes) in [
            entry::PRIVATE_BYTES,
            arch::PRIVATE_BYTES,
            mmap::PRIVATE_BYTES,
            util::PRIVATE_BYTES,
            vma::PRIVATE_BYTES,
            mprotect::PRIVATE_BYTES,
            stat::PRIVATE_BYTES,
            statfs::PRIVATE_BYTES,
            open::PRIVATE_BYTES,
            utimes::PRIVATE_BYTES,
            io::PRIVATE_BYTES,
            fork::PRIVATE_BYTES,
            futex::PRIVATE_BYTES,
            unimplemented::PRIVATE_BYTES,
            limit::PRIVATE_BYTES,
            sched::PRIVATE_BYTES,
            random::PRIVATE_BYTES,
            iter::PRIVATE_BYTES,
            clock::PRIVATE_BYTES,
            time::PRIVATE_BYTES,
            cwd::PRIVATE_BYTES,
        ]
        .into_iter()
        .flatten()
        {
            let address = task.arena.allocate(bytes.len())?;
            destination(memory, address, bytes.len())?.copy_from_slice(bytes);
            ensure!(
                symbols.0.insert(name, address).is_none(),
                "Duplicate guest symbol {name}"
            );
        }
        let guard = task.arena.allocate(8)?;
        write_u64(memory, guard, STACK_GUARD_GAP)?;
        symbols.0.insert("stack_guard_gap", guard);
        let min = task.arena.allocate(8)?;
        write_u64(memory, min, DEFAULT_MMAP_MIN_ADDR)?;
        symbols.0.insert("mmap_min_addr", min);
        let max = task.arena.allocate(4)?;
        write_u32(memory, max, DEFAULT_MAX_MAP_COUNT)?;
        symbols.0.insert("sysctl_max_map_count", max);
        let nr_open = task.arena.allocate(4)?;
        write_u32(memory, nr_open, FILE_TABLE_SIZE)?;
        symbols.0.insert("sysctl_nr_open", nr_open);
        let overcommit = task.arena.allocate(4)?;
        symbols.0.insert("sysctl_overcommit_memory", overcommit);
        let vma_scratch = task.arena.allocate(mmap::VM_AREA_STRUCT_SIZE)?;
        let msync_file = task.arena.allocate(msync::FILE_SIZE)?;

        let signal_field = task.current_task + mmap::TASK_STRUCT_FIELD_93 as u64;
        let mut signal = read_u64(memory, signal_field)?;
        if signal == 0 {
            signal = task.arena.allocate(mmap::SIGNAL_STRUCT_SIZE)?;
            write_u64(memory, signal_field, signal)?;
        }
        let sighand = task.arena.allocate(signal::SIGHAND_STRUCT_SIZE)?;
        write_u64(
            memory,
            task.current_task + signal::TASK_STRUCT_FIELD_94 as u64,
            sighand,
        )?;
        let thread_head = signal + signal::SIGNAL_STRUCT_FIELD_4 as u64;
        let thread_node = task.current_task + signal::TASK_STRUCT_FIELD_67 as u64;
        for (list, adjacent) in [(thread_head, thread_node), (thread_node, thread_head)] {
            write_u64(memory, list, adjacent)?;
            write_u64(memory, list + signal::LIST_HEAD_FIELD_1 as u64, adjacent)?;
        }
        for pending in [
            signal + signal::SIGNAL_STRUCT_FIELD_7 as u64,
            task.current_task + signal::TASK_STRUCT_FIELD_98 as u64,
        ] {
            write_u64(memory, pending, pending)?;
            write_u64(memory, pending + signal::LIST_HEAD_FIELD_1 as u64, pending)?;
        }
        let resource_limits = signal + mmap::SIGNAL_STRUCT_FIELD_54 as u64;
        for (number, current, maximum) in [
            (0, u64::MAX, u64::MAX), // RLIMIT_CPU
            (1, u64::MAX, u64::MAX), // RLIMIT_FSIZE
            (2, u64::MAX, u64::MAX), // RLIMIT_DATA
            (3, USER_STACK_BYTES, u64::MAX),
            (4, 0, u64::MAX),        // RLIMIT_CORE
            (5, u64::MAX, u64::MAX), // RLIMIT_RSS
            // The guest process cap applies across users. There is no
            // additional per-user limit on the number of processes.
            (6, u64::MAX, u64::MAX), // RLIMIT_NPROC
            (
                resource_limits::NOFILE,
                u64::from(DEFAULT_NOFILE),
                u64::from(FILE_TABLE_SIZE),
            ),
            (8, u64::MAX, u64::MAX), // RLIMIT_MEMLOCK
            (9, u64::MAX, u64::MAX), // RLIMIT_AS
            (
                resource_limits::SIGPENDING,
                crate::kernel::job_control::MAX_QUEUED_SIGNALS,
                crate::kernel::job_control::MAX_QUEUED_SIGNALS,
            ),
        ] {
            let address = resource_limits + (number * mmap::RLIMIT_SIZE) as u64;
            write_u64(memory, address, current)?;
            write_u64(memory, address + 8, maximum)?;
        }
        let cred = read_u64(
            memory,
            task.current_task + limit::TASK_STRUCT_FIELD_86 as u64,
        )?;
        resource_limits::initialize_task(memory, task.current_task, cred)?;
        write_u64(
            memory,
            task.current_task + limit::THREAD_INFO_FIELD_1 as u64,
            ARM64_PREEMPT_ENABLED,
        )?;
        let tasklist_lock = task.arena.allocate(8)?;
        symbols.0.insert("tasklist_lock", tasklist_lock);
        let crng_init = task.arena.allocate(4)?;
        symbols.0.insert("random::crng_init", crng_init);
        let scratch = PathScratch {
            access_cred: task.arena.allocate(open::CRED_SIZE)?,
            filename: task.arena.allocate(8)?,
            bytes: task.arena.allocate(PAGE)?,
            dentry: task.arena.allocate(stat::DENTRY_SIZE)?,
            inode: task.arena.allocate(stat::INODE_SIZE)?,
            inode_ops: task.arena.allocate(stat::INODE_OPERATIONS_SIZE)?,
            mount: task.arena.allocate(open::VFSMOUNT_SIZE)?,
        };
        write_u64(memory, scratch.filename, scratch.bytes)?;
        write_u64(
            memory,
            scratch.dentry + stat::DENTRY_FIELD_5 as u64,
            scratch.inode,
        )?;
        write_u64(
            memory,
            scratch.inode + stat::INODE_FIELD_5 as u64,
            scratch.inode_ops,
        )?;
        write_u64(
            memory,
            task.file_ops + io::FILE_OPERATIONS_FIELD_3 as u64,
            READ_GUEST_FILE,
        )?;
        write_u64(
            memory,
            task.file_ops + io::FILE_OPERATIONS_FIELD_2 as u64,
            SEEK_GUEST_FILE,
        )?;
        let clocks = GuestClocks::new(task, memory, symbols)?;
        let cwd = GuestCwd::new(task, memory, scratch.mount)?;
        let pid_namespace = task.arena.allocate(8)?;
        let threads = Threads::new(task.pid, task.arena.allocate(fork::PID_SIZE)?);
        let layout = procfs::ExecLayout::read(memory, task.mm)?;
        let immediate_poll = task.arena.allocate(poll::TIMESPEC64_SIZE)?;
        let mut context = Self {
            task,
            cpu,
            layout,
            scratch,
            transfer_scratch: None,
            name_live: false,
            path: None,
            files: BTreeMap::new(),
            pipes: BTreeMap::new(),
            fifo_waiters: BTreeMap::new(),
            receives: BTreeMap::new(),
            sockets: BTreeMap::new(),
            async_io: Rc::default(),
            epolls: Rc::default(),
            unix_sockets: Rc::default(),
            event_files: BTreeMap::new(),
            network: None,
            shared_file_states: BTreeMap::new(),
            stream_files: BTreeMap::new(),
            stream_operations: 0,
            zero_operations: 0,
            control_file: None,
            control: Vec::new(),
            stdin: None,
            #[cfg(test)]
            stdout: Vec::new(),
            #[cfg(test)]
            stderr: Vec::new(),
            vma_scratch,
            msync_file,
            tlb_gather: None,
            resource_limits,
            limit_task_lock: false,
            limit_target: None,
            sighand,
            signal_locked: false,
            thread_signal: None,
            signal_trampoline: None,
            alarm: IntervalTimer::default(),
            cpu_timers: interval_timer::CpuTimers::default(),
            has_posix_timers: false,
            children: BTreeMap::new(),
            reaped_usage: process_syscalls::ResourceUsage::default(),
            pending_child: None,
            child_task: None,
            next_pid: Rc::new(Cell::new(2)),
            threads,
            pid_namespace,
            pending_exec: None,
            pending_proc: None,
            waiting: false,
            poll_wait: PollWait::default(),
            immediate_poll,
            umask: 0o022,
            reaped_status: None,
            clocks,
            guest_usage: (PRIVATE_MEMORY_LIMIT, 0, 1),
            cwd,
            access_override: false,
            working_directory: WorkingDirectory::default(),
        };
        context.install_streams(memory)?;
        Ok(context)
    }

    fn install_stream_operations(&mut self, memory: &mut [u8]) -> anyhow::Result<u64> {
        let ops = self.task.arena.allocate(io::FILE_OPERATIONS_SIZE)?;
        write_u64(
            memory,
            ops + io::FILE_OPERATIONS_FIELD_3 as u64,
            READ_GUEST_FILE,
        )?;
        write_u64(
            memory,
            ops + io::FILE_OPERATIONS_FIELD_4 as u64,
            WRITE_GUEST_STREAM,
        )?;
        write_u64(
            memory,
            ops + poll::FILE_OPERATIONS_FIELD_9 as u64,
            POLL_GUEST_STREAM,
        )?;
        Ok(ops)
    }

    fn stream_operations_for(&self, data: &FileData<'_>) -> u64 {
        if matches!(data, FileData::Device(Device::Zero)) {
            self.zero_operations
        } else {
            self.stream_operations
        }
    }

    fn install_streams(&mut self, memory: &mut [u8]) -> anyhow::Result<()> {
        self.stream_operations = self.install_stream_operations(memory)?;
        self.zero_operations = self.install_stream_operations(memory)?;
        // The translated mmap check only tests whether this operation is present.
        write_u64(
            memory,
            self.zero_operations + mmap::FILE_OPERATIONS_FIELD_12 as u64,
            self.zero_operations,
        )?;
        let ops = self.stream_operations;
        for (fd, stream) in [Stream::Input, Stream::Output, Stream::Error]
            .into_iter()
            .enumerate()
        {
            let file = self.task.open(memory, FileData::Bytes(b""))?;
            let handle = self
                .task
                .files
                .get_mut(&file)
                .context("Missing guest stream handle")?;
            let mode = S_IFIFO | 0o600;
            write_u16(memory, handle.inode, mode)?;
            handle.metadata = Some(FileMetadata {
                filesystem: crate::kernel::initramfs::Filesystem::Pipe,
                inode: u64::MAX - fd as u64,
                mode,
                owner: (0, 0),
                links: 1,
                size: 0,
                device: 0,
                ..FileMetadata::default()
            });
            let access = if fd == 0 {
                FMODE_READ | FMODE_CAN_READ
            } else {
                FMODE_WRITE | FMODE_CAN_WRITE
            };
            write_u32(
                memory,
                file + io::FILE_FIELD_1 as u64,
                FMODE_STREAM | access,
            )?;
            write_u64(memory, file + io::FILE_FIELD_2 as u64, ops)?;
            write_u32(memory, file + io::FILE_FIELD_6 as u64, u32::from(fd != 0))?;
            self.files.insert(
                fd as u32,
                Descriptor {
                    file: Some(file),
                    close_on_exec: false,
                },
            );
            self.stream_files.insert(file, Rc::new(stream));
        }
        Ok(())
    }

    fn stream(&self, file: u64) -> Option<Stream> {
        self.stream_files.get(&file).map(|stream| **stream)
    }

    pub(super) fn profile_stream(&self, profile: &mut super::Profile, number: u32, fd: u32) {
        let number = u64::from(number);
        if !matches!(number, SYS_READ | SYS_READV | SYS_WRITE | SYS_WRITEV) {
            return;
        }
        let stream = self.descriptor_file(fd).and_then(|file| self.stream(file));
        match (number, stream) {
            (SYS_READ | SYS_READV, Some(Stream::Input | Stream::Terminal)) => {
                profile.input(self.task.pid)
            }
            (SYS_WRITE | SYS_WRITEV, Some(Stream::Output | Stream::Error | Stream::Terminal)) => {
                profile.output(self.task.pid)
            }
            _ => {}
        }
    }

    pub(super) fn dispatch_svc(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        registers: &[u64; 31],
        pc: u64,
        sp: u64,
    ) -> anyhow::Result<u64> {
        let regs = self.task.stack + PT_REGS_SP - REGISTER_BYTES;
        let register_bytes = registers.map(u64::to_le_bytes);
        let offset = usize::try_from(regs).map_err(|_| MemoryFault(regs))?;
        memory
            .get_mut(offset..)
            .and_then(|tail| tail.first_chunk_mut::<{ REGISTER_BYTES as usize }>())
            .ok_or(MemoryFault(regs))?
            .copy_from_slice(register_bytes.as_flattened());
        write_u64(memory, self.task.stack + PT_REGS_SP, sp)?;
        write_u64(memory, self.task.stack + PT_REGS_PC, pc)?;
        let shared = self.shared_file_state(registers);
        for (file, state) in shared.iter().flatten() {
            write_u64(
                memory,
                *file + io::FILE_FIELD_12 as u64,
                state.position.get(),
            )?;
            write_u32(memory, *file + io::FILE_FIELD_6 as u64, state.flags.get())?;
        }
        entry::do_el0_svc(memory, symbols, self, regs)?;
        for (file, state) in shared.into_iter().flatten() {
            let position = read_u64(memory, file + io::FILE_FIELD_12 as u64)?;
            // Positioned reads do not consume stdin. Publish only the position
            // committed by Linux for a successful read or seek.
            if state.sync_input.get()
                && state.position.get() != position
                && let FileData::Input(input) = &self.task.file(file)?.data
                && let Err(error) = input.as_ref().seek(SeekFrom::Start(position))
            {
                // A host file system can impose a smaller maximum offset.
                write_u64(
                    memory,
                    file + io::FILE_FIELD_12 as u64,
                    state.position.get(),
                )?;
                let errno = if error.kind() == host_io::ErrorKind::InvalidInput {
                    22
                } else {
                    5
                };
                write_u64(memory, regs, (-errno as i64) as u64)?;
            } else {
                state.position.set(position);
            }
            state
                .flags
                .set(read_u32(memory, file + io::FILE_FIELD_6 as u64)? as u32);
        }
        ensure!(
            read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)? == registers[0],
            "Linux lost the syscall argument in x0"
        );
        ensure!(
            !self.task.stack_lock,
            "Syscall returned with the mmap write lock held"
        );
        ensure!(
            self.tlb_gather.is_none(),
            "Syscall returned with an active TLB gather"
        );
        ensure!(
            !self.limit_task_lock,
            "Syscall returned with the task resource lock held"
        );
        ensure!(
            !self.signal_locked,
            "Syscall returned with the signal lock held"
        );
        ensure!(
            !self.cwd.in_use,
            "Syscall returned with the working-directory buffer held"
        );
        ensure!(
            !self.name_live && self.path.is_none() && !self.access_override,
            "Syscall leaked guest path references"
        );
        Ok(read_u64(memory, regs)?)
    }

    fn syscall_call(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        function: &str,
        args: &[u64],
    ) -> anyhow::Result<u64> {
        match (function, args) {
            // The guest administrator may restore a hard limit up to
            // sysctl_nr_open. No host resource limits are changed.
            ("capable", &[24]) => Ok(u64::from(self.task.credentials.root())),
            ("down_write_killable" | "up_write", &[_]) => self.task.call(memory, function, args),
            ("__task_pid_nr_ns", &[task, kind @ (0 | 1), 0]) => {
                ensure!(task == self.task.current_task, "Unknown guest thread");
                Ok(if kind == 0 {
                    self.threads.tid()
                } else {
                    self.task.pid
                })
            }
            ("do_brk_flags", &[_, 0, address, len, 0]) => {
                ensure!(
                    self.task.stack_lock,
                    "Heap mapping without the mmap write lock"
                );
                Ok(
                    match self.task.user.map(
                        address,
                        len,
                        READ | WRITE,
                        MAP_PRIVATE | MAP_FIXED_NOREPLACE,
                        None,
                    ) {
                        Ok(_) => 0,
                        Err(error) => error.errno(),
                    },
                )
            }
            ("do_vmi_align_munmap", &[_, _, _, start, end, _, unlock]) => {
                self.unmap_vmas(memory, symbols, start..end, unlock != 0)
            }
            _ => self.vm_call(memory, function, args),
        }
    }

    fn system_info(&mut self, memory: &[u8], regs: u64) -> anyhow::Result<u64> {
        let address = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)?;
        let (total, used, tasks) = self.guest_usage;
        let (total, used) = self
            .task
            .rootfs
            .memory_budget
            .as_ref()
            .map_or((total, used), |budget| (budget.capacity(), budget.used()));
        // Linux AArch64 sysinfo stores memory amounts in multiples of mem_unit.
        let mut info = [0; 112];
        info[..8].copy_from_slice(&self.clocks.elapsed().as_secs().to_le_bytes());
        for (field, value) in info[8..32]
            .chunks_exact_mut(8)
            .zip(self.task.rootfs.load.sysinfo())
        {
            field.copy_from_slice(&value.to_le_bytes());
        }
        info[32..40].copy_from_slice(&total.to_le_bytes());
        info[40..48].copy_from_slice(&total.saturating_sub(used).to_le_bytes());
        info[80..82].copy_from_slice(&tasks.to_le_bytes());
        info[104..108].copy_from_slice(&1u32.to_le_bytes());
        Ok(if self.store_user(address, &info)? == 0 {
            0
        } else {
            -14i64 as u64
        })
    }

    fn get_res_ids(
        &mut self,
        memory: &[u8],
        symbols: &Symbols,
        regs: u64,
        group: bool,
    ) -> anyhow::Result<u64> {
        let credentials = read_u64(
            memory,
            self.task.current_task + limit::TASK_STRUCT_FIELD_86 as u64,
        )?;
        let (fields, overflow) = if group {
            (
                [
                    limit::CRED_FIELD_2,
                    limit::CRED_FIELD_6,
                    limit::CRED_FIELD_4,
                ],
                "overflowgid",
            )
        } else {
            (
                [
                    limit::CRED_FIELD_1,
                    limit::CRED_FIELD_5,
                    limit::CRED_FIELD_3,
                ],
                "overflowuid",
            )
        };
        let addresses = [
            read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)?,
            read_u64(memory, regs + 8)?,
            read_u64(memory, regs + 16)?,
        ];
        for (field, address) in fields.into_iter().zip(addresses) {
            let id = guest_id(memory, symbols, credentials, field, overflow)?;
            if self.store_user(address, &id.to_le_bytes())? != 0 {
                return Ok(-14i64 as u64);
            }
        }
        Ok(0)
    }

    fn signal_call(&mut self, memory: &mut [u8], call: &str, args: &[u64]) -> anyhow::Result<u64> {
        match (call, args) {
            ("dequeue_signal", &[blocked, info, _]) if self.signal_locked => {
                return self.dequeue_signal(memory, blocked, info);
            }
            ("schedule_hrtimeout_range", &[timeout, _, 1]) if !self.signal_locked => {
                return self.signal_timeout(memory, timeout);
            }
            ("do_send_specific", &[tgid, tid, sig, info]) => {
                self.thread_signal = Some(signal_syscalls::ThreadSignal::read(
                    memory, tgid, tid, sig, info,
                )?);
            }
            ("_raw_spin_lock_irq", &[lock]) => {
                ensure!(
                    lock == self.sighand && !self.signal_locked,
                    "Invalid guest signal lock acquisition"
                );
                self.signal_locked = true;
            }
            ("_raw_spin_unlock_irq", &[lock]) => {
                ensure!(
                    lock == self.sighand && self.signal_locked,
                    "Invalid guest signal lock release"
                );
                self.signal_locked = false;
            }
            ("flush_sigqueue_mask", &[task, mask, pending]) => {
                ensure!(
                    task == self.task.current_task && self.signal_locked,
                    "Unexpected guest signal queue operation"
                );
                ensure!(
                    read_u64(memory, pending)? == pending
                        && read_u64(memory, pending + signal::SIGPENDING_FIELD_1 as u64)? == 0,
                    "Unexpected pending signal in translated task memory"
                );
                self.task
                    .rootfs
                    .jobs
                    .borrow_mut()
                    .discard_signals(self.task.pid, read_u64(memory, mask)?);
            }
            ("zap_other_threads", &[task]) => {
                ensure!(
                    task == self.task.current_task && self.signal_locked,
                    "Unexpected thread group shutdown"
                );
            }
            ("recalc_sigpending", &[]) => {
                let task = self.task.current_task;
                let signal = read_u64(memory, task + signal::TASK_STRUCT_FIELD_93 as u64)?;
                for address in [
                    signal + signal::SIGNAL_STRUCT_FIELD_7 as u64,
                    task + signal::TASK_STRUCT_FIELD_98 as u64,
                ] {
                    ensure!(
                        read_u64(memory, address + signal::SIGPENDING_FIELD_1 as u64)? == 0,
                        "The single-task probe encountered pending signals"
                    );
                }
            }
            _ => bail!("Unsupported guest signal operation {call}({args:?})"),
        }
        Ok(0)
    }

    fn exit_task(&self, encoded: u64) -> anyhow::Result<()> {
        ensure!(
            !self.signal_locked && encoded & !0xff00 == 0,
            "Unexpected guest wait status {encoded:#x}"
        );
        Err(GuestExit((encoded >> 8) as u8).into())
    }

    fn lookup_guest_path(
        &self,
        dfd: i32,
        name: &[u8],
        follow: bool,
    ) -> anyhow::Result<Result<ActivePath, i32>> {
        // Callers reject empty names unless AT_EMPTY_PATH is in effect.
        // An open descriptor may outlive the last name of its inode.
        if name.is_empty() && dfd != AT_FDCWD {
            let Some(file) = self.descriptor_file(dfd as u32) else {
                return Ok(Err(9));
            };
            let temporary = self.task.file(file)?.temporary.clone();
            let metadata = self.file_metadata(file)?;
            let link = if let Some(node) = &temporary {
                node.link()
            } else if metadata.mode & S_IFMT == S_IFLNK {
                if let FileData::Generated(target) = &self.task.file(file)?.data {
                    Some(target.as_ref())
                } else {
                    self.task.rootfs.image_link(metadata.inode)
                }
            } else {
                None
            };
            let active = ActivePath {
                image: None,
                metadata,
                link: link.map(<[u8]>::to_vec),
                temporary,
            };
            return Ok(Ok(active));
        }
        let name = if name.is_empty() {
            b".".as_slice()
        } else {
            name
        };
        let name = match self.path_at(dfd, name)? {
            Ok(name) => name,
            Err(error) => return Ok(Err(error)),
        };
        let name = name.as_ref();
        let executable = self.task.executable_alias(name);
        let executable_link = executable.is_some();
        let resolved_name = executable.unwrap_or(name);
        let rootfs = self.task.rootfs;
        let proc_fd = if let Some(fd) = self.proc_fd(name, follow) {
            let Some(file) = self.descriptor_file(fd) else {
                return Ok(Err(2)); // ENOENT
            };
            Some((fd, file))
        } else {
            None
        };
        let proc_link = if follow {
            None
        } else if let Some((fd, file)) = proc_fd {
            Some(self.proc_fd_link(fd, file)?)
        } else {
            self.proc_self_link(name)
                .map(|(metadata, path)| (metadata, Some(path)))
        };
        let mut temporary = None;
        let mut image_path = None;
        let (mut metadata, mut link) = if let Some((metadata, target)) = &proc_link {
            (*metadata, target.clone())
        } else if let Some((_, file)) = proc_fd {
            temporary = self.task.file(file)?.temporary.clone();
            (self.file_metadata(file)?, None)
        } else if let Some(directory) = self.proc_directory(resolved_name, follow) {
            (directory.metadata(self.threads.count()), None)
        } else if let Some(info) = self.proc_file(resolved_name) {
            (info.metadata(), None)
        } else {
            let identity = self.task.credentials.file_identity(self.access_override);
            match rootfs.resolve(resolved_name, follow || executable_link, identity) {
                Ok(GuestPath::Temporary(path)) => {
                    let Some(node) = path.node else {
                        return Ok(Err(2));
                    };
                    let result = (node.metadata(), node.link().map(<[u8]>::to_vec));
                    temporary = Some(node);
                    result
                }
                Ok(GuestPath::Image(image)) => {
                    let result = (image.metadata(), image.link().map(<[u8]>::to_vec));
                    if image.writable() {
                        image_path = Some(image.path);
                    }
                    temporary = image.changed_directory;
                    result
                }
                Err(error) => return Ok(Err(error)),
            }
        };
        if executable_link && !follow {
            metadata.mode = S_IFLNK | 0o777;
            metadata.size = resolved_name.len() as u64;
            link = Some(resolved_name.to_vec());
        }
        Ok(Ok(ActivePath {
            image: image_path,
            metadata,
            link,
            temporary,
        }))
    }

    fn activate_path(
        &mut self,
        memory: &mut [u8],
        path: u64,
        active: ActivePath,
    ) -> anyhow::Result<u64> {
        let scratch = &self.scratch;
        write_u32(
            memory,
            scratch.dentry,
            if active.metadata.mode & S_IFMT == S_IFLNK {
                DCACHE_SYMLINK_TYPE
            } else {
                0
            },
        )?;
        write_u16(memory, scratch.inode, active.metadata.mode)?;
        write_u64(memory, path + stat::PATH_FIELD_0 as u64, scratch.mount)?;
        write_u64(memory, path + stat::PATH_FIELD_1 as u64, scratch.dentry)?;
        self.path = Some(active);
        Ok(0)
    }

    fn path_call(&mut self, memory: &mut [u8], call: &str, args: &[u64]) -> anyhow::Result<u64> {
        let scratch = &self.scratch;
        match (call, args) {
            ("getname_flags" | "getname_uflags", &[address, _])
            | ("__getname_maybe_null", &[address]) => {
                ensure!(!self.name_live, "Guest filename is already borrowed");
                match self.cpu.user_c_string(&self.task.user, address)? {
                    UserString::Value(name) => {
                        if name.is_empty() {
                            match (call, args) {
                                ("__getname_maybe_null", _) => return Ok(0),
                                ("getname_flags", &[_, flags]) if flags & LOOKUP_EMPTY != 0 => {}
                                ("getname_uflags", &[_, flags]) if flags & AT_EMPTY_PATH != 0 => {}
                                _ => return Ok(-2i64 as u64),
                            }
                        }
                        let bytes = destination(memory, scratch.bytes, name.len() + 1)?;
                        bytes[..name.len()].copy_from_slice(&name);
                        bytes[name.len()] = 0;
                        self.name_live = true;
                        return Ok(scratch.filename);
                    }
                    UserString::Fault => return Ok(-14i64 as u64),
                    UserString::TooLong => return Ok(-36i64 as u64),
                }
            }
            ("filename_lookup", &[dfd, name, flags, path, 0]) => {
                if name > (-4096i64) as u64 {
                    return Ok(name);
                }
                ensure!(self.path.is_none(), "Guest path is already borrowed");
                let name = if name == 0 {
                    b".".as_slice()
                } else {
                    ensure!(
                        self.name_live && name == scratch.filename,
                        "Invalid guest filename lookup"
                    );
                    read_c_string(memory, scratch.bytes)?
                };
                let follow = flags & LOOKUP_FOLLOW != 0;
                return match self.lookup_guest_path(dfd as i32, name, follow)? {
                    Ok(active) => self.activate_path(memory, path, active),
                    Err(error) => Ok((-i64::from(error)) as u64),
                };
            }
            ("vfs_utimes", &[path, times]) => {
                let node = if let Some(active) = &self.path {
                    ensure!(
                        read_u64(memory, path + stat::PATH_FIELD_1 as u64)? == scratch.dentry,
                        "Invalid guest timestamp path"
                    );
                    match active.writable_node(self.task.rootfs) {
                        Ok(node) => node,
                        Err(error) => return Ok((-i64::from(error)) as u64),
                    }
                } else {
                    let file = path
                        .checked_sub(utimes::FILE_FIELD_10 as u64)
                        .context("Invalid guest timestamp descriptor")?;
                    self.task.file(file)?.temporary.clone()
                };
                return self.update_file_times(memory, node.as_deref(), times);
            }
            ("vfs_truncate", &[path, length]) => {
                ensure!(
                    read_u64(memory, path + stat::PATH_FIELD_1 as u64)? == scratch.dentry,
                    "Invalid guest truncate path"
                );
                let target = self.path.as_ref().context("Missing guest truncate path")?;
                match target.metadata.mode & S_IFMT {
                    S_IFDIR => return Ok(-21i64 as u64), // EISDIR
                    S_IFREG => {}
                    _ => return Ok(-22i64 as u64), // EINVAL
                }
                let node = match target.writable_node(self.task.rootfs) {
                    Ok(Some(node)) => node,
                    Ok(None) => return Ok(-30i64 as u64), // EROFS
                    Err(error) => return Ok((-i64::from(error)) as u64),
                };
                if !node.allows(
                    self.task.credentials.file_identity(false),
                    credentials::WRITE,
                ) {
                    return Ok(-13i64 as u64); // EACCES
                }
                if !self.may_resize(memory, node.metadata().size, length)? {
                    return Ok(-27i64 as u64);
                }
                return Ok(node
                    .truncate_by_path(length)
                    .map_or_else(|e| (-i64::from(e)) as u64, |()| 0));
            }
            ("touch_atime", &[path]) => {
                ensure!(
                    self.path.is_some()
                        && read_u64(memory, path + stat::PATH_FIELD_1 as u64)? == scratch.dentry,
                    "Invalid guest path for touch_atime"
                );
            }
            ("vfs_readlink", &[dentry, buffer, size]) => {
                ensure!(dentry == scratch.dentry, "Invalid guest symlink dentry");
                let Some(link) = self.path.as_ref().and_then(|path| path.link.as_deref()) else {
                    return Ok(-2i64 as u64);
                };
                let count = link.len().min(usize::try_from(size)?);
                let remaining = self
                    .cpu
                    .user_write(&mut self.task.user, buffer, &link[..count])?;
                return Ok(if remaining == 0 {
                    count as u64
                } else {
                    -14i64 as u64
                });
            }
            ("vfs_statx_path", &[path, _, target, 2047]) => {
                ensure!(
                    read_u64(memory, path + stat::PATH_FIELD_1 as u64)? == scratch.dentry,
                    "Invalid guest stat path"
                );
                let metadata = self
                    .path
                    .as_ref()
                    .context("Missing guest stat path")?
                    .metadata;
                fill_kstat(memory, target, metadata)?;
            }
            ("path_put", &[path]) => {
                ensure!(
                    self.path.is_some()
                        && read_u64(memory, path + stat::PATH_FIELD_1 as u64)? == scratch.dentry,
                    "Invalid guest path release"
                );
                self.path = None;
            }
            ("putname", &[name]) if name == 0 || name > (-4096i64) as u64 => {}
            ("putname", &[name]) => {
                ensure!(
                    self.name_live && scratch.filename == name,
                    "Invalid guest filename release"
                );
                self.name_live = false;
            }
            _ => bail!("Unexpected Linux path operation {call}({args:?})"),
        }
        Ok(0)
    }

    fn open_call(&mut self, memory: &mut [u8], call: &str, args: &[u64]) -> anyhow::Result<u64> {
        match (call, args) {
            // do_faccessat decides when the real IDs must override the
            // effective ones. It temporarily swaps current->cred and drops
            // the copy before returning, even on a failed lookup.
            ("prepare_creds", &[]) => {
                ensure!(!self.access_override, "Nested guest credential override");
                let original = read_u64(
                    memory,
                    self.task.current_task + open::TASK_STRUCT_FIELD_86 as u64,
                )?;
                let copy = self.scratch.access_cred;
                move_bytes(memory, copy, original, open::CRED_SIZE as u64)?;
                write_u64(memory, copy + open::CRED_FIELD_0 as u64, 1)?;
                self.access_override = true;
                Ok(copy)
            }
            ("__put_cred", &[cred]) => {
                let original = read_u64(
                    memory,
                    self.task.current_task + open::TASK_STRUCT_FIELD_85 as u64,
                )?;
                let current = read_u64(
                    memory,
                    self.task.current_task + open::TASK_STRUCT_FIELD_86 as u64,
                )?;
                ensure!(
                    self.access_override
                        && cred == self.scratch.access_cred
                        && original == current
                        && read_u64(memory, cred + open::CRED_FIELD_0 as u64)? == 0,
                    "Invalid guest credential release"
                );
                self.access_override = false;
                Ok(0)
            }
            ("path_noexec", &[_]) => Ok(0),
            ("__mnt_is_readonly", &[mount]) => {
                ensure!(mount == self.scratch.mount, "Unknown guest mount");
                let path = self.path.as_ref().context("Missing guest access path")?;
                let writable_directory =
                    path.metadata.mode & S_IFMT == S_IFDIR && !path.metadata.filesystem.read_only();
                Ok(u64::from(
                    path.metadata.filesystem.read_only()
                        || (path.temporary.is_none()
                            && path.image.is_none()
                            && !writable_directory),
                ))
            }
            ("inode_permission", &[0, inode, requested]) => {
                ensure!(
                    inode == self.scratch.inode && self.path.is_some(),
                    "Unknown guest permission lookup"
                );
                let metadata = self
                    .path
                    .as_ref()
                    .context("Missing guest access path")?
                    .metadata;
                let identity = self.task.credentials.file_identity(self.access_override);
                Ok(
                    if identity.permits(metadata.mode, metadata.owner, (requested & 7) as u16) {
                        0
                    } else {
                        -13i64 as u64
                    },
                )
            }
            ("get_unused_fd_flags", &[flags]) => {
                let Some(fd) = self.free_fd(memory)? else {
                    return Ok(-24i64 as u64);
                };
                self.files.insert(
                    fd,
                    Descriptor {
                        file: None,
                        close_on_exec: flags & O_CLOEXEC != 0,
                    },
                );
                Ok(u64::from(fd))
            }
            ("put_unused_fd", &[fd]) => {
                let slot = self
                    .files
                    .remove(&(fd as u32))
                    .context("Guest fd was not reserved")?;
                ensure!(slot.file.is_none(), "Guest fd is already installed");
                Ok(0)
            }
            ("fd_install", &[fd, file]) => {
                self.task.file(file)?;
                let slot = self
                    .files
                    .get_mut(&(fd as u32))
                    .context("Guest fd was not reserved")?;
                ensure!(slot.file.is_none(), "Guest fd is already installed");
                slot.file = Some(file);
                Ok(0)
            }
            ("do_file_open", &[dfd, name, flags]) => self.open_guest_file(memory, dfd, name, flags),
            _ => bail!("Unsupported Linux open adapter {call}({args:?})"),
        }
    }

    fn open_guest_file(
        &mut self,
        memory: &mut [u8],
        dfd: u64,
        name: u64,
        options: u64,
    ) -> anyhow::Result<u64> {
        if name > (-4096i64) as u64 {
            return Ok(name);
        }
        ensure!(
            name == self.scratch.filename && self.name_live,
            "Invalid guest filename for open"
        );
        let flags = read_u32(memory, options + open::OPEN_FLAGS_FIELD_0 as u64)?;
        if let Some(pending) = self.fifo_waiters.remove(&self.threads.tid()) {
            return self.finish_fifo_open(memory, pending, flags);
        }
        let access = read_u32(memory, options + open::OPEN_FLAGS_FIELD_2 as u64)?;
        let path = read_c_string(memory, self.scratch.bytes)?;
        if path == b"/dev/hvc1"
            && self.task.pid == 1
            && self.task.executable_path == b"/init"
            && flags & 3 == 1
            && flags & O_CREAT == 0
        {
            return self.open_control(memory);
        }
        if path.is_empty() {
            return Ok(-2i64 as u64);
        }
        let path = match self.path_at(dfd as i32, path)? {
            Ok(path) => path,
            Err(error) => return Ok((-i64::from(error)) as u64),
        };
        let path = path.as_ref();
        let path = self.task.executable_alias(path).unwrap_or(path);
        let exclusive = flags & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL);
        let follow = flags & O_NOFOLLOW == 0 && !exclusive;
        let rootfs = self.task.rootfs;
        let identity = self.task.credentials.file_identity(false);
        if !follow && self.proc_self_link(path).is_some() {
            return Ok(-40i64 as u64); // ELOOP
        }
        let proc_directory = match self.proc_entry(path, follow) {
            Some(procfs::ProcEntry::Fd(fd)) => {
                return self.open_fd_link(memory, fd, flags, access, path.ends_with(b"/"));
            }
            Some(procfs::ProcEntry::Directory(directory)) => Some(directory),
            _ => None,
        };
        let proc_file = self.proc_file(path);
        let (metadata, image) = if let Some(directory) = proc_directory {
            (directory.metadata(self.threads.count()), None)
        } else if let Some(info) = &proc_file {
            (info.metadata(), None)
        } else {
            match rootfs.resolve_for_open(path, follow, identity, flags & O_CREAT != 0) {
                Ok(GuestPath::Temporary(path)) => {
                    let mode = read_u32(memory, options + open::OPEN_FLAGS_FIELD_1 as u64)? as u16;
                    return self.open_temporary(memory, path, flags, mode);
                }
                Ok(GuestPath::Image(image)) => {
                    if image.link().is_some() && flags & O_PATH == 0 {
                        return Ok(if exclusive { -17i64 } else { -40i64 } as u64);
                    }
                    (image.metadata(), Some(image))
                }
                Err(error) => return Ok((-i64::from(error)) as u64),
            }
        };
        let device = metadata.device != 0;
        if !device && (flags & O_CREAT != 0 || access & MAY_WRITE != 0) {
            return Ok(-30i64 as u64);
        }
        if exclusive {
            return Ok(-17i64 as u64);
        }
        let directory = metadata.mode & S_IFMT == S_IFDIR;
        if flags & O_DIRECTORY != 0 && !directory {
            return Ok(-20i64 as u64);
        }
        if !identity.permits(metadata.mode, metadata.owner, (access & 7) as u16) {
            return Ok(-13i64 as u64);
        }
        let binding = image
            .as_ref()
            .map(|image| image.binding.clone())
            .unwrap_or_default();
        let (contents, entries, directory_path) = if directory {
            let (path, entries) = match proc_directory {
                Some(directory) => (directory.path(), self.proc_entries(directory)),
                None => rootfs.directory(image.context("Missing guest image directory")?)?,
            };
            (FileData::Bytes(b""), Some(entries), Some(path))
        } else if flags & O_PATH != 0 && (image.is_none() || metadata.mode & S_IFMT != S_IFREG) {
            (FileData::Bytes(b""), None, None)
        } else if let Some(info) = proc_file {
            (info.data(self, memory)?, None, None)
        } else {
            (
                image.context("Missing guest image file")?.data(rootfs)?,
                None,
                None,
            )
        };
        let end = if let FileData::Device(device) = contents {
            match self.open_pty(device, flags) {
                Ok(end) => end,
                Err(error) => return Ok(-i64::from(error) as u64),
            }
        } else {
            None
        };
        let terminal = end.is_none() && matches!(contents, FileData::Device(Device::Tty));
        // /dev/tty is the calling session's controlling terminal. A detached
        // session cannot regain it by opening a new file description.
        if terminal
            && self
                .task
                .rootfs
                .jobs
                .borrow()
                .foreground(self.task.pid)
                .is_err()
        {
            return Ok(-6i64 as u64); // ENXIO
        }
        let operations = self.stream_operations_for(&contents);
        let file = self.task.open(memory, contents)?;
        if let Some(end) = end {
            self.event_files.insert(file, EventFile::Pty(end));
        } else if terminal {
            self.stream_files.insert(file, Rc::new(Stream::Terminal));
        }
        let handle = self
            .task
            .files
            .get_mut(&file)
            .context("Missing newly opened guest file")?;
        write_u16(memory, handle.inode, metadata.mode)?;
        handle.metadata = Some(metadata);
        handle.directory = entries;
        handle.directory_path = directory_path;
        handle.binding = binding;
        let mode = if flags & O_PATH != 0 {
            FMODE_PATH
        } else if device {
            write_u64(memory, file + io::FILE_FIELD_2 as u64, operations)?;
            let readable = if flags & 3 != 1 {
                FMODE_READ | FMODE_CAN_READ
            } else {
                0
            };
            let writable = if access & MAY_WRITE != 0 {
                FMODE_WRITE | FMODE_CAN_WRITE
            } else {
                0
            };
            FMODE_STREAM | readable | writable
        } else {
            FMODE_READ | FMODE_PREAD | FMODE_CAN_READ | FMODE_LSEEK | FMODE_ATOMIC_POS
        };
        write_u32(memory, file + io::FILE_FIELD_1 as u64, mode)?;
        write_u32(
            memory,
            file + io::FILE_FIELD_6 as u64,
            (flags & !O_CLOEXEC) as u32,
        )?;
        Ok(file)
    }

    fn open_control(&mut self, memory: &mut [u8]) -> anyhow::Result<u64> {
        if self.control_file.is_some() {
            return Ok(-16i64 as u64);
        }
        let file = self.task.open(memory, FileData::Bytes(b""))?;
        let handle = self
            .task
            .files
            .get_mut(&file)
            .context("Missing guest control handle")?;
        let mode = S_IFCHR | 0o200;
        write_u16(memory, handle.inode, mode)?;
        handle.metadata = Some(FileMetadata {
            filesystem: crate::kernel::initramfs::Filesystem::Anonymous,
            inode: u64::MAX - 3,
            mode,
            owner: (0, 0),
            links: 1,
            size: 0,
            device: 0,
            ..FileMetadata::default()
        });
        write_u32(
            memory,
            file + io::FILE_FIELD_1 as u64,
            FMODE_STREAM | FMODE_WRITE | FMODE_CAN_WRITE,
        )?;
        write_u64(
            memory,
            file + io::FILE_FIELD_2 as u64,
            self.stream_operations,
        )?;
        write_u32(memory, file + io::FILE_FIELD_6 as u64, 1)?;
        self.control_file = Some(file);
        Ok(file)
    }

    fn descriptor_file(&self, fd: u32) -> Option<u64> {
        self.files.get(&fd).and_then(|slot| slot.file)
    }

    fn nonblocking_state(&self, file: u64) -> Option<&Cell<bool>> {
        self.sockets
            .get(&file)
            .map(|socket| socket.nonblocking())
            .or_else(|| self.pipes.get(&file).map(|pipe| &pipe.nonblocking))
            .or_else(|| self.event_files.get(&file).and_then(EventFile::nonblocking))
    }

    fn file_flags(&self, memory: &[u8], file: u64) -> anyhow::Result<u64> {
        let mut flags = read_u32(memory, file + io::FILE_FIELD_6 as u64)?;
        if let Some(nonblocking) = self.nonblocking_state(file) {
            flags &= !(u64::from(O_NONBLOCK) | O_ASYNC);
            if self.async_enabled(file) {
                flags |= O_ASYNC;
            }
            if nonblocking.get() {
                flags |= u64::from(O_NONBLOCK);
            }
        }
        if let Some(pipe) = self.pipes.get(&file) {
            flags &= !u64::from(O_DIRECT);
            if pipe.direct.get() {
                flags |= u64::from(O_DIRECT);
            }
        }
        Ok(flags)
    }

    fn fcntl(&mut self, memory: &mut [u8], regs: u64) -> anyhow::Result<u64> {
        let fd = read_u64(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u32;
        let command = read_u64(memory, regs + 8)?;
        if matches!(command, 0 | 1030) {
            let minimum = read_u32(memory, regs + 16)? as u32;
            if self.descriptor_file(fd).is_none() {
                return Ok(-9i64 as u64);
            }
            if minimum >= self.fd_limit(memory)? {
                return Ok(-22i64 as u64);
            }
            return self.duplicate(memory, fd, minimum, command == 1030);
        }
        let Some(slot) = self.files.get_mut(&fd) else {
            return Ok(-9i64 as u64);
        };
        let Some(file) = slot.file else {
            return Ok(-9i64 as u64);
        };
        if !matches!(command, F_GETFD | F_SETFD | F_GETFL)
            && read_u32(memory, file + io::FILE_FIELD_6 as u64)? & O_PATH != 0
        {
            return Ok(-9i64 as u64);
        }
        match command {
            F_GETFD => Ok(u64::from(slot.close_on_exec)),
            F_SETFD => {
                slot.close_on_exec = read_u64(memory, regs + 16)? & 1 != 0;
                Ok(0)
            }
            F_SETOWN => Ok(self.set_io_owner(file, read_u32(memory, regs + 16)? as i32)),
            F_GETOWN => self.io_owner(file, None),
            F_SETOWN_EX => self.set_io_owner_ex(file, read_u64(memory, regs + 16)?),
            F_GETOWN_EX => self.io_owner(file, Some(read_u64(memory, regs + 16)?)),
            F_GETFL => self.file_flags(memory, file),
            F_GETLK | F_SETLK | F_SETLKW | F_OFD_GETLK | F_OFD_SETLK | F_OFD_SETLKW => {
                let address = read_u64(memory, regs + 16)?;
                self.record_lock(memory, file, command, address)
            }
            F_SETPIPE_SZ | F_GETPIPE_SZ => {
                let Some(pipe) = self.pipes.get(&file) else {
                    return Ok(-9i64 as u64); // EBADF
                };
                Ok(if command == F_SETPIPE_SZ {
                    pipe.resize(read_u32(memory, regs + 16)? as u32)
                } else {
                    pipe.capacity()
                })
            }
            1033 | 1034 => {
                let handle = self.task.file(file)?;
                let Some(node) = &handle.temporary else {
                    return Ok(-22i64 as u64);
                };
                if command == 1034 {
                    return Ok(node.seals().map_or(-22i64 as u64, u64::from));
                }
                let mode = read_u32(memory, file + io::FILE_FIELD_1 as u64)?;
                if mode & u64::from(FMODE_WRITE) == 0 {
                    return Ok(-1i64 as u64);
                }
                Ok(node
                    .add_seals(read_u32(memory, regs + 16)? as u32)
                    .map_or_else(|error| -i64::from(error) as u64, |()| 0))
            }
            F_SETFL => {
                let flags = read_u32(memory, regs + 16)?;
                if let Some(nonblocking) = self.nonblocking_state(file) {
                    if self.pipes.contains_key(&file) || self.sockets.contains_key(&file) {
                        self.set_async(file, flags & O_ASYNC != 0);
                    }
                    nonblocking.set(flags & u64::from(O_NONBLOCK) != 0);
                    if let Some(pipe) = self.pipes.get(&file) {
                        pipe.direct.set(flags & u64::from(O_DIRECT) != 0);
                    }
                    return Ok(0);
                }
                let mask = u64::from(O_NONBLOCK) | 0x400; // O_APPEND
                let offset = file + io::FILE_FIELD_6 as u64;
                let old = read_u32(memory, offset)?;
                write_u32(memory, offset, ((old & !mask) | (flags & mask)) as u32)?;
                Ok(0)
            }
            _ => Ok(-22i64 as u64), // EINVAL
        }
    }

    fn io_call(&mut self, memory: &mut [u8], call: &str, args: &[u64]) -> anyhow::Result<u64> {
        match (call, args) {
            // A guest syscall runs to completion on one virtual CPU. Guest
            // superblocks cannot freeze, so no other task observes this count.
            ("percpu_counter_update", &[]) => Ok(0),
            // The descriptor table holds the file reference for the duration of the syscall.
            ("fdget_raw", &[fd]) => Ok(self.descriptor_file(fd as u32).unwrap_or(0)),
            ("fdget" | "fdget_pos" | "fget", &[fd]) => {
                let Some(file) = self.descriptor_file(fd as u32) else {
                    return Ok(0);
                };
                let mode = read_u32(memory, file + io::FILE_FIELD_1 as u64)?;
                Ok(if mode & u64::from(FMODE_PATH) != 0 {
                    0
                } else {
                    file
                })
            }
            ("fput", &[file]) | ("filp_flush", &[file, _]) => {
                self.task.file(file)?;
                Ok(0)
            }
            ("file_seek_cur_needs_f_lock", &[file]) => {
                self.task.file(file)?;
                let mode = read_u32(memory, file + io::FILE_FIELD_1 as u64)?;
                ensure!(
                    mode & u64::from(FMODE_ATOMIC_POS) != 0,
                    "Guest seek must be serialized by its descriptor"
                );
                Ok(0)
            }
            ("file_close_fd", &[fd]) => Ok(self
                .files
                .remove(&(fd as u32))
                .and_then(|slot| slot.file)
                .unwrap_or(0)),
            ("fput_close_sync", &[file]) => {
                self.release_file(file)?;
                Ok(0)
            }
            ("vfs_getattr_nosec", &[path, target, 2047, 0]) => {
                let file = path
                    .checked_sub(stat::FILE_FIELD_10 as u64)
                    .context("Invalid guest file path")?;
                fill_kstat(memory, target, self.file_metadata(file)?)?;
                Ok(0)
            }
            ("__arch_clear_user", &[address, count]) => {
                // siginfo_t has a fixed-size tail beyond kernel_siginfo_t.
                let zeros = [0; 128];
                let bytes = zeros
                    .get(..usize::try_from(count)?)
                    .context("Invalid siginfo padding")?;
                Ok(self.cpu.user_write(&mut self.task.user, address, bytes)? as u64)
            }
            ("__arch_copy_to_user", &[address, source, count]) => {
                let bytes = destination(memory, source, usize::try_from(count)?)?;
                Ok(self.cpu.user_write(&mut self.task.user, address, bytes)? as u64)
            }
            ("__arch_copy_from_user", &[target, address, count]) => {
                let Some(bytes) =
                    self.cpu
                        .user_read(&self.task.user, address, usize::try_from(count)?)?
                else {
                    return Ok(count);
                };
                destination(memory, target, bytes.len())?.copy_from_slice(&bytes);
                Ok(0)
            }
            _ => bail!("Unsupported Linux file I/O adapter {call}({args:?})"),
        }
    }

    fn limit_call(&mut self, call: &str, args: &[u64]) -> anyhow::Result<u64> {
        let task = self
            .limit_target
            .as_ref()
            .map_or(self.task.current_task, |target| target.task);
        match (call, args) {
            ("_raw_spin_lock", &[lock]) => {
                ensure!(
                    lock == task + limit::TASK_STRUCT_FIELD_107 as u64 && !self.limit_task_lock,
                    "Invalid guest task resource lock"
                );
                self.limit_task_lock = true;
            }
            ("_raw_spin_unlock", &[lock]) => {
                ensure!(
                    lock == task + limit::TASK_STRUCT_FIELD_107 as u64 && self.limit_task_lock,
                    "Invalid guest task resource unlock"
                );
                self.limit_task_lock = false;
            }
            ("find_task_by_vpid", &[pid]) => {
                return Ok(
                    if self.threads.ids().any(|tid| tid == pid) || pid == self.task.pid {
                        self.task.current_task
                    } else {
                        self.limit_target
                            .as_ref()
                            .filter(|target| target.tid == pid)
                            .map_or(0, |target| target.task)
                    },
                );
            }
            ("_raw_read_lock" | "_raw_read_unlock", &[_]) => {}
            ("ns_capable", &[_, 24]) => return Ok(u64::from(self.task.credentials.root())),
            // Each scheduler turn checks the process CPU clock against the
            // live Linux limit, so there is no separate host timer to rearm.
            ("update_rlimit_cpu", &[leader, _]) if leader == task => {}
            _ => bail!("Unsupported Linux resource-limit adapter {call}({args:?})"),
        }
        Ok(0)
    }

    fn futex_call(&mut self, memory: &[u8], call: &str, args: &[u64]) -> anyhow::Result<u64> {
        const SIZE_MASK: u64 = 3;
        const WORD_SIZE: u64 = 2;
        const ROBUST_UNLOCK: u64 = 0x0400;
        const SHARED: u64 = 0x0010;
        const CLOCK_REALTIME: u64 = 0x0020;
        match (call, args) {
            // libc probes for priority inheritance with FUTEX_UNLOCK_PI.
            ("futex_lock_pi" | "futex_unlock_pi" | "futex_wait_requeue_pi", _)
            | ("futex_requeue", &[_, _, _, _, _, _, _, 1]) => Ok(-38i64 as u64), // ENOSYS
            ("futex_wake", &[address, flags, _, count, bitset]) => {
                ensure!(
                    flags & SIZE_MASK == WORD_SIZE && flags & ROBUST_UNLOCK == 0,
                    "Unsupported guest futex wake flags"
                );
                if address % 4 != 0 || bitset as u32 == 0 {
                    return Ok(-22i64 as u64);
                }
                if !self
                    .task
                    .user
                    .permissions(address)
                    .is_some_and(|prot| prot & READ != 0)
                {
                    return Ok(-14i64 as u64);
                }
                Ok(self.wake_futex_waiters(
                    address,
                    bitset as u32,
                    (count as i32).max(0) as usize,
                    flags & SHARED != 0,
                ))
            }
            ("futex_wait", &[address, flags, expected, timeout, bitset]) => {
                ensure!(
                    flags & SIZE_MASK == WORD_SIZE,
                    "Unsupported guest futex word size"
                );
                let timeout = if timeout == 0 {
                    None
                } else {
                    Some(read_u64(memory, timeout)?)
                };
                self.wait_on_futex(
                    address,
                    expected as u32,
                    bitset as u32,
                    timeout,
                    flags & CLOCK_REALTIME != 0,
                    flags & SHARED != 0,
                )
            }
            ("ktime_get", []) => Ok(u64::try_from(self.clocks.elapsed().as_nanos())?),
            ("ktime_add_safe", &[time, offset]) => {
                Ok((time as i64).saturating_add(offset as i64) as u64)
            }
            _ => bail!("Unsupported Linux futex adapter {call}({args:?})"),
        }
    }

    fn static_key(&self, name: &str) -> anyhow::Result<bool> {
        match name {
            "crng_is_ready" => Ok(true),
            _ => bail!("Unknown Linux static key {name}"),
        }
    }

    fn random_call(&mut self, memory: &mut [u8], call: &str, args: &[u64]) -> anyhow::Result<u64> {
        match (call, args) {
            ("get_random_bytes_user", &[iter]) => {
                let iovec =
                    iter + (random::IOV_ITER_FIELD_4 + random::UNION_ANON_21_FIELD_0) as u64;
                let address = read_u64(memory, iovec + random::IOVEC_FIELD_0 as u64)?;
                let count = read_u64(memory, iovec + random::IOVEC_FIELD_1 as u64)?;
                self.read_random(address, count)
            }
            _ => bail!("Unsupported Linux entropy adapter {call}({args:?})"),
        }
    }

    fn read_random(&mut self, address: u64, count: u64) -> anyhow::Result<u64> {
        self.read_generated(address, count, |bytes| {
            getrandom::fill(bytes).context("Obtaining host entropy")
        })
    }

    fn read_generated(
        &mut self,
        mut address: u64,
        count: u64,
        mut fill: impl FnMut(&mut [u8]) -> anyhow::Result<()>,
    ) -> anyhow::Result<u64> {
        let mut remaining = count;
        let mut data = [0; PAGE];
        while remaining > 0 {
            let bytes = &mut data[..remaining.min(PAGE as u64) as usize];
            fill(bytes)?;
            let left = self.cpu.user_write(&mut self.task.user, address, bytes)?;
            let copied = (bytes.len() - left) as u64;
            address += copied;
            remaining -= copied;
            if left != 0 {
                break;
            }
        }
        let copied = count - remaining;
        Ok(if count != 0 && copied == 0 {
            -14i64 as u64
        } else {
            copied
        })
    }

    fn read_file(
        &mut self,
        memory: &mut [u8],
        target: u64,
        file: u64,
        address: u64,
        count: u64,
        pos: u64,
    ) -> anyhow::Result<u64> {
        ensure!(
            target == READ_GUEST_FILE,
            "Unexpected guest file read operation"
        );
        if let Some(pipe) = self.pipes.get(&file) {
            let result = pipe.read(count, |offset, bytes| {
                Ok(bytes.len()
                    - self.cpu.user_write(
                        &mut self.task.user,
                        address.wrapping_add(offset as u64),
                        bytes,
                    )?)
            })?;
            return Ok(self.pipe_result(result, pipe.nonblocking.get()));
        }
        if let Some(socket) = self.sockets.get(&file).cloned() {
            if count == 0 {
                return Ok(0);
            }
            return self.read_socket(&socket, address, count);
        }
        if let Some(event) = self.event_files.get(&file).cloned() {
            return self.read_event_file(&event, address, count);
        }
        if matches!(self.stream(file), Some(Stream::Input | Stream::Terminal)) {
            let Some(stdin) = &self.stdin else {
                return Ok(0);
            };
            // A blocking host read would also suspend every other guest task.
            let nonblocking =
                read_u32(memory, file + io::FILE_FIELD_6 as u64)? & u64::from(O_NONBLOCK) != 0;
            if count != 0
                && stdin.poll_for(
                    rustix::event::PollFlags::IN,
                    Some(&rustix::event::Timespec::default()),
                )? == 0
            {
                if !nonblocking {
                    self.waiting = true;
                    self.poll_wait.stdin = rustix::event::PollFlags::IN;
                }
                return Ok(-11i64 as u64);
            }
            let copied = stdin.read(usize::try_from(count)?, |bytes| {
                let written =
                    bytes.len() - self.cpu.user_write(&mut self.task.user, address, bytes)?;
                Ok(written)
            })?;
            return Ok(copied.map_or(-14i64 as u64, |bytes| bytes as u64));
        }
        if let FileData::Device(device) = self.task.file(file)?.data {
            return match device {
                Device::Null => Ok(0),
                Device::Tty | Device::Ptmx | Device::Pts(_) => Ok(-6i64 as u64), // ENXIO
                Device::Zero | Device::Full => self.read_generated(address, count, |_| Ok(())),
                Device::Random | Device::Urandom => self.read_random(address, count),
            };
        }
        ensure!(pos != 0, "Seekable guest file read without a position");
        let offset = read_u64(memory, pos)?;
        let copied = self.read_regular_at(file, address, count, offset)?;
        if (copied as i64) > 0 {
            write_u64(memory, pos, offset + copied)?;
        }
        Ok(copied)
    }

    fn read_regular_at(
        &mut self,
        file: u64,
        address: u64,
        count: u64,
        offset: u64,
    ) -> anyhow::Result<u64> {
        let handle = self.task.file(file)?;
        if handle.directory.is_some() {
            return Ok(-21i64 as u64);
        }
        let source = handle.data.clone();
        let temporary = handle.temporary.clone();
        // Some host files report zero size while still supplying data.
        let count = if matches!(source, FileData::Input(_)) {
            count
        } else {
            let size = temporary
                .as_ref()
                .map_or_else(|| source.len(), |node| node.metadata().size);
            size.saturating_sub(offset).min(count)
        };
        if count == 0 {
            return Ok(0);
        }
        let mut buffer = [0; 16 * 1024];
        let mut copied = 0;
        while copied < count {
            let chunk = (count - copied).min(buffer.len() as u64) as usize;
            let chunk = if let Some(node) = &temporary {
                match node.read_at(offset + copied, &mut buffer[..chunk]) {
                    Ok(chunk) => chunk,
                    Err(error) => return Ok((-i64::from(error)) as u64),
                }
            } else if let FileData::Input(input) = &source {
                match input.read_at(&mut buffer[..chunk], offset + copied) {
                    Ok(0) => return Ok(copied),
                    Ok(n) => n,
                    Err(_) if copied > 0 => return Ok(copied),
                    Err(_) => return Ok(-5i64 as u64), // EIO
                }
            } else {
                source.read_at(offset + copied, &mut buffer[..chunk])?
            };
            let Some(destination) = address.checked_add(copied) else {
                break;
            };
            let unwritten =
                self.cpu
                    .user_write(&mut self.task.user, destination, &buffer[..chunk])?;
            copied += (chunk - unwritten) as u64;
            if chunk == 0 || unwritten != 0 {
                break;
            }
        }
        if copied > 0
            && let Some(node) = temporary
        {
            node.notify(crate::kernel::inotify::ACCESS);
        }
        Ok(if copied == 0 { -14i64 as u64 } else { copied })
    }

    fn write_file(
        &mut self,
        target: u64,
        file: u64,
        mut address: u64,
        count: u64,
        position: u64,
    ) -> anyhow::Result<u64> {
        ensure!(
            target == WRITE_GUEST_STREAM && position == 0,
            "Unexpected guest stream write operation"
        );
        if let Some(pipe) = self.pipes.get(&file) {
            let result = pipe.write(count, |count| {
                self.cpu.user_read(&self.task.user, address, count)
            })?;
            return Ok(self.pipe_result(result, pipe.nonblocking.get()));
        }
        if let Some(socket) = self.sockets.get(&file).cloned() {
            return self.send_socket(&socket, address, count, 0);
        }
        if let Some(event) = self.event_files.get(&file).cloned() {
            return self.write_event_file(&event, address, count);
        }
        let control = self.control_file == Some(file);
        let stream = self.stream(file);
        let stdout = matches!(stream, Some(Stream::Output | Stream::Terminal));
        if !control
            && !stdout
            && stream != Some(Stream::Error)
            && let FileData::Device(device) = self.task.file(file)?.data
        {
            return Ok(match device {
                Device::Full => -28i64 as u64, // ENOSPC
                _ => count,
            });
        }
        ensure!(
            control || stdout || stream == Some(Stream::Error),
            "Missing guest output stream"
        );
        let limit = if control {
            count.min((4 - self.control.len()) as u64)
        } else {
            count
        };
        if count != 0 && limit == 0 {
            return Ok(-28i64 as u64);
        }
        let mut copied = 0;
        while copied < limit {
            let bytes_in_page = PAGE - (address as usize & (PAGE - 1));
            let chunk = (limit - copied).min(bytes_in_page as u64) as usize;
            let Some(bytes) = self.cpu.user_read(&self.task.user, address, chunk)? else {
                return Ok(if copied == 0 { -14i64 as u64 } else { copied });
            };
            if control {
                self.control.extend_from_slice(&bytes);
            } else {
                self.write_stdio(stdout, &bytes)?;
            }
            address += chunk as u64;
            copied += chunk as u64;
        }
        Ok(copied)
    }

    fn vectored_io(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        regs: u64,
        call: u64,
    ) -> anyhow::Result<u64> {
        const IOV_MAX: usize = 1024;
        const MAX_RW_COUNT: u64 = 0x7ffff000;
        let write = matches!(call, SYS_WRITEV | SYS_PWRITEV | SYS_PWRITEV2);
        let version_two = matches!(call, SYS_PREADV2 | SYS_PWRITEV2);
        let fd = read_u32(memory, regs + entry::PT_REGS_FIELD_1 as u64)? as u32;
        let Some(file) = self.descriptor_file(fd) else {
            return Ok(-9i64 as u64);
        };
        let mode = read_u32(memory, file + io::FILE_FIELD_1 as u64)? as u32;
        if mode & if write { FMODE_WRITE } else { FMODE_READ } == 0 {
            return Ok(-9i64 as u64);
        }
        if version_two && read_u32(memory, regs + 40)? != 0 {
            return Ok(-95i64 as u64); // EOPNOTSUPP
        }
        let offset = if matches!(call, SYS_READV | SYS_WRITEV) {
            None
        } else {
            // The low argument holds the entire offset on Linux AArch64.
            match read_u64(memory, regs + 24)? as i64 {
                -1 if version_two => None,
                offset if offset < 0 => return Ok(-22i64 as u64),
                offset if mode & if write { FMODE_PWRITE } else { FMODE_PREAD } != 0 => {
                    Some(offset as u64)
                }
                _ => return Ok(-29i64 as u64), // ESPIPE
            }
        };
        let list = read_u64(memory, regs + 8)?;
        let count = read_u64(memory, regs + 16)?;
        if count > IOV_MAX as u64 {
            return Ok(-22i64 as u64);
        }
        let Some(vectors) = self
            .cpu
            .user_read(&self.task.user, list, count as usize * 16)?
        else {
            return Ok(-14i64 as u64);
        };
        let mut parts = Vec::with_capacity(count as usize);
        let mut total = 0;
        for item in vectors.chunks_exact(16) {
            let base = read_u64(item, 0)?;
            let len = read_u64(item, 8)?;
            if (len as i64) < 0 {
                return Ok(-22i64 as u64);
            }
            let len = len.min(MAX_RW_COUNT - total);
            total += len;
            if len != 0 {
                parts.push((base, len));
            }
        }
        if let Some(pipe) = self.pipes.get(&file) {
            if !write {
                // One readv consumes at most one packet across all iovecs.
                let mut i = 0;
                let result = pipe.read(total, |_, mut bytes| {
                    let mut copied = 0;
                    while !bytes.is_empty() {
                        let (address, left) = &mut parts[i];
                        let n = bytes.len().min(*left as usize);
                        let missing =
                            self.cpu
                                .user_write(&mut self.task.user, *address, &bytes[..n])?;
                        copied += n - missing;
                        if missing != 0 {
                            break;
                        }
                        bytes = &bytes[n..];
                        *address = address.wrapping_add(n as u64);
                        *left -= n as u64;
                        if *left == 0 {
                            i += 1;
                        }
                    }
                    Ok(copied)
                })?;
                return Ok(self.pipe_result(result, pipe.nonblocking.get()));
            }
            let result = pipe.write(total, |count| {
                let mut bytes = Vec::with_capacity(count);
                for (base, len) in &parts {
                    let len = (*len).min((count - bytes.len()) as u64) as usize;
                    if len == 0 {
                        break;
                    }
                    let Some(part) = self.cpu.user_read(&self.task.user, *base, len)? else {
                        return Ok(None);
                    };
                    bytes.extend_from_slice(&part);
                }
                Ok(Some(bytes))
            })?;
            return Ok(self.pipe_result(result, pipe.nonblocking.get()));
        }
        if matches!(self.sockets.get(&file).map(Rc::as_ref), Some(Socket::Unix(socket)) if socket.kind() != 1)
        {
            return Ok(-95i64 as u64);
        }
        let pos = if mode & FMODE_STREAM == 0 {
            file + io::FILE_FIELD_12 as u64
        } else {
            0
        };
        if write && pos != 0 && total != 0 {
            return self.write_regular(memory, symbols, file, offset, &parts);
        }
        let mut copied = 0;
        for (base, len) in parts {
            let result = if write {
                self.write_file(WRITE_GUEST_STREAM, file, base, len, 0)?
            } else if let Some(offset) = offset {
                self.read_regular_at(file, base, len, offset + copied)?
            } else {
                self.read_file(memory, READ_GUEST_FILE, file, base, len, pos)?
            };
            if (result as i64) < 0 {
                if copied == 0 {
                    return Ok(result);
                }
                self.waiting = false;
                return Ok(copied);
            }
            copied += result;
            if result < len {
                break;
            }
        }
        Ok(copied)
    }

    fn write_stdio(&mut self, stdout: bool, bytes: &[u8]) -> host_io::Result<()> {
        #[cfg(test)]
        if self.stdin.is_none() {
            let output = if stdout {
                &mut self.stdout
            } else {
                &mut self.stderr
            };
            return output.write_all(bytes);
        }
        if stdout {
            let mut output = host_io::stdout().lock();
            output.write_all(bytes)?;
            output.flush()
        } else {
            host_io::stderr().lock().write_all(bytes)
        }
    }

    fn seek_file(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        target: u64,
        file: u64,
        offset: u64,
        whence: u64,
    ) -> anyhow::Result<u64> {
        ensure!(target == SEEK_GUEST_FILE, "Unexpected guest seek operation");
        let handle = self.task.file(file)?;
        const SEEK_SET: u64 = 0;
        const SEEK_DATA: u64 = 3;
        const SEEK_HOLE: u64 = 4;
        let (offset, whence) = if matches!(whence, SEEK_DATA | SEEK_HOLE)
            && let Some(node) = handle.temporary.as_ref().filter(|node| node.is_file())
        {
            let Some(position) = node.seek_extent(offset, whence == SEEK_DATA) else {
                return Ok(-6i64 as u64); // ENXIO
            };
            // Let the translated Linux helper update the open file description.
            (position, SEEK_SET)
        } else {
            (offset, whence)
        };
        let size = handle.directory.as_ref().map_or_else(
            || {
                handle
                    .temporary
                    .as_ref()
                    .map_or(handle.data.len(), |node| node.metadata().size)
            },
            |entries| entries.len() as u64,
        );
        io::generic_file_llseek_size(
            memory,
            symbols,
            self,
            file,
            offset,
            whence,
            i64::MAX as u64,
            size,
        )
    }

    fn file_metadata(&self, file: u64) -> anyhow::Result<FileMetadata> {
        let handle = self.task.file(file)?;
        let mut metadata = handle
            .temporary
            .as_ref()
            .map(|node| node.metadata())
            .or(handle.metadata)
            .context("Guest file has no metadata")?;
        if matches!(handle.data, FileData::Input(_)) {
            metadata.size = handle.data.len();
        }
        Ok(metadata)
    }

    fn iterate_dir(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        file: u64,
        context: u64,
    ) -> anyhow::Result<u64> {
        ensure!(
            read_u64(memory, context)? == symbols.address("filldir64")?,
            "Unexpected directory iterator callback"
        );
        ensure!(
            !self.name_live,
            "Directory names would overwrite a borrowed guest filename"
        );
        let directory = self
            .task
            .file(file)?
            .directory_path
            .as_deref()
            .and_then(|path| self.proc_directory(path, true));
        if let Some(dir @ (procfs::ProcDirectory::Fds(_) | procfs::ProcDirectory::FdInfo(_))) =
            directory
        {
            let entries = self.proc_entries(dir);
            self.task
                .files
                .get_mut(&file)
                .context("Missing guest descriptor directory")?
                .directory = Some(entries);
        }
        let Some(entries) = self.task.file(file)?.directory.as_ref() else {
            return Ok(-20i64 as u64);
        };
        let mut position = read_u64(memory, file + io::FILE_FIELD_12 as u64)?;
        let length = entries.len() as u64;
        let flags = read_u32(memory, context + readdir::DIR_CONTEXT_FIELD_3 as u64)?;
        while position < length {
            let entry = self
                .task
                .file(file)?
                .directory
                .as_ref()
                .context("Guest directory was closed")?[position as usize]
                .clone();
            let name = self.scratch.bytes;
            destination(memory, name, entry.name.len())?.copy_from_slice(entry.name.as_ref());
            if readdir::filldir64(
                memory,
                symbols,
                self,
                context,
                name,
                entry.name.len() as u64,
                position,
                entry.inode,
                entry.kind | flags,
            )? == 0
            {
                break;
            }
            position += 1;
        }
        write_u64(
            memory,
            context + readdir::DIR_CONTEXT_FIELD_1 as u64,
            position,
        )?;
        write_u64(memory, file + io::FILE_FIELD_12 as u64, position)?;
        Ok(0)
    }

    fn store_user(&mut self, address: u64, bytes: &[u8]) -> anyhow::Result<usize> {
        self.cpu.user_write(&mut self.task.user, address, bytes)
    }

    fn find_byte(
        &self,
        memory: &mut [u8],
        address: u64,
        byte: u64,
        length: u64,
    ) -> anyhow::Result<u64> {
        let bytes = destination(memory, address, usize::try_from(length)?)?;
        Ok(bytes
            .iter()
            .position(|&value| value == byte as u8)
            .map_or(0, |position| address + position as u64))
    }

    #[cfg(test)]
    pub(super) fn file_from_fd(&self, fd: u64) -> anyhow::Result<&[u8]> {
        let file = self
            .descriptor_file(u32::try_from(fd)?)
            .context("Guest fd is not open")?;
        match self.task.file(file)?.data {
            FileData::Bytes(bytes) => Ok(bytes),
            _ => bail!("Expected an in-memory test file"),
        }
    }

    #[cfg(test)]
    pub(super) fn file_position(&self, memory: &[u8], fd: u64) -> anyhow::Result<u64> {
        let file = self
            .descriptor_file(u32::try_from(fd)?)
            .context("Guest fd is not open")?;
        Ok(read_u64(memory, file + io::FILE_FIELD_12 as u64)?)
    }

    #[cfg(test)]
    pub(super) fn tid_address(&self, memory: &[u8]) -> anyhow::Result<u64> {
        Ok(read_u64(
            memory,
            self.task.current_task + fork::TASK_STRUCT_FIELD_70 as u64,
        )?)
    }

    #[cfg(test)]
    pub(super) fn robust_list(&self, memory: &[u8]) -> anyhow::Result<u64> {
        Ok(read_u64(
            memory,
            self.task.current_task + futex::TASK_STRUCT_FIELD_124 as u64,
        )?)
    }
}

fn guest_id(
    memory: &[u8],
    symbols: &Symbols,
    credentials: u64,
    field: usize,
    overflow: &str,
) -> anyhow::Result<u32> {
    let id = read_u32(memory, credentials + field as u64)? as u32;
    if id == u32::MAX {
        return Ok(read_u32(memory, symbols.address(overflow)?)? as u32);
    }
    Ok(id)
}

fn fill_kstat(memory: &mut [u8], target: u64, metadata: FileMetadata) -> anyhow::Result<()> {
    write_u16(memory, target + stat::KSTAT_FIELD_1 as u64, metadata.mode)?;
    write_u32(memory, target + stat::KSTAT_FIELD_2 as u64, metadata.links)?;
    write_u32(memory, target + stat::KSTAT_FIELD_3 as u64, PAGE as u32)?;
    write_u64(memory, target + stat::KSTAT_FIELD_6 as u64, metadata.inode)?;
    write_u32(
        memory,
        target + stat::KSTAT_FIELD_7 as u64,
        metadata.filesystem as u32,
    )?;
    write_u32(memory, target + stat::KSTAT_FIELD_8 as u64, metadata.device)?;
    write_u32(
        memory,
        target + stat::KSTAT_FIELD_9 as u64,
        metadata.owner.0,
    )?;
    write_u32(
        memory,
        target + stat::KSTAT_FIELD_10 as u64,
        metadata.owner.1,
    )?;
    write_u64(memory, target + stat::KSTAT_FIELD_11 as u64, metadata.size)?;
    for (offset, timestamp) in [
        (stat::KSTAT_FIELD_12, metadata.accessed),
        (stat::KSTAT_FIELD_13, metadata.modified),
        (stat::KSTAT_FIELD_14, metadata.changed),
    ] {
        let address = target + offset as u64;
        write_u64(memory, address, timestamp.tv_sec as u64)?;
        write_u64(
            memory,
            address + stat::TIMESPEC64_FIELD_1 as u64,
            timestamp.tv_nsec as u64,
        )?;
    }
    write_u64(
        memory,
        target + stat::KSTAT_FIELD_16 as u64,
        metadata
            .allocated_blocks
            .unwrap_or_else(|| metadata.size.div_ceil(512)),
    )?;
    Ok(())
}

#[test]
fn descriptor_limit_fits_the_kernel_workspace() -> anyhow::Result<()> {
    use super::super::{KERNEL_MEMORY, Rootfs};

    let rootfs = Rootfs::default();
    let mut memory = vec![0; KERNEL_MEMORY];
    let mut symbols = Symbols::default();
    let mut task = ElfLoader::new(&mut memory, &mut symbols, &rootfs, true)?;
    task.exec_finalized = true;
    let mut cpu = CpuProbe::rust_with_limit(64 * 1024 * 1024);
    let mut context = SyscallContext::new(&mut task, &mut cpu, &mut memory, &mut symbols)?;
    // Exercise the entire hard limit, including the lazily backed slots.
    write_u64(
        &mut memory,
        context.resource_limits + (resource_limits::NOFILE * limit::RLIMIT_SIZE) as u64,
        u64::from(FILE_TABLE_SIZE),
    )?;
    let mut call = |number, arg| {
        let mut regs = [0; 31];
        regs[0] = arg;
        regs[8] = number;
        context.dispatch_svc(&mut memory, &symbols, &regs, 0, 0)
    };
    for fd in 3..FILE_TABLE_SIZE {
        assert_eq!(call(SYS_EVENTFD2, 0)?, u64::from(fd));
    }
    assert_eq!(call(SYS_EVENTFD2, 0)? as i64, -24); // EMFILE
    assert_eq!(call(SYS_CLOSE, 3)?, 0);
    assert_eq!(call(SYS_EVENTFD2, 0)?, 3);
    Ok(())
}
