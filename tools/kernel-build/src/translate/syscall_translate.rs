use std::collections::BTreeSet;
use std::io::{BufRead, Write};
use std::path::Path;

use anyhow::{Context as _, bail, ensure};

use super::ir::{Address, Call, Operand};
use super::layout::Layout;
use super::{Emission, FunctionSpec, emit_address, open_ir, translate_module};

const ENTRY_TYPES: &[&str] = &["%struct.pt_regs"];
const MMAP_TYPES: &[&str] = &[
    "%struct.pt_regs",
    "%struct.task_struct",
    "%struct.anon.5",
    "%struct.list_head",
    "%struct.vma_iterator",
    "%struct.ma_state",
    "%struct.signal_struct",
    "%struct.rlimit",
    "%struct.vm_area_struct",
    "%struct.vma_flags_t",
    "%struct.file",
    "%struct.file_operations",
    "%struct.inode",
];
const STAT_TYPES: &[&str] = &[
    "%struct.pt_regs",
    "%struct.path",
    "%struct.dentry",
    "%struct.inode",
    "%struct.inode_operations",
    "%struct.kstat",
    "%struct.stat",
    "%struct.timespec64",
    "%struct.file",
];
const OPEN_TYPES: &[&str] = &[
    "%struct.pt_regs",
    "%struct.path",
    "%struct.dentry",
    "%struct.inode",
    "%struct.vfsmount",
    "%struct.task_struct",
    "%struct.cred",
    "%struct.open_how",
    "%struct.open_flags",
];
const IO_TYPES: &[&str] = &[
    "%struct.pt_regs",
    "%struct.file",
    "%struct.file_operations",
    "%struct.kiocb",
    "%struct.iov_iter",
    "%struct.inode",
    "%struct.super_block",
    "%struct.sb_writers",
    "%struct.percpu_rw_semaphore",
    "%struct.thread_info",
];
const READDIR_TYPES: &[&str] = &[
    "%struct.pt_regs",
    "%struct.getdents_callback64",
    "%struct.dir_context",
    "%struct.linux_dirent64",
    "%struct.task_struct",
];
const POLL_TYPES: &[&str] = &[
    "%struct.pt_regs",
    "%struct.task_struct",
    "%struct.signal_struct",
    "%struct.rlimit",
    "%struct.file",
    "%struct.file_operations",
    "%struct.poll_list",
    "%struct.pollfd",
    "%struct.poll_table_struct",
    "%struct.poll_wqueues",
    "%struct.timespec64",
];
const SIGNAL_TYPES: &[&str] = &[
    "%struct.pt_regs",
    "%struct.k_sigaction",
    "%struct.sigaction",
    "%struct.sigset_t",
    "%struct.sigaltstack",
    "%struct.sighand_struct",
    "%struct.signal_struct",
    "%struct.task_struct",
    "%struct.thread_info",
    "%struct.sigpending",
    "%struct.list_head",
    "%struct.k_itimer",
    "%struct.sigqueue",
    "%struct.hlist_node",
];
const EXIT_TYPES: &[&str] = &[
    "%struct.pt_regs",
    "%struct.task_struct",
    "%struct.signal_struct",
    "%struct.wait_opts",
    "%struct.rusage",
];
const UTIL_TYPES: &[&str] = &[
    "%struct.task_struct",
    "%struct.anon.18",
    "%struct.list_head",
];
const VMA_TYPES: &[&str] = &[
    "%struct.task_struct",
    "%struct.anon.2",
    "%struct.list_head",
    "%struct.vma_iterator",
    "%struct.ma_state",
];
const MPROTECT_TYPES: &[&str] = &[
    "%struct.pt_regs",
    "%struct.task_struct",
    "%struct.anon.27",
    "%struct.anon",
    "%struct.mmu_gather",
    "%struct.vma_iterator",
    "%struct.ma_state",
    "%struct.vm_area_struct",
    "%struct.vm_operations_struct",
];
const FORK_TYPES: &[&str] = &[
    "%struct.pt_regs",
    "%struct.task_struct",
    "%struct.thread_info",
    "%struct.clone_args",
    "%struct.kernel_clone_args",
    "%struct.completion",
    "%struct.pid",
];
const FUTEX_TYPES: &[&str] = &[
    "%struct.pt_regs",
    "%struct.task_struct",
    "%struct.timespec64",
];
const LIMIT_TYPES: &[&str] = &[
    "%struct.pt_regs",
    "%struct.task_struct",
    "%struct.thread_info",
    "%struct.signal_struct",
    "%struct.rlimit",
    "%struct.rlimit64",
    "%struct.cred",
];
const RANDOM_TYPES: &[&str] = &[
    "%struct.pt_regs",
    "%struct.iov_iter",
    "%union.anon.21",
    "%struct.iovec",
];
const CLOCK_TYPES: &[&str] = &["%struct.pt_regs", "%struct.timespec64", "%struct.k_clock"];
const TIME_TYPES: &[&str] = &[
    "%struct.timespec64",
    "%struct.__kernel_timespec",
    "%struct.__kernel_old_timeval",
    "%struct.pt_regs",
    "%struct.timezone",
];
const CWD_TYPES: &[&str] = &[
    "%struct.pt_regs",
    "%struct.path",
    "%struct.prepend_buffer",
    "%struct.thread_info",
    "%struct.task_struct",
    "%struct.fs_struct",
    "%struct.dentry",
    "%struct.hlist_bl_node",
];

const ENTRY: &[FunctionSpec] = &[FunctionSpec {
    name: "do_el0_svc",
    returns: "void",
    params: &["ptr"],
    takes_memblock: false,
}];
const ARCH: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_mmap",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_ni_syscall",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
];
const MMAP: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_brk",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "mmap_write_unlock",
        returns: "void",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "check_brk_limits",
        returns: "i32",
        params: &["i64", "i64"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "ksys_mmap_pgoff",
        returns: "i64",
        params: &["i64", "i64", "i64", "i64", "i64", "i64"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "do_mmap",
        returns: "i64",
        params: &[
            "ptr", "i64", "i64", "i64", "i64", "i64", "i64", "ptr", "ptr",
        ],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "file_mmap_ok",
        returns: "i1",
        params: &["ptr", "ptr", "i64", "i64"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_munmap",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
];
const UTIL: &[FunctionSpec] = &[FunctionSpec {
    name: "vm_mmap_pgoff",
    returns: "i64",
    params: &["ptr", "i64", "i64", "i64", "i64", "i64"],
    takes_memblock: false,
}];
const VMA: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__vm_munmap",
        returns: "i32",
        params: &["i64", "i64", "i1"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "do_vmi_munmap",
        returns: "i32",
        params: &["ptr", "ptr", "i64", "i64", "ptr", "i1"],
        takes_memblock: false,
    },
];
const MPROTECT: &[FunctionSpec] = &[FunctionSpec {
    name: "__arm64_sys_mprotect",
    returns: "i64",
    params: &["ptr"],
    takes_memblock: false,
}];
const FORK: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_set_tid_address",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_clone",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_clone3",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "copy_clone_args_from_user",
        returns: "i32",
        params: &["ptr", "ptr", "i64"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "kernel_clone",
        returns: "i32",
        params: &["ptr"],
        takes_memblock: false,
    },
];
const FUTEX: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_set_robust_list",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_futex",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "do_futex",
        returns: "i64",
        params: &["ptr", "i32", "i32", "ptr", "ptr", "i32", "i32"],
        takes_memblock: false,
    },
];
const UNIMPLEMENTED: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_socket",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "sys_ni_syscall",
        returns: "i64",
        params: &[],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_rseq",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
];
const LIMIT: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_prlimit64",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "do_prlimit",
        returns: "i32",
        params: &["ptr", "i32", "ptr", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_getpid",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_gettid",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_getuid",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_geteuid",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_getgid",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_getegid",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
];
const RANDOM: &[FunctionSpec] = &[FunctionSpec {
    name: "__arm64_sys_getrandom",
    returns: "i64",
    params: &["ptr"],
    takes_memblock: false,
}];
const ITER: &[FunctionSpec] = &[FunctionSpec {
    name: "import_ubuf",
    returns: "i32",
    params: &["i32", "ptr", "i64", "ptr"],
    takes_memblock: false,
}];
const CLOCK: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_clock_gettime",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_clock_getres",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
];
const TIME: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_gettimeofday",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "put_timespec64",
        returns: "i32",
        params: &["ptr", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "get_timespec64",
        returns: "i32",
        params: &["ptr", "ptr"],
        takes_memblock: false,
    },
];
const CWD: &[FunctionSpec] = &[FunctionSpec {
    name: "__arm64_sys_getcwd",
    returns: "i64",
    params: &["ptr"],
    takes_memblock: false,
}];
const STAT: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_readlinkat",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "do_readlinkat",
        returns: "i32",
        params: &["i32", "ptr", "ptr", "i32"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_newfstat",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_newfstatat",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "vfs_fstat",
        returns: "i32",
        params: &["i32", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "vfs_fstatat",
        returns: "i32",
        params: &["i32", "ptr", "ptr", "i32"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "vfs_statx",
        returns: "i32",
        params: &["i32", "ptr", "i32", "ptr", "i32"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "cp_new_stat",
        returns: "i32",
        params: &["ptr", "ptr"],
        takes_memblock: false,
    },
];
const OPEN: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_faccessat",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "do_faccessat",
        returns: "i32",
        params: &["i32", "ptr", "i32", "i32"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_openat",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "do_sys_open",
        returns: "i32",
        params: &["i32", "ptr", "i32", "i16"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "do_sys_openat2",
        returns: "i32",
        params: &["i32", "ptr", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "build_open_flags",
        returns: "i32",
        params: &["ptr", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_close",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
];
const IO: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_read",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_pread64",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "ksys_read",
        returns: "i64",
        params: &["i32", "ptr", "i64"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "ksys_pread64",
        returns: "i64",
        params: &["i32", "ptr", "i64", "i64"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "vfs_read",
        returns: "i64",
        params: &["ptr", "ptr", "i64", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_write",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "ksys_write",
        returns: "i64",
        params: &["i32", "ptr", "i64"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "vfs_write",
        returns: "i64",
        params: &["ptr", "ptr", "i64", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_lseek",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "generic_file_llseek_size",
        returns: "i64",
        params: &["ptr", "i64", "i32", "i64", "i64"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "rw_verify_area",
        returns: "i32",
        params: &["i32", "ptr", "ptr", "i64"],
        takes_memblock: false,
    },
];
const READDIR: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_getdents64",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "filldir64",
        returns: "i1",
        params: &["ptr", "ptr", "i32", "i64", "i64", "i32"],
        takes_memblock: false,
    },
];
const POLL: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_ppoll",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "do_sys_poll",
        returns: "i32",
        params: &["ptr", "i32", "ptr"],
        takes_memblock: false,
    },
];
const SIGNAL: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_rt_sigaction",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "do_sigaction",
        returns: "i32",
        params: &["i32", "ptr", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "sigaction_compat_abi",
        returns: "void",
        params: &["ptr", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_rt_sigprocmask",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "sigprocmask",
        returns: "i32",
        params: &["i32", "ptr", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__set_current_blocked",
        returns: "void",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__set_task_blocked",
        returns: "void",
        params: &["ptr", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_sigaltstack",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "do_sigaltstack",
        returns: "i32",
        params: &["ptr", "ptr", "i64"],
        takes_memblock: false,
    },
];
const EXIT: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_exit_group",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_exit",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "do_group_exit",
        returns: "void",
        params: &["i32"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_wait4",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "kernel_wait4",
        returns: "i64",
        params: &["i32", "ptr", "i32", "ptr"],
        takes_memblock: false,
    },
];
const EXEC_SVC: &[FunctionSpec] = &[FunctionSpec {
    name: "__arm64_sys_execve",
    returns: "i64",
    params: &["ptr"],
    takes_memblock: false,
}];

struct Unit {
    name: &'static str,
    layout: &'static str,
    file: &'static str,
    types: &'static [&'static str],
    functions: &'static [FunctionSpec],
    imports: &'static str,
}

const UNITS: &[Unit] = &[
    Unit {
        name: "entry",
        layout: "svc",
        file: "arch/arm64/kernel/syscall.ll",
        types: ENTRY_TYPES,
        functions: ENTRY,
        imports: "read_u64, write_u32, write_u64",
    },
    Unit {
        name: "arch",
        layout: "arch",
        file: "arch/arm64/kernel/sys.ll",
        types: ENTRY_TYPES,
        functions: ARCH,
        imports: "read_u64",
    },
    Unit {
        name: "mmap",
        layout: "brk",
        file: "mm/mmap.ll",
        types: MMAP_TYPES,
        functions: MMAP,
        imports: "EarlyKernelFault, check_guest_frame, fill_guest_bytes, read_u16, read_u32, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "util",
        layout: "util",
        file: "mm/util.ll",
        types: UTIL_TYPES,
        functions: UTIL,
        imports: "check_guest_frame, read_u32, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "vma",
        layout: "vma",
        file: "mm/vma.ll",
        types: VMA_TYPES,
        functions: VMA,
        imports: "check_guest_frame, fill_guest_bytes, read_u32, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "mprotect",
        layout: "mprotect",
        file: "mm/mprotect.ll",
        types: MPROTECT_TYPES,
        functions: MPROTECT,
        imports: "EarlyKernelFault, check_guest_frame, fill_guest_bytes, read_u32, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "fork",
        layout: "fork",
        file: "kernel/fork.ll",
        types: FORK_TYPES,
        functions: FORK,
        imports: "check_guest_frame, fill_guest_bytes, read_u32, read_u64, write_byte, write_u32, write_u64",
    },
    Unit {
        name: "futex",
        layout: "futex",
        file: "kernel/futex/syscalls.ll",
        types: FUTEX_TYPES,
        functions: FUTEX,
        imports: "check_guest_frame, fill_guest_bytes, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "unimplemented",
        layout: "unimplemented",
        file: "kernel/sys_ni.ll",
        types: &[],
        functions: UNIMPLEMENTED,
        imports: "",
    },
    Unit {
        name: "limit",
        layout: "limit",
        file: "kernel/sys.ll",
        types: LIMIT_TYPES,
        functions: LIMIT,
        imports: "check_guest_frame, fill_guest_bytes, move_bytes, read_u32, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "random",
        layout: "random",
        file: "drivers/char/random.ll",
        types: RANDOM_TYPES,
        functions: RANDOM,
        imports: "check_guest_frame, fill_guest_bytes, read_u32, read_u64",
    },
    Unit {
        name: "iter",
        layout: "iter",
        file: "lib/iov_iter.ll",
        types: &["%struct.iov_iter"],
        functions: ITER,
        imports: "write_byte, write_u64",
    },
    Unit {
        name: "clock",
        layout: "clock",
        file: "kernel/time/posix-timers.ll",
        types: CLOCK_TYPES,
        functions: CLOCK,
        imports: "check_guest_frame, fill_guest_bytes, read_u64",
    },
    Unit {
        name: "time",
        layout: "time",
        file: "kernel/time/time.ll",
        types: TIME_TYPES,
        functions: TIME,
        imports: "check_guest_frame, fill_guest_bytes, read_u64, write_u64",
    },
    Unit {
        name: "cwd",
        layout: "cwd",
        file: "fs/d_path.ll",
        types: CWD_TYPES,
        functions: CWD,
        imports: "check_guest_frame, move_bytes, read_u32, read_u64, write_byte, write_u32, write_u64",
    },
    Unit {
        name: "stat",
        layout: "stat",
        file: "fs/stat.ll",
        types: STAT_TYPES,
        functions: STAT,
        imports: "check_guest_frame, fill_guest_bytes, read_byte, read_u16, read_u32, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "open",
        layout: "open",
        file: "fs/open.ll",
        types: OPEN_TYPES,
        functions: OPEN,
        imports: "check_guest_frame, fill_guest_bytes, read_byte, read_u16, read_u32, read_u64, write_u16, write_u32, write_u64",
    },
    Unit {
        name: "io",
        layout: "io",
        file: "fs/read_write.ll",
        types: IO_TYPES,
        functions: IO,
        imports: "EarlyKernelFault, check_guest_frame, fill_guest_bytes, read_u16, read_u32, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "readdir",
        layout: "readdir",
        file: "fs/readdir.ll",
        types: READDIR_TYPES,
        functions: READDIR,
        imports: "check_guest_frame, read_byte, read_u16, read_u32, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "poll",
        layout: "poll",
        file: "fs/select.ll",
        types: POLL_TYPES,
        functions: POLL,
        imports: "check_guest_frame, fill_guest_bytes, read_u16, read_u32, read_u64, write_u16, write_u32, write_u64",
    },
    Unit {
        name: "signal",
        layout: "signal",
        file: "kernel/signal.ll",
        types: SIGNAL_TYPES,
        functions: SIGNAL,
        imports: "check_guest_frame, fill_guest_bytes, move_bytes, read_u32, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "exit",
        layout: "exit",
        file: "kernel/exit.ll",
        types: EXIT_TYPES,
        functions: EXIT,
        imports: "check_guest_frame, fill_guest_bytes, read_u32, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "exec_svc",
        layout: "exec-svc",
        file: "fs/exec.ll",
        types: ENTRY_TYPES,
        functions: EXEC_SVC,
        imports: "read_u64",
    },
];

pub(super) fn layout_types(mode: &str) -> Option<&'static [&'static str]> {
    let name = mode.strip_suffix("-layout-ir")?;
    UNITS
        .iter()
        .find(|unit| unit.layout == name)
        .map(|unit| unit.types)
}

pub(super) fn emit_call(output: &mut impl Write, caller: &str, call: &Call) -> anyhow::Result<()> {
    let callee = call.target.as_str();
    let args = call.arguments.iter().map(emit_address).collect::<Vec<_>>();
    let expression = match (callee, args.as_slice(), &call.result) {
        (_, [regs], Some(_)) if call.indirect && caller == "do_el0_svc" => {
            format!(
                "super::dispatch(memory, symbols, loader, {}, {regs})?",
                call.target
            )
        }
        (_, [file, buffer, count, pos], Some(_)) if call.indirect && caller == "vfs_read" => {
            format!(
                "loader.read_file(memory, {}, {file}, {buffer}, {count}, {pos})?",
                call.target
            )
        }
        (_, [file, buffer, count, pos], Some(_)) if call.indirect && caller == "vfs_write" => {
            format!(
                "loader.write_file({}, {file}, {buffer}, {count}, {pos})?",
                call.target
            )
        }
        (_, [_, _], Some(_)) if call.indirect && caller == "vfs_write" => {
            format!(
                "loader.io_call(memory, \"write_iter\", &[{}])?",
                args.join(", ")
            )
        }
        (_, [file, table], Some(_)) if call.indirect && caller == "do_sys_poll" => {
            format!(
                "loader.poll_file(memory, {}, {file}, {table})?",
                call.target
            )
        }
        (_, [_, _], Some(_)) if call.indirect && caller == "vfs_read" => {
            format!(
                "loader.io_call(memory, \"read_iter\", &[{}])?",
                args.join(", ")
            )
        }
        (_, [file, offset, whence], Some(_)) if call.indirect && caller == "__arm64_sys_lseek" => {
            format!(
                "loader.seek_file(memory, symbols, {}, {file}, {offset}, {whence})?",
                call.target
            )
        }
        (_, [_, _, _, _], Some(_)) if call.indirect && caller == "__arm64_sys_mprotect" => {
            format!(
                "loader.vm_call(memory, \"vm_ops_mprotect\", &[{}])?",
                args.join(", ")
            )
        }
        (_, [clock, output], Some(_))
            if call.indirect
                && matches!(
                    caller,
                    "__arm64_sys_clock_gettime" | "__arm64_sys_clock_getres"
                ) =>
        {
            let resolution = caller == "__arm64_sys_clock_getres";
            format!(
                "loader.clock_value(memory, {}, {clock}, {output}, {resolution})?",
                call.target
            )
        }
        (_, _, _) if call.indirect => bail!("Unexpected syscall indirect call {callee}"),
        ("ktime_get_real_ts64", [timespec], None) => {
            format!("loader.read_realtime(memory, {timespec})?")
        }
        ("llvm.lifetime.start.p0" | "llvm.lifetime.end.p0", [_, _], None) => return Ok(()),
        ("llvm.memset.p0.i64", [dst, value, size, _], None) => {
            ensure!(
                matches!(call.arguments[3], Address::Direct(Operand::Bits(0))),
                "Volatile memset is unsupported"
            );
            format!("fill_guest_bytes(memory, {dst}, {size}, {value} as u8)?")
        }
        ("llvm.memcpy.p0.p0.i64", [dst, source, size, _], None) => {
            ensure!(
                matches!(call.arguments[3], Address::Direct(Operand::Bits(0))),
                "Volatile memcpy is unsupported"
            );
            format!("move_bytes(memory, {dst}, {source}, {size})?")
        }
        (
            "down_write_killable"
            | "up_write"
            | "__mm_reset_vma_seqcounts"
            | "mas_find"
            | "mas_prev"
            | "do_vmi_align_munmap"
            | "do_brk_flags"
            | "__mm_populate"
            | "__get_unmapped_area"
            | "capable"
            | "syscall_trace_enter"
            | "syscall_trace_exit"
            | "__task_pid_nr_ns",
            args,
            _,
        ) => {
            format!(
                "loader.syscall_call(memory, symbols, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        (
            "mmap_region"
            | "mt_find"
            | "can_do_mlock"
            | "memfd_check_seals_mmap"
            | "mprotect_fixup"
            | "tlb_gather_mmu"
            | "tlb_finish_mmu",
            args,
            _,
        ) => {
            format!(
                "loader.vm_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        (
            "getname_flags"
            | "getname_uflags"
            | "__getname_maybe_null"
            | "filename_lookup"
            | "path_put"
            | "touch_atime"
            | "vfs_readlink"
            | "vfs_statx_path"
            | "putname",
            args,
            _,
        ) => {
            format!(
                "loader.path_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        (
            "prepare_creds"
            | "__put_cred"
            | "path_noexec"
            | "inode_permission"
            | "__mnt_is_readonly"
            | "get_unused_fd_flags"
            | "put_unused_fd"
            | "do_file_open"
            | "fd_install",
            args,
            _,
        ) => {
            format!(
                "loader.open_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        (
            "fdget_pos"
            | "fdget"
            | "fdget_raw"
            | "__f_unlock_pos"
            | "fput"
            | "vfs_getattr_nosec"
            | "file_seek_cur_needs_f_lock"
            | "__percpu_down_read"
            | "__percpu_up_read"
            | "percpu_counter_update"
            | "__arch_copy_to_user"
            | "__arch_copy_from_user"
            | "fget"
            | "file_close_fd"
            | "filp_flush"
            | "fput_close_sync",
            args,
            _,
        ) => {
            format!(
                "loader.io_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        ("iterate_dir", [file, context], Some(_)) => {
            format!("loader.iterate_dir(memory, symbols, {file}, {context})?")
        }
        (
            "poll_select_set_timeout"
            | "set_user_sigmask"
            | "poll_select_finish"
            | "select_estimate_accuracy"
            | "schedule_hrtimeout_range"
            | "poll_freewait"
            | "__kmalloc_noprof"
            | "kfree",
            args,
            _,
        ) if matches!(caller, "__arm64_sys_ppoll" | "do_sys_poll") => {
            format!(
                "loader.poll_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        ("memchr", [address, byte, len], Some(_)) if caller == "filldir64" => {
            format!("loader.find_byte(memory, {address}, {byte}, {len})?")
        }
        (
            "_raw_spin_lock_irq"
            | "_raw_spin_unlock_irq"
            | "flush_sigqueue_mask"
            | "zap_other_threads"
            | "retarget_shared_pending"
            | "recalc_sigpending",
            args,
            _,
        ) => {
            format!(
                "loader.signal_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        (
            "posixtimer_get_unignore_target" | "posixtimer_queue_sigqueue" | "posixtimer_putref",
            args,
            _,
        ) if caller == "do_sigaction" => {
            format!(
                "loader.signal_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        ("do_exit", [code], None) => format!("loader.exit_task({code})?"),
        ("do_execveat_common", [fd, filename, argv, env, flags], Some(_))
            if caller == "__arm64_sys_execve" =>
        {
            format!("loader.request_exec(memory, {fd}, {filename}, {argv}, {env}, {flags})?")
        }
        ("check_zeroed_user", [address, len], Some(_)) if caller == "copy_clone_args_from_user" => {
            format!("loader.check_zeroed_user({address}, {len})?")
        }
        (
            "copy_process"
            | "add_device_randomness"
            | "get_task_pid"
            | "pid_vnr"
            | "__init_swait_queue_head"
            | "wake_up_new_task"
            | "ptrace_event_pid"
            | "wait_for_completion_state"
            | "task_active_pid_ns"
            | "pid_nr_ns"
            | "put_pid"
            | "_raw_spin_lock"
            | "_raw_spin_unlock"
            | "call_rcu"
            | "ptrace_notify",
            args,
            _,
        ) if caller == "kernel_clone" => {
            format!(
                "loader.process_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        ("find_get_pid" | "get_task_pid" | "do_wait" | "put_pid", args, _)
            if caller == "kernel_wait4" =>
        {
            format!(
                "loader.process_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        (
            "find_task_by_vpid"
            | "_raw_spin_lock"
            | "_raw_spin_unlock"
            | "_raw_read_lock"
            | "_raw_read_unlock"
            | "ns_capable"
            | "preempt_schedule"
            | "refcount_warn_saturate"
            | "call_rcu"
            | "update_rlimit_cpu",
            args,
            _,
        ) => {
            format!("loader.limit_call({callee:?}, &[{}])?", args.join(", "))
        }
        ("wait_for_random_bytes" | "get_random_bytes_user", args, _) => {
            format!(
                "loader.random_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        (
            "futex_wait"
            | "futex_wake"
            | "futex_requeue"
            | "futex_wake_op"
            | "futex_lock_pi"
            | "futex_unlock_pi"
            | "futex_wait_requeue_pi"
            | "ktime_get"
            | "ktime_add_safe",
            args,
            _,
        ) => {
            format!(
                "loader.futex_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        ("__kmalloc_cache_noprof" | "kfree" | "prepend_path" | "prepend", args, _)
            if caller == "__arm64_sys_getcwd" =>
        {
            format!(
                "loader.cwd_call(memory, {callee:?}, &[{}])?",
                args.join(", ")
            )
        }
        _ => {
            let unit = UNITS
                .iter()
                .find(|unit| {
                    unit.functions
                        .iter()
                        .any(|spec| spec.name == callee && spec.params.len() == args.len())
                })
                .with_context(|| format!("Unsupported ARM64 syscall call: {callee}"))?;
            let arguments = if args.is_empty() {
                String::new()
            } else {
                format!(", {}", args.join(", "))
            };
            format!(
                "super::{}::{callee}(memory, symbols, loader{arguments})?",
                unit.name
            )
        }
    };
    match &call.result {
        Some(result) => writeln!(output, "                {result} = {expression};")?,
        None => writeln!(output, "                {expression};")?,
    }
    Ok(())
}

fn pointer_table(path: &Path, name: &str) -> anyhow::Result<Vec<Option<String>>> {
    let prefix = format!("@{name} = ");
    for line in open_ir(path)?.lines() {
        let line = line?;
        let Some(declaration) = line.strip_prefix(&prefix) else {
            continue;
        };
        let (_, data) = declaration
            .split_once(" constant [")
            .context("Unexpected pointer table declaration")?;
        let (length, entries) = data
            .split_once(" x ptr] [")
            .context("Unexpected pointer table type")?;
        let (entries, _) = entries
            .split_once(']')
            .context("Missing pointer table terminator")?;
        let entries: Vec<_> = entries
            .split(", ")
            .map(|entry| {
                if entry == "ptr null" {
                    Ok(None)
                } else {
                    entry
                        .strip_prefix("ptr @")
                        .map(|symbol| Some(symbol.to_owned()))
                        .context("Invalid pointer table entry")
                }
            })
            .collect::<anyhow::Result<_>>()?;
        ensure!(
            entries.len() == length.parse::<usize>()?,
            "Wrong length for pointer table {name}"
        );
        return Ok(entries);
    }
    bail!("Missing Linux pointer table {name}")
}

fn translate_unit(
    unit: &Unit,
    kernel: &Path,
    layouts: &Path,
    output: &mut impl Write,
) -> anyhow::Result<()> {
    let ir = kernel.join(unit.file);
    let object = layouts.join(format!("{}-layout.o", unit.layout));
    let (mut layout, _) = Layout::from_ir(open_ir(&ir)?, unit.types)?;
    layout.read_constants(&std::fs::read(object)?)?;
    layout.link_unit(unit.name);
    writeln!(output, "pub mod {} {{", unit.name)?;
    writeln!(output, "use super::{{Symbols, SyscallContext}};")?;
    if !unit.imports.is_empty() {
        writeln!(output, "use crate::guest::memory::{{{}}};", unit.imports)?;
    }
    writeln!(output, "pub const PRIVATE_BYTES: &[(&str, &[u8])] = &[")?;
    for (name, declaration) in layout.private_globals() {
        if declaration.contains(" x i8] c\"") {
            let bytes = super::boot_translate::decode_byte_array(declaration, name)?;
            let key = layout
                .qualified_symbol(name)
                .context("Missing private symbol namespace")?;
            writeln!(output, "    ({key:?}, &{bytes:?}),")?;
        }
    }
    writeln!(output, "];")?;
    layout.emit_constants(output)?;
    translate_module(
        open_ir(&ir)?,
        output,
        unit.functions,
        Some(&layout),
        Emission::Syscall,
    )?;
    Ok(writeln!(output, "}}")?)
}

pub(super) fn translate(
    kernel: &Path,
    layouts: &Path,
    output: &mut impl Write,
) -> anyhow::Result<()> {
    writeln!(output, "// Generated from Linux ARM64 syscall IR.")?;
    writeln!(output, "use super::{{Symbols, SyscallContext, dispatch}};")?;
    let syscalls: Vec<_> =
        pointer_table(&kernel.join("arch/arm64/kernel/sys.ll"), "sys_call_table")?
            .into_iter()
            .map(|entry| entry.context("Null entry in the ARM64 syscall table"))
            .collect::<anyhow::Result<_>>()?;
    writeln!(output, "pub const SYS_CALL_TABLE: &[&str] = &{syscalls:?};")?;
    writeln!(output, "pub mod numbers {{")?;
    let mut names = BTreeSet::new();
    for (number, symbol) in syscalls.iter().enumerate() {
        if symbol == "__arm64_sys_ni_syscall" {
            continue;
        }
        let name = symbol
            .strip_prefix("__arm64_sys_")
            .with_context(|| format!("Unexpected ARM64 syscall symbol {symbol}"))?;
        ensure!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'),
            "Invalid ARM64 syscall name {name}"
        );
        ensure!(names.insert(name), "Duplicate ARM64 syscall name {name}");
        writeln!(
            output,
            "    pub const SYS_{}: u64 = {number};",
            name.to_ascii_uppercase()
        )?;
    }
    writeln!(output, "}}")?;
    let config = std::fs::read_to_string(kernel.join(".config"))?;
    let weak_rseq = config
        .lines()
        .any(|line| line == "# CONFIG_RSEQ is not set");
    writeln!(output, "pub const WEAK_RSEQ: bool = {weak_rseq};")?;
    let weak_socket = config.lines().any(|line| line == "# CONFIG_NET is not set");
    writeln!(output, "pub const WEAK_SOCKET: bool = {weak_socket};")?;
    let clocks = pointer_table(&kernel.join("kernel/time/posix-timers.ll"), "posix_clocks")?;
    writeln!(
        output,
        "pub const POSIX_CLOCKS: &[Option<&str>] = &{clocks:?};"
    )?;

    for unit in UNITS {
        translate_unit(unit, kernel, layouts, output)?;
    }
    Ok(())
}
