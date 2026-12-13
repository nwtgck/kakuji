use super::super::FunctionSpec;

const ENTRY_TYPES: &[&str] = &["%struct.pt_regs"];
const MSYNC_TYPES: &[&str] = &[
    "%struct.pt_regs",
    "%struct.task_struct",
    "%struct.anon.18",
    "%struct.anon.15",
    "%struct.vm_area_struct",
    "%struct.file",
];
const MREMAP_TYPES: &[&str] = &[
    "%struct.pt_regs",
    "%struct.task_struct",
    "%struct.anon.4",
    "%struct.anon",
    "%struct.list_head",
    "%struct.vma_iterator",
    "%struct.ma_state",
    "%struct.vm_area_struct",
    "%struct.vma_remap_struct",
    "%struct.vm_userfaultfd_ctx",
    "%struct.file",
    "%struct.file_operations",
];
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
    "%struct.statx",
    "%struct.statx_timestamp",
    "%struct.timespec64",
    "%struct.file",
];
const STATFS_TYPES: &[&str] = &[
    "%struct.pt_regs",
    "%struct.path",
    "%struct.file",
    "%struct.kstatfs",
    "%struct.statfs",
];
const UTIMES_TYPES: &[&str] = &[
    "%struct.pt_regs",
    "%struct.path",
    "%struct.file",
    "%struct.timespec64",
    "%struct.__kernel_timespec",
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
    "%struct.rlimit",
    "%struct.task_struct",
    "%struct.signal_struct",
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
    "%struct.timespec64",
    "%struct.kernel_siginfo",
    "%struct.anon.12",
    "%union.__sifields",
    "%struct.anon.16",
    "%struct.cred",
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
    "%struct.waitid_info",
    "%struct.anon.55",
    "%union.__sifields",
    "%struct.anon.59",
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
    "%struct.hrtimer_sleeper",
    "%struct.futex_vector",
    "%struct.futex_waitv",
    "%struct.futex_q",
];
const LIMIT_TYPES: &[&str] = &[
    "%struct.tms",
    "%struct.rusage",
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
        name: "__arm64_sys_arm64_personality",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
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
const MSYNC: &[FunctionSpec] = &[FunctionSpec {
    name: "__arm64_sys_msync",
    returns: "i64",
    params: &["ptr"],
    takes_memblock: false,
}];
const MREMAP: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_mremap",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "check_prep_vma",
        returns: "i32",
        params: &["ptr"],
        takes_memblock: false,
    },
];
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
        name: "__arm64_sys_futex_waitv",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "futex_parse_waitv",
        returns: "i32",
        params: &["ptr", "ptr", "i32", "ptr", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "futex2_setup_timeout",
        returns: "i32",
        params: &["ptr", "i32", "ptr"],
        takes_memblock: false,
    },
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
const SCHED: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_sched_get_priority_max",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_sched_get_priority_min",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
];
const LIMIT: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_times",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_getrusage",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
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
const UTS: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_sethostname",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_setdomainname",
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
        name: "jiffies_64_to_clock_t",
        returns: "i64",
        params: &["i64"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "nsec_to_clock_t",
        returns: "i64",
        params: &["i64"],
        takes_memblock: false,
    },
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
        name: "__arm64_sys_statx",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "do_statx",
        returns: "i32",
        params: &["i32", "ptr", "i32", "i32", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "do_statx_fd",
        returns: "i32",
        params: &["i32", "i32", "i32", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "cp_statx",
        returns: "i32",
        params: &["ptr", "ptr"],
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
const STATFS: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_statfs",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_fstatfs",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "user_statfs",
        returns: "i32",
        params: &["ptr", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "fd_statfs",
        returns: "i32",
        params: &["i32", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "do_statfs_native",
        returns: "i32",
        params: &["ptr", "ptr"],
        takes_memblock: false,
    },
];
const UTIMES: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_utimensat",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "do_utimes",
        returns: "i64",
        params: &["i32", "ptr", "ptr", "i32"],
        takes_memblock: false,
    },
];
const OPEN: &[FunctionSpec] = &[
    FunctionSpec {
        name: "__arm64_sys_truncate",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "ksys_truncate",
        returns: "i32",
        params: &["ptr", "i64"],
        takes_memblock: false,
    },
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
        name: "__arm64_sys_copy_file_range",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_sendfile64",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "do_sendfile",
        returns: "i64",
        params: &["i32", "i32", "ptr", "i64", "i64"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "generic_file_rw_checks",
        returns: "i32",
        params: &["ptr", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "generic_write_check_limits",
        returns: "i32",
        params: &["ptr", "i64", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "vfs_copy_file_range",
        returns: "i64",
        params: &["ptr", "i64", "ptr", "i64", "i64", "i32"],
        takes_memblock: false,
    },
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
        name: "copy_siginfo_to_user",
        returns: "i32",
        params: &["ptr", "ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_rt_sigtimedwait",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_tgkill",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_tkill",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "do_tkill",
        returns: "i32",
        params: &["i32", "i32", "i32"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "__arm64_sys_rt_sigaction",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "flush_signal_handlers",
        returns: "void",
        params: &["ptr", "i32"],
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
        name: "__arm64_sys_waitid",
        returns: "i64",
        params: &["ptr"],
        takes_memblock: false,
    },
    FunctionSpec {
        name: "kernel_waitid_prepare",
        returns: "i32",
        params: &["ptr", "i32", "i32", "ptr", "i32", "ptr"],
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

pub(super) struct Unit {
    pub(super) name: &'static str,
    pub(super) file: &'static str,
    pub(super) types: &'static [&'static str],
    pub(super) functions: &'static [FunctionSpec],
    pub(super) imports: &'static str,
}

pub(super) const UNITS: &[Unit] = &[
    Unit {
        name: "entry",
        file: "arch/arm64/kernel/syscall.ll",
        types: ENTRY_TYPES,
        functions: ENTRY,
        imports: "read_u64, write_u32, write_u64",
    },
    Unit {
        name: "arch",
        file: "arch/arm64/kernel/sys.ll",
        types: &["%struct.pt_regs", "%struct.task_struct"],
        functions: ARCH,
        imports: "read_u32, read_u64, write_u32",
    },
    Unit {
        name: "mmap",
        file: "mm/mmap.ll",
        types: MMAP_TYPES,
        functions: MMAP,
        imports: "EarlyKernelError, check_guest_frame, fill_guest_bytes, read_u16, read_u32, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "util",
        file: "mm/util.ll",
        types: UTIL_TYPES,
        functions: UTIL,
        imports: "check_guest_frame, read_u32, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "vma",
        file: "mm/vma.ll",
        types: VMA_TYPES,
        functions: VMA,
        imports: "check_guest_frame, fill_guest_bytes, read_u32, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "msync",
        file: "mm/msync.ll",
        types: MSYNC_TYPES,
        functions: MSYNC,
        imports: "read_u64, write_u64",
    },
    Unit {
        name: "mremap",
        file: "mm/mremap.ll",
        types: MREMAP_TYPES,
        functions: MREMAP,
        imports: "check_guest_frame, fill_guest_bytes, read_byte, read_u32, read_u64, write_byte, write_u32, write_u64",
    },
    Unit {
        name: "mprotect",
        file: "mm/mprotect.ll",
        types: MPROTECT_TYPES,
        functions: MPROTECT,
        imports: "EarlyKernelError, check_guest_frame, fill_guest_bytes, read_u32, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "fork",
        file: "kernel/fork.ll",
        types: FORK_TYPES,
        functions: FORK,
        imports: "check_guest_frame, fill_guest_bytes, read_u32, read_u64, write_byte, write_u32, write_u64",
    },
    Unit {
        name: "futex",
        file: "kernel/futex/syscalls.ll",
        types: FUTEX_TYPES,
        functions: FUTEX,
        imports: "check_guest_frame, fill_guest_bytes, move_bytes, read_u32, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "unimplemented",
        file: "kernel/sys_ni.ll",
        types: &[],
        functions: UNIMPLEMENTED,
        imports: "",
    },
    Unit {
        name: "sched",
        file: "kernel/sched/build_policy.ll",
        types: ENTRY_TYPES,
        functions: SCHED,
        imports: "read_u64",
    },
    Unit {
        name: "limit",
        file: "kernel/sys.ll",
        types: LIMIT_TYPES,
        functions: LIMIT,
        imports: "check_guest_frame, fill_guest_bytes, move_bytes, read_u32, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "uts",
        file: "kernel/sys.ll",
        types: &[
            "%struct.pt_regs",
            "%struct.task_struct",
            "%struct.nsproxy",
            "%struct.uts_namespace",
            "%struct.new_utsname",
        ],
        functions: UTS,
        imports: "check_guest_frame, fill_guest_bytes, move_bytes, read_u64",
    },
    Unit {
        name: "random",
        file: "drivers/char/random.ll",
        types: RANDOM_TYPES,
        functions: RANDOM,
        imports: "check_guest_frame, fill_guest_bytes, read_u32, read_u64",
    },
    Unit {
        name: "iter",
        file: "lib/iov_iter.ll",
        types: &["%struct.iov_iter"],
        functions: ITER,
        imports: "write_byte, write_u64",
    },
    Unit {
        name: "clock",
        file: "kernel/time/posix-timers.ll",
        types: CLOCK_TYPES,
        functions: CLOCK,
        imports: "check_guest_frame, fill_guest_bytes, read_u64",
    },
    Unit {
        name: "time",
        file: "kernel/time/time.ll",
        types: TIME_TYPES,
        functions: TIME,
        imports: "check_guest_frame, fill_guest_bytes, read_u64, write_u64",
    },
    Unit {
        name: "cwd",
        file: "fs/d_path.ll",
        types: CWD_TYPES,
        functions: CWD,
        imports: "check_guest_frame, move_bytes, read_u32, read_u64, write_byte, write_u32, write_u64",
    },
    Unit {
        name: "stat",
        file: "fs/stat.ll",
        types: STAT_TYPES,
        functions: STAT,
        imports: "check_guest_frame, fill_guest_bytes, read_byte, read_u16, read_u32, read_u64, write_u16, write_u32, write_u64",
    },
    Unit {
        name: "statfs",
        file: "fs/statfs.ll",
        types: STATFS_TYPES,
        functions: STATFS,
        imports: "check_guest_frame, fill_guest_bytes, move_bytes, read_u64",
    },
    Unit {
        name: "open",
        file: "fs/open.ll",
        types: OPEN_TYPES,
        functions: OPEN,
        imports: "check_guest_frame, fill_guest_bytes, read_byte, read_u16, read_u32, read_u64, write_u16, write_u32, write_u64",
    },
    Unit {
        name: "utimes",
        file: "fs/utimes.ll",
        types: UTIMES_TYPES,
        functions: UTIMES,
        imports: "check_guest_frame, fill_guest_bytes, read_u64",
    },
    Unit {
        name: "io",
        file: "fs/read_write.ll",
        types: IO_TYPES,
        functions: IO,
        imports: "EarlyKernelError, check_guest_frame, fill_guest_bytes, read_u16, read_u32, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "splice",
        file: "fs/splice.ll",
        types: &["%struct.pt_regs"],
        functions: &[FunctionSpec {
            name: "__arm64_sys_splice",
            returns: "i64",
            params: &["ptr"],
            takes_memblock: false,
        }],
        imports: "check_guest_frame, read_u64, write_u64",
    },
    Unit {
        name: "readdir",
        file: "fs/readdir.ll",
        types: READDIR_TYPES,
        functions: READDIR,
        imports: "check_guest_frame, read_byte, read_u16, read_u32, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "poll",
        file: "fs/select.ll",
        types: POLL_TYPES,
        functions: POLL,
        imports: "check_guest_frame, fill_guest_bytes, read_u16, read_u32, read_u64, write_u16, write_u32, write_u64",
    },
    Unit {
        name: "signal",
        file: "kernel/signal.ll",
        types: SIGNAL_TYPES,
        functions: SIGNAL,
        imports: "check_guest_frame, fill_guest_bytes, move_bytes, read_u32, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "exit",
        file: "kernel/exit.ll",
        types: EXIT_TYPES,
        functions: EXIT,
        imports: "check_guest_frame, fill_guest_bytes, read_u32, read_u64, write_u32, write_u64",
    },
    Unit {
        name: "exec_svc",
        file: "fs/exec.ll",
        types: ENTRY_TYPES,
        functions: EXEC_SVC,
        imports: "read_u64",
    },
];
