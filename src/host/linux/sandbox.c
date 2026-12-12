#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifdef KAKUJI_WORKER
#include <asm/termbits.h>
#include <linux/falloc.h>
#include <sys/ioctl.h>
#endif

#define ALLOW(nr) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##nr, 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

#define ALLOW_NONEXEC(nr) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##nr, 0, 4), \
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])), \
    BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

/* Both roles operate on explicitly supplied FDs and non-executable memory.
 * Only the worker can receive FDs after isolation begins. */
static struct sock_filter filter[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    ALLOW(read),
    ALLOW(write),
    ALLOW(close),
    ALLOW(fstat),
    ALLOW(munmap),
    ALLOW(exit),
    ALLOW(exit_group),
    ALLOW(rt_sigreturn),
#ifdef KAKUJI_WORKER
    ALLOW(readv),
    ALLOW(writev),
    ALLOW(pread64),
    ALLOW(pwrite64),
    ALLOW(lseek),
    ALLOW(getrandom),
    ALLOW(clock_gettime),
    ALLOW(ppoll),
    ALLOW(brk),
    ALLOW_NONEXEC(mmap),
    ALLOW_NONEXEC(mprotect),
    ALLOW(mremap),
    ALLOW(madvise),
    ALLOW(rt_sigaction),
    ALLOW(rt_sigprocmask),
    ALLOW(sigaltstack),
    ALLOW(futex),
    ALLOW(gettid),
    ALLOW(getpid),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fallocate, 0, 4),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_recvmsg, 0, 3),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, STDIN_FILENO, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
#else
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_madvise, 0, 3),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MADV_DONTNEED, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
#endif
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
};

#ifdef KAKUJI_WORKER
/* Installed only when stdout is an isolated PTY slave. The filter limit is
 * independent of which guest descriptor requested a terminal operation. */
static const struct sock_filter terminal_ioctls[] = {
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_ioctl, 0, 15),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, STDOUT_FILENO, 0, 11),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, FIONREAD, 10, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, TIOCGWINSZ, 9, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, TCGETS, 8, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, TCSETS, 7, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, TCSETSW, 6, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, TCSETSF, 5, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, TCGETS2, 4, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, TCSETS2, 3, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, TCSETSW2, 2, 0),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, TCSETSF2, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
};
#endif

/* Kakuji controls guest access through its CPU, syscall layer, and host I/O
 * interfaces. Landlock and seccomp provide additional Linux host hardening.
 * Host hardening is intended to be optional across platforms. This Linux
 * implementation stops startup if either facility fails to install. */
static int restrict_process(bool tty)
{
    const char *parent = getenv("KAKUJI_PARENT_PID");
    char *end = NULL;
    const long expected_parent = parent ? strtol(parent, &end, 10) : 0;
    if (expected_parent <= 0 || !end || *end != '\0') {
        errno = EINVAL;
        return -1;
    }
    if (prctl(PR_SET_PDEATHSIG, (unsigned long)SIGKILL, 0UL, 0UL, 0UL) != 0)
        return -1;
    if (getppid() != expected_parent) {
        errno = ESRCH;
        return -1;
    }
    if (syscall(SYS_close_range, 3U, UINT_MAX, 0U) != 0 ||
        prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) != 0)
        return -1;

    long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 1)
        return -1;
    uint64_t access = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE |
        LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
        LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR |
        LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK |
        LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |
        LANDLOCK_ACCESS_FS_MAKE_SYM;
    if (abi >= 2)
        access |= LANDLOCK_ACCESS_FS_REFER;
    if (abi >= 3)
        access |= LANDLOCK_ACCESS_FS_TRUNCATE;
    int ruleset = (int)syscall(SYS_landlock_create_ruleset, &access, sizeof(access), 0);
    if (ruleset < 0)
        return -1;
    long restricted = syscall(SYS_landlock_restrict_self, ruleset, 0);
    int saved_errno = errno;
    close(ruleset);
    if (restricted != 0) {
        errno = saved_errno;
        return -1;
    }
    size_t count = sizeof(filter) / sizeof(filter[0]);
#ifdef KAKUJI_WORKER
    struct sock_filter terminal_filter[
        sizeof(filter) / sizeof(filter[0]) + sizeof(terminal_ioctls) / sizeof(terminal_ioctls[0])];
    struct sock_filter *rules = filter;
    if (tty) {
        const size_t prefix = 4; /* Architecture check and system call number load. */
        memcpy(terminal_filter, filter, prefix * sizeof(filter[0]));
        memcpy(terminal_filter + prefix, terminal_ioctls, sizeof(terminal_ioctls));
        memcpy(terminal_filter + prefix + sizeof(terminal_ioctls) / sizeof(terminal_ioctls[0]),
               filter + prefix, (count - prefix) * sizeof(filter[0]));
        count += sizeof(terminal_ioctls) / sizeof(terminal_ioctls[0]);
        rules = terminal_filter;
    }
#else
    (void)tty;
    struct sock_filter *rules = filter;
#endif
    const struct sock_fprog program = {
        .len = (unsigned short)count,
        .filter = rules,
    };
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program);
}

#ifdef KAKUJI_WORKER
/* Linked into the Rust executable. The dynamic loader has opened its system
 * libraries by this point. A private socket carries the readiness byte and FDs. */
__attribute__((constructor))
static void restrict_run_worker(void)
{
    const char *worker = getenv("KAKUJI_INTERNAL_WORKER");
    if (!worker || (strcmp(worker, "1") != 0 && strcmp(worker, "2") != 0))
        return;
    if (restrict_process(strcmp(worker, "2") == 0) != 0) {
        perror("Applying Kakuji worker isolation");
        _exit(125);
    }
    if (write(STDIN_FILENO, "K", 1) != 1)
        _exit(125);
}
#else
int kakuji_sandbox_cpu(void)
{
    return restrict_process(false);
}
#endif
