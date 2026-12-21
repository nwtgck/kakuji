/* Use the portable strtol symbol when building for musl with glibc headers. */
#define _DEFAULT_SOURCE 1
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
#include <asm/ioctls.h>
#include <asm/termbits.h>
#include <linux/falloc.h>

/* The worker uses the host syscall ABI, even when the guest is arm64. */
#if defined(__aarch64__) && defined(__AARCH64EL__) && defined(__LP64__)
#define WORKER_ARCH AUDIT_ARCH_AARCH64
#elif defined(__x86_64__) && defined(__LP64__)
#define WORKER_ARCH AUDIT_ARCH_X86_64
#else
#error "Unsupported Linux worker ABI"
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

#ifdef __aarch64__
#include "kvm_filter.h"
#endif

/* The worker operates on explicitly supplied FDs and non-executable memory. */
static struct sock_filter filter[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, WORKER_ARCH, 1, 0),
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
    ALLOW(readv),
    ALLOW(writev),
    ALLOW(pread64),
    ALLOW(pwrite64),
    /* Virtio FLUSH on a saved guest disk. The worker can only sync
     * descriptors it already holds, never open a path. */
    ALLOW(fdatasync),
    ALLOW(lseek),
    ALLOW(getrandom),
    ALLOW(clock_gettime),
#ifdef SYS_poll
    /* Rust checks the standard descriptors via libc poll() at startup. */
    ALLOW(poll),
#endif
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
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
};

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

static int prepare_worker(void)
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
    if (syscall(SYS_close_range, 3U, UINT_MAX, 0U) != 0)
        return -1;
    return prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL);
}

/* Kakuji isolates guests through its virtual CPU, RAM and device interfaces.
 * Landlock and seccomp add independent protections where the host allows them.
 * Each attempt returns 1 when applied, 0 when unavailable, or -1 on error. */
static int hardening_failure(int error)
{
    switch (error) {
    case ENOSYS:
    case EOPNOTSUPP:
    case EACCES:
    case EPERM:
        return 0;
    default:
        errno = error;
        return -1;
    }
}

static int try_landlock(bool kvm)
{
    long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0)
        return hardening_failure(errno);
    if (abi == 0) {
        errno = EPROTO;
        return -1;
    }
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
        return hardening_failure(errno);
#ifdef __aarch64__
    if (kvm && allow_kvm(ruleset) < 0) {
        int saved_errno = errno;
        if (close(ruleset) != 0)
            return -1;
        return hardening_failure(saved_errno);
    }
#else
    (void)kvm;
#endif
    long restricted = syscall(SYS_landlock_restrict_self, ruleset, 0);
    int saved_errno = errno;
    if (close(ruleset) != 0)
        return -1;
    if (restricted == 0)
        return 1;
    /* A parent sandbox may already have used all Landlock layers. */
    if (saved_errno == E2BIG)
        return 0;
    return hardening_failure(saved_errno);
}

static int try_seccomp(bool tty, bool kvm)
{
    size_t count = sizeof(filter) / sizeof(filter[0]);
    struct sock_filter *rules = filter;
    const struct sock_filter *extra = terminal_ioctls;
    size_t length = tty ? sizeof(terminal_ioctls) : 0;
#ifdef __aarch64__
    if (kvm) {
        extra = kvm_filter;
        length = sizeof(kvm_filter);
    }
#else
    (void)kvm;
#endif
    struct sock_filter extended[count + length / sizeof(filter[0])];
    if (length != 0) {
        const size_t prefix = 4; /* Architecture check and system call number load. */
        memcpy(extended, filter, prefix * sizeof(filter[0]));
        memcpy(extended + prefix, extra, length);
        memcpy(extended + prefix + length / sizeof(filter[0]), filter + prefix,
               (count - prefix) * sizeof(filter[0]));
        count += length / sizeof(filter[0]);
        rules = extended;
    }
    const struct sock_fprog program = {
        .len = (unsigned short)count,
        .filter = rules,
    };
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program) == 0)
        return 1;
    if (errno != EINVAL)
        return hardening_failure(errno);

    /* Without CONFIG_SECCOMP_FILTER Linux rejects this mode with EINVAL
     * before reading the program. EFAULT means it understood the mode and
     * rejected our original filter, so preserve the installation error. */
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, NULL) < 0 && errno == EINVAL)
        return 0;
    errno = EINVAL;
    return -1;
}

static int restrict_process(bool tty, bool kvm, char *ready)
{
    if (prepare_worker() != 0)
        return -1;
    const int landlock = try_landlock(kvm);
    if (landlock < 0)
        return -1;
    const int seccomp = try_seccomp(tty, kvm);
    if (seccomp < 0)
        return -1;
    *ready = '0' + landlock + 2 * seccomp;
    return 0;
}

/* Linked into the Rust executable. The dynamic loader has opened its system
 * libraries by this point. A private socket carries the readiness byte and FDs. */
__attribute__((constructor))
static void restrict_run_worker(void)
{
    const char *worker = getenv("KAKUJI_INTERNAL_WORKER");
    if (!worker)
        return;
#ifdef __aarch64__
    const bool kvm = strcmp(worker, "3") == 0;
#else
    const bool kvm = false;
#endif
    if (!kvm && strcmp(worker, "1") != 0 && strcmp(worker, "2") != 0)
        return;
    char ready;
    if (restrict_process(strcmp(worker, "2") == 0, kvm, &ready) != 0) {
        perror("Applying Kakuji worker isolation");
        _exit(125);
    }
    if (write(STDIN_FILENO, &ready, 1) != 1)
        _exit(125);
}
