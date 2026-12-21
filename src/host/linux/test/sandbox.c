/* Simulate host capabilities only in this test executable. */
#define _DEFAULT_SOURCE 1
#undef NDEBUG
#include <assert.h>
#include <stdarg.h>
#include <sys/prctl.h>
#include <unistd.h>

static long test_syscall(long number, ...);
static int test_prctl(int option, ...);
static int test_close(int fd);
#define syscall test_syscall
#define prctl test_prctl
#define close test_close
#include "../sandbox.c"

enum step {
    PARENT_DEATH, CLOSE_RANGE, NO_NEW_PRIVS,
    LANDLOCK_ABI, CREATE_RULESET, OPEN_KVM, ADD_KVM, CLOSE_KVM,
    RESTRICT_SELF, CLOSE_RULESET,
    INSTALL_FILTER, PROBE_FILTER, STEP_COUNT
};

static int errors[STEP_COUNT];
static bool called[STEP_COUNT];
static bool kvm_worker;
static bool tty_worker;

static int result(enum step step, int success)
{
    assert(!called[step]);
    called[step] = true;
    if (!errors[step])
        return success;
    errno = errors[step];
    return -1;
}

static int test_prctl(int option, ...)
{
    assert(option == PR_SET_PDEATHSIG || option == PR_SET_NO_NEW_PRIVS);
    return result(option == PR_SET_PDEATHSIG ? PARENT_DEATH : NO_NEW_PRIVS, 0);
}

/* Evaluate the actual filter passed to seccomp, including the jump offsets
 * where worker-specific rules are inserted. This test needs no host privileges. */
static bool allows(const struct sock_fprog *program, int nr, uint64_t a, uint64_t b, uint64_t c)
{
    const struct seccomp_data data = {.arch = WORKER_ARCH, .nr = nr, .args = {a, b, c}};
    uint32_t value = 0;
    for (size_t pc = 0; pc < program->len; ++pc) {
        const struct sock_filter op = program->filter[pc];
        switch (op.code) {
        case BPF_LD | BPF_W | BPF_ABS:
            assert(op.k <= sizeof(data) - sizeof(value));
            memcpy(&value, (const char *)&data + op.k, sizeof(value));
            break;
        case BPF_JMP | BPF_JEQ | BPF_K:
            pc += value == op.k ? op.jt : op.jf;
            break;
        case BPF_JMP | BPF_JSET | BPF_K:
            pc += (value & op.k) ? op.jt : op.jf;
            break;
        case BPF_RET | BPF_K:
            return op.k == SECCOMP_RET_ALLOW;
        default:
            abort();
        }
    }
    abort();
}

static void check_filter(const struct sock_fprog *program)
{
    assert(allows(program, SYS_read, 0, 0, 0));
    assert(!allows(program, SYS_mmap, 0, 4096, PROT_EXEC));
    assert(!allows(program, SYS_ioctl, 1, 0, 0));
    assert(allows(program, SYS_ioctl, STDOUT_FILENO, TCGETS, 0) == tty_worker);
#ifdef __aarch64__
    assert(allows(program, SYS_ioctl, 4, KVM_RUN, 0) == kvm_worker);
    assert(allows(program, SYS_ioctl, 4, KVM_IRQ_LINE, 0) == kvm_worker);
    assert(!allows(program, SYS_ioctl, 4, KVM_GET_ONE_REG, 0));
    assert(allows(program, SYS_openat, AT_FDCWD, 0, O_RDWR | O_CLOEXEC) == kvm_worker);
    assert(!allows(program, SYS_openat, AT_FDCWD, 0, O_RDWR | O_CLOEXEC | O_CREAT));
    assert(allows(program, SYS_sendmsg, STDIN_FILENO, 0, 0) == kvm_worker);
    assert(!allows(program, SYS_sendmsg, STDOUT_FILENO, 0, 0));
    assert(allows(program, SYS_clone, CLONE_THREAD, 0, 0) == kvm_worker);
    assert(!allows(program, SYS_clone, SIGCHLD, 0, 0));
#endif
}

static long test_syscall(long number, ...)
{
    va_list args;
    va_start(args, number);
    if (number == SYS_seccomp) {
        assert(va_arg(args, int) == SECCOMP_SET_MODE_FILTER);
        assert(va_arg(args, int) == 0);
        if (!called[INSTALL_FILTER])
            check_filter(va_arg(args, const struct sock_fprog *));
    }
#ifdef __aarch64__
    if (number == SYS_openat) {
        assert(kvm_worker && called[CREATE_RULESET]);
        assert(va_arg(args, int) == AT_FDCWD);
        assert(strcmp(va_arg(args, char *), "/dev/kvm") == 0);
        assert(va_arg(args, int) == (O_PATH | O_CLOEXEC | O_NOFOLLOW));
        va_end(args);
        return result(OPEN_KVM, 43);
    }
    if (number == SYS_landlock_add_rule) {
        assert(kvm_worker && called[OPEN_KVM] && !called[CLOSE_KVM]);
        assert(va_arg(args, int) == 42);
        assert(va_arg(args, int) == LANDLOCK_RULE_PATH_BENEATH);
        const struct landlock_path_beneath_attr *path =
            va_arg(args, struct landlock_path_beneath_attr *);
        assert(path->parent_fd == 43);
        assert(path->allowed_access == (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE));
        va_end(args);
        return result(ADD_KVM, 0);
    }
#endif
    va_end(args);
    switch (number) {
    case SYS_close_range:
        return result(CLOSE_RANGE, 0);
    case SYS_landlock_create_ruleset:
        return called[LANDLOCK_ABI] ? result(CREATE_RULESET, 42) : result(LANDLOCK_ABI, 3);
    case SYS_landlock_restrict_self:
        return result(RESTRICT_SELF, 0);
    case SYS_seccomp:
        /* The filter would prevent any later Landlock setup. */
        assert(called[LANDLOCK_ABI]);
        assert(errors[LANDLOCK_ABI] || errors[CREATE_RULESET] || called[CLOSE_RULESET]);
        return result(called[INSTALL_FILTER] ? PROBE_FILTER : INSTALL_FILTER, 0);
    default:
        abort();
    }
}

static int test_close(int fd)
{
    if (fd == 43) {
        assert(called[ADD_KVM] && !called[RESTRICT_SELF]);
        return result(CLOSE_KVM, 0);
    }
    assert(fd == 42);
    return result(CLOSE_RULESET, 0);
}

static void check_worker(bool tty, bool kvm, int expected_error, char expected_ready)
{
    tty_worker = tty;
    kvm_worker = kvm;
    memset(called, 0, sizeof(called));
    char ready = 0;
    int status = restrict_process(tty, kvm, &ready);
    assert(status == (expected_error ? -1 : 0));
    assert(ready == expected_ready);
    assert(!expected_error || errno == expected_error);
    if (!expected_error) {
        assert(called[PARENT_DEATH] && called[CLOSE_RANGE] && called[NO_NEW_PRIVS]);
        assert(called[LANDLOCK_ABI] && called[INSTALL_FILTER]);
        assert(called[CREATE_RULESET] == !errors[LANDLOCK_ABI]);
    }
    bool ruleset = called[CREATE_RULESET] && !errors[CREATE_RULESET];
    assert(called[OPEN_KVM] == (kvm_worker && ruleset));
    assert(called[ADD_KVM] == (called[OPEN_KVM] && !errors[OPEN_KVM]));
    assert(called[CLOSE_KVM] == called[ADD_KVM]);
    assert(called[RESTRICT_SELF] ==
           (ruleset && !errors[OPEN_KVM] && !errors[ADD_KVM] && !errors[CLOSE_KVM]));
    assert(called[CLOSE_RULESET] == ruleset);
    assert(called[PROBE_FILTER] == (called[INSTALL_FILTER] && errors[INSTALL_FILTER] == EINVAL));
    memset(errors, 0, sizeof(errors));
}

static void check(bool tty, int expected_error, char expected_ready)
{
    check_worker(tty, false, expected_error, expected_ready);
}

int main(void)
{
    check(false, EINVAL, 0); /* Missing parent PID. */
    char parent[32];
    snprintf(parent, sizeof(parent), "%ld", (long)getppid());
    assert(setenv("KAKUJI_PARENT_PID", parent, 1) == 0);

    check(false, 0, '3');
    check(true, 0, '3');
    errors[LANDLOCK_ABI] = ENOSYS;
    check(false, 0, '2');
    errors[CREATE_RULESET] = EACCES;
    check(true, 0, '2');
    errors[RESTRICT_SELF] = EPERM;
    check(false, 0, '2');
    errors[RESTRICT_SELF] = E2BIG;
    check(false, 0, '2');
    errors[INSTALL_FILTER] = ENOSYS;
    check(false, 0, '1');
    errors[LANDLOCK_ABI] = EOPNOTSUPP;
    errors[INSTALL_FILTER] = EPERM;
    check(true, 0, '0');
    errors[INSTALL_FILTER] = errors[PROBE_FILTER] = EINVAL;
    check(false, 0, '1');

    errors[INSTALL_FILTER] = EINVAL;
    errors[PROBE_FILTER] = EFAULT;
    check(false, EINVAL, 0);
    errors[INSTALL_FILTER] = ENOMEM;
    check(false, ENOMEM, 0);
    errors[CREATE_RULESET] = E2BIG;
    check(false, E2BIG, 0);
    errors[RESTRICT_SELF] = ENOMEM;
    check(false, ENOMEM, 0);
    errors[CLOSE_RULESET] = EIO;
    check(false, EIO, 0);
    errors[PARENT_DEATH] = EPERM;
    check(false, EPERM, 0);
    errors[CLOSE_RANGE] = ENOSYS;
    check(false, ENOSYS, 0);
    errors[NO_NEW_PRIVS] = EPERM;
    check(false, EPERM, 0);
#ifdef __aarch64__
    check_worker(false, true, 0, '3');
    errors[LANDLOCK_ABI] = ENOSYS;
    check_worker(false, true, 0, '2');
    errors[INSTALL_FILTER] = ENOSYS;
    check_worker(false, true, 0, '1');
    errors[OPEN_KVM] = EACCES;
    check_worker(false, true, 0, '2');
    errors[ADD_KVM] = EPERM;
    errors[INSTALL_FILTER] = ENOSYS;
    check_worker(false, true, 0, '0');
    errors[OPEN_KVM] = ENOENT;
    check_worker(false, true, ENOENT, 0);
    errors[ADD_KVM] = ENOMEM;
    check_worker(false, true, ENOMEM, 0);
    errors[CLOSE_KVM] = EIO;
    check_worker(false, true, EIO, 0);
    errors[INSTALL_FILTER] = EINVAL;
    errors[PROBE_FILTER] = EFAULT;
    check_worker(false, true, EINVAL, 0);
#endif
    return 0;
}
