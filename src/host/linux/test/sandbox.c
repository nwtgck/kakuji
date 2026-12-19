/* Simulate host capabilities only in this test executable. */
#define _DEFAULT_SOURCE 1
#undef NDEBUG
#include <assert.h>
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
    LANDLOCK_ABI, CREATE_RULESET, RESTRICT_SELF, CLOSE_RULESET,
    INSTALL_FILTER, PROBE_FILTER, STEP_COUNT
};

static int errors[STEP_COUNT];
static bool called[STEP_COUNT];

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

static long test_syscall(long number, ...)
{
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
    assert(fd == 42);
    return result(CLOSE_RULESET, 0);
}

static void check(bool tty, int expected_error, char expected_ready)
{
    memset(called, 0, sizeof(called));
    char ready = 0;
    int status = restrict_process(tty, &ready);
    assert(status == (expected_error ? -1 : 0));
    assert(ready == expected_ready);
    assert(!expected_error || errno == expected_error);
    if (!expected_error) {
        assert(called[PARENT_DEATH] && called[CLOSE_RANGE] && called[NO_NEW_PRIVS]);
        assert(called[LANDLOCK_ABI] && called[INSTALL_FILTER]);
        assert(called[CREATE_RULESET] == !errors[LANDLOCK_ABI]);
    }
    assert(called[RESTRICT_SELF] == (called[CREATE_RULESET] && !errors[CREATE_RULESET]));
    assert(called[CLOSE_RULESET] == called[RESTRICT_SELF]);
    assert(called[PROBE_FILTER] == (called[INSTALL_FILTER] && errors[INSTALL_FILTER] == EINVAL));
    memset(errors, 0, sizeof(errors));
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
    return 0;
}
