/* The extra operations below apply only to the Linux arm64 KVM companion.
 * The device worker keeps its existing filters and never opens host paths. */
#include <linux/fcntl.h>
#include <linux/kvm.h>
#include <linux/sched.h>
#include <sys/socket.h>

#define ALLOW_VALUE(value) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (value), 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

/* Each branch accepts a closed set of argument values or fails with EPERM.
 * Calculate jump lengths at compile time when changing the allowed values. */
#define CHECK_ARG(nr, index, ...) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##nr, 0, \
             2 + sizeof((const struct sock_filter[]){__VA_ARGS__}) / sizeof(struct sock_filter)), \
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[index])), \
    __VA_ARGS__, \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)

static const struct sock_filter kvm_filter[] = {
    CHECK_ARG(ioctl, 1,
        ALLOW_VALUE(KVM_GET_API_VERSION),
        ALLOW_VALUE(KVM_GET_VCPU_MMAP_SIZE),
        ALLOW_VALUE(KVM_CHECK_EXTENSION),
        ALLOW_VALUE(KVM_CREATE_VM),
        ALLOW_VALUE(KVM_SET_USER_MEMORY_REGION),
        ALLOW_VALUE(KVM_CREATE_VCPU),
        ALLOW_VALUE(KVM_ARM_PREFERRED_TARGET),
        ALLOW_VALUE(KVM_ARM_VCPU_INIT),
        ALLOW_VALUE(KVM_CREATE_DEVICE),
        ALLOW_VALUE(KVM_SET_DEVICE_ATTR),
        ALLOW_VALUE(KVM_SET_ONE_REG),
        ALLOW_VALUE(KVM_IRQ_LINE),
        ALLOW_VALUE(KVM_RUN)),
    /* Kvm::new_with_path() opens the pinned /dev/kvm via /proc/self/fd.
     * No creation or truncation. */
    CHECK_ARG(openat, 2, ALLOW_VALUE(O_RDWR | O_CLOEXEC),
                         ALLOW_VALUE(O_RDWR | O_CLOEXEC | O_LARGEFILE)),
    ALLOW(memfd_create),
    ALLOW(ftruncate),
    CHECK_ARG(fcntl, 1, ALLOW_VALUE(F_DUPFD_CLOEXEC), ALLOW_VALUE(F_ADD_SEALS),
                        ALLOW_VALUE(F_GET_SEALS)),
    CHECK_ARG(socketpair, 0, ALLOW_VALUE(AF_UNIX)),
    CHECK_ARG(sendmsg, 0, ALLOW_VALUE(STDIN_FILENO)),
    /* An interrupt thread wakes a vCPU blocked in KVM_RUN. Force libc to
     * use clone so the filter can inspect the flags passed by value. */
#ifdef SYS_clone3
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone3, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
#endif
    CHECK_ARG(clone, 0,
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, CLONE_THREAD, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)),
    ALLOW(set_robust_list),
#ifdef SYS_rseq
    ALLOW(rseq),
#endif
};

#undef CHECK_ARG
#undef ALLOW_VALUE

/* O_PATH names the one allowed inode without opening a KVM session. */
static int allow_kvm(int ruleset)
{
    int device = (int)syscall(SYS_openat, AT_FDCWD, "/dev/kvm",
                              O_PATH | O_CLOEXEC | O_NOFOLLOW, 0);
    if (device < 0)
        return -1;
    struct landlock_path_beneath_attr path = {
        .allowed_access = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
        .parent_fd = device,
    };
    long result = syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH, &path, 0);
    int saved_errno = errno;
    if (close(device) != 0)
        return -1;
    errno = saved_errno;
    return result;
}
