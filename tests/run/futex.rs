use super::{Path, image, run};

fn python(script: &str) -> anyhow::Result<()> {
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn clone_vm_shares_private_futexes_and_vfork_only_parks_the_caller() -> anyhow::Result<()> {
    python(
        r#"
import ctypes as c, os, signal, threading, time
libc = c.CDLL(None, use_errno=True)
CLONE_VM, CLONE_VFORK = 0x100, 0x4000
CLONE_CHILD_SETTID, CLONE_CHILD_CLEARTID = 0x1000000, 0x200000
stack = c.create_string_buffer(65536)
top = c.c_void_p((c.addressof(stack) + len(stack)) & ~15)
sem = (c.c_ulong * 8)()
assert libc.sem_init(sem, 0, 0) == 0
tid = c.c_int()
def launch(fn, flags):
    # The child runs only libc on its own stack. It never enters Python.
    pid = libc.clone(fn, top, flags | signal.SIGCHLD, sem, None, None, c.byref(tid))
    assert pid > 0, c.get_errno()
    return pid
def join(pid):
    assert os.waitpid(pid, 0) == (pid, 0)
def value():
    n = c.c_int()
    assert libc.sem_getvalue(sem, c.byref(n)) == 0
    return n.value
join(launch(libc.sem_post, 0))
assert value() == 0
join(launch(libc.sem_post, CLONE_VM))
assert value() == 1 and libc.sem_trywait(sem) == 0

seen = []
def sibling():
    deadline = time.monotonic() + 5
    while not tid.value and time.monotonic() < deadline:
        time.sleep(0.001)
    seen.append(tid.value)
    assert libc.sem_post(sem) == 0
t = threading.Thread(target=sibling)
t.start()
pid = launch(libc.sem_wait, CLONE_VM | CLONE_VFORK | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID)
assert tid.value == 0 and seen == [pid]
join(pid)
t.join()
assert value() == 0 and libc.sem_destroy(sem) == 0
print('clone-vm-ok')
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn futex_requeue_moves_waiters_without_waking_them() -> anyhow::Result<()> {
    python(
        r#"
import ctypes as c, errno, mmap, os, threading, time
libc = c.CDLL(None, use_errno=True)
def futex(a, op, val, arg, b=0, val3=0):
    rc = libc.syscall(98, c.c_void_p(a), op, val, arg, c.c_void_p(b), val3)
    return rc if rc >= 0 else -c.get_errno()

with mmap.mmap(-1, 4096, flags=mmap.MAP_SHARED) as buf:
    a = c.addressof(c.c_int.from_buffer(buf))
    b = a + 4
    for flag in [128, 0]:
        assert futex(a, 3|flag, -1, 0, b) == -errno.EINVAL
        assert futex(a, 4|flag, 0, 1, b+1) == -errno.EINVAL
        assert futex(a, 4|flag, 0, 1, b, 7) == -errno.EAGAIN
        assert futex(a, 4|flag, 0, 1, b) == 0
        results = []
        def wait():
            timeout = (c.c_long * 2)(5, 0)
            results.append(futex(a, flag, 0, c.byref(timeout)))
        thread = threading.Thread(target=wait)
        thread.start()
        limit = time.monotonic() + 3
        while (moved := futex(a, 4|flag, 0, 1, b)) == 0:
            assert time.monotonic() < limit
            time.sleep(0.001)
        assert moved == 1 and not results
        # Requeue moves the waiter, but the blocked syscall still has its
        # original arguments. Reading them does not require CONFIG_KALLSYMS.
        for task in [f'/proc/{thread.native_id}', f'/proc/self/task/{thread.native_id}']:
            with open(task + '/syscall') as state:
                args = state.read().split()
            assert [int(v, 0) for v in args[:4]] == [98, a, flag, 0], args
        assert futex(a, 1|flag, 1, 0) == 0
        assert futex(b, 1|flag, 1, 0) == 1
        thread.join()
        assert results == [0]
        assert futex(b, 1|flag, 1, 0) == 0

    pid = os.fork()
    if not pid:
        timeout = (c.c_long * 2)(5, 0)
        os._exit(0 if futex(a, 0, 0, c.byref(timeout)) == 0 else 1)
    limit = time.monotonic() + 3
    while (moved := futex(a, 3, 0, 1, b)) == 0:
        assert time.monotonic() < limit
        time.sleep(0.001)
    assert moved == 1
    assert futex(b, 129, 1, 0) == 0
    assert futex(b, 1, 1, 0) == 1
    assert os.waitpid(pid, 0) == (pid, 0)
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn futex_wake_op_compares_the_original_signed_word() -> anyhow::Result<()> {
    python(
        r#"
import ctypes as c, errno, threading, time
libc = c.CDLL(None, use_errno=True)
first = c.c_int()
second = c.c_int(-10)
def op(encoded):
    result = libc.syscall(98, c.byref(first), 133, 1, 1, c.byref(second), encoded)
    return result if result >= 0 else -c.get_errno()
results = []
def wait():
    timeout = (c.c_long * 2)(5, 0)
    results.append(libc.syscall(98, c.byref(second), 128, -10, c.byref(timeout), 0, 0))
thread = threading.Thread(target=wait)
thread.start()
limit = time.monotonic() + 3
while libc.syscall(98, c.byref(second), 132, 0, 1, c.byref(second), -10) == 0:
    assert time.monotonic() < limit
    time.sleep(0.001)
# Add -3. The old value is not less than -11, so the waiter stays asleep.
assert op((1 << 28) | (2 << 24) | (0xffd << 12) | 0xff5) == 0
assert second.value == -13
# Set to 1 << 5. The old value is less than -11, so the waiter wakes.
assert op((8 << 28) | (2 << 24) | (5 << 12) | 0xff5) == 1
assert second.value == 32
thread.join()
assert results == [0]
assert op((6 << 24) | (55 << 12)) == -errno.ENOSYS
assert second.value == 55
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image with robust pthread mutexes"]
fn robust_mutexes_report_dead_thread_and_process_owners() -> anyhow::Result<()> {
    python(
        r#"
import ctypes as c, errno, mmap, os, signal, threading
libc = c.CDLL(None)
attr = (c.c_long * 8)()
assert libc.pthread_mutexattr_init(attr) == 0
assert libc.pthread_mutexattr_setrobust(attr, 1) == 0
assert libc.pthread_mutexattr_setpshared(attr, 1) == 0

def recover(lock):
    assert libc.pthread_mutex_trylock(lock) == errno.EOWNERDEAD
    assert libc.pthread_mutex_consistent(lock) == 0
    assert libc.pthread_mutex_unlock(lock) == 0
    assert libc.pthread_mutex_trylock(lock) == 0
    assert libc.pthread_mutex_unlock(lock) == 0
    assert libc.pthread_mutex_destroy(lock) == 0

def head(tid):
    ptr, size = c.c_void_p(), c.c_size_t()
    assert libc.syscall(100, tid, c.byref(ptr), c.byref(size)) == 0
    assert size.value == 24 and ptr.value
    return ptr.value
locks = [(c.c_long * 16)() for _ in range(3)]
for lock in locks:
    assert libc.pthread_mutex_init(lock, attr) == 0
def owner():
    for lock in locks:
        assert libc.pthread_mutex_lock(lock) == 0
    heads.append(head(0))
    ready.set()
    done.wait(5)
heads, ready, done = [], threading.Event(), threading.Event()
t = threading.Thread(target=owner)
t.start()
try:
    assert ready.wait(5)
    assert heads == [head(t.native_id)] and heads != [head(0)]
finally:
    done.set()
t.join()
for lock in locks:
    recover(lock)

for mode in ['exit', 'signal', 'exec']:
    with mmap.mmap(-1, 4096, flags=mmap.MAP_SHARED) as buf:
        lock = (c.c_long * 16).from_buffer(buf)
        assert libc.pthread_mutex_init(lock, attr) == 0
        pid = os.fork()
        if not pid:
            if libc.pthread_mutex_lock(lock):
                os._exit(1)
            if mode == 'signal':
                os.kill(os.getpid(), signal.SIGKILL)
            if mode == 'exec':
                os.execv('/bin/true', ['true'])
            os._exit(0)
        status = os.waitpid(pid, 0)[1]
        assert os.waitstatus_to_exitcode(status) == (-9 if mode == 'signal' else 0)
        recover(lock)
        del lock
assert libc.pthread_mutexattr_destroy(attr) == 0
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn exec_clears_sibling_tid_and_wakes_a_shared_futex() -> anyhow::Result<()> {
    python(
        r#"
import ctypes, errno, mmap, os, threading
libc = ctypes.CDLL(None, use_errno=True)
shared = mmap.mmap(-1, 4096)
tid = ctypes.c_int.from_buffer(shared)
ready, notify = os.pipe()
proceed, start = os.pipe()
pid = os.fork()
if pid == 0:
    def sibling():
        tid.value = libc.syscall(96, ctypes.byref(tid))  # set_tid_address
        assert tid.value == threading.get_native_id()
        os.write(notify, b'r')
        threading.Event().wait(20)
        os._exit(90)
    threading.Thread(target=sibling).start()
    assert os.read(proceed, 1) == b'x'
    try:
        os.execl('/no-such-command', 'missing')
    except FileNotFoundError:
        assert tid.value > 0
    os.execl('/bin/sh', 'sh', '-c', 'exit 71')
os.close(notify)
assert os.read(ready, 1) == b'r'
expected = tid.value
assert expected > 0
os.write(start, b'x')
timeout = (ctypes.c_long * 2)(3, 0)
rc = libc.syscall(98, ctypes.byref(tid), 0, expected, timeout, 0, 0)  # FUTEX_WAIT
error = ctypes.get_errno()
assert os.waitpid(pid, 0) == (pid, 71 << 8)
assert rc == 0 or (rc == -1 and error == errno.EAGAIN), (rc, error, tid.value)
assert tid.value == 0
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image with robust pthread mutexes"]
fn robust_list_access_tracks_peer_threads_and_dumpability_until_reaped() -> anyhow::Result<()> {
    super::run_unprivileged_python(
        r#"
import ctypes as c, errno, os, threading
libc = c.CDLL(None, use_errno=True)
def head(tid, error=0):
    address = c.c_ulong(1)
    size = c.c_ulong(2)
    r = libc.syscall(100, tid, c.byref(address), c.byref(size))
    if error:
        assert (r, c.get_errno()) == (-1, error), (tid, r, c.get_errno())
        assert (address.value, size.value) == (1, 2)
    else:
        assert (r, size.value) == (0, 24), (tid, r, c.get_errno(), size.value)
        return address.value

out, send = os.pipe()
recv, go = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(out)
    os.close(go)
    def worker():
        os.write(send, f'{threading.get_native_id()} {head(0)}'.encode())
        assert os.read(recv, 1) == b'x'
    t = threading.Thread(target=worker)
    t.start()
    t.join()
    assert libc.prctl(4, 0, 0, 0, 0) == 0  # PR_SET_DUMPABLE
    assert head(os.getpid()) == head(0)
    os.write(send, b'n')
    assert os.read(recv, 1) == b'x'
    os._exit(0)
os.close(send)
os.close(recv)
try:
    tid, address = map(int, os.read(out, 128).split())
    assert head(tid) == address and address != 0
    assert head(pid) == head(0)
    # Linux stores the size before attempting to write the list address.
    size = c.c_ulong(0)
    assert libc.syscall(100, tid, None, c.byref(size)) == -1
    assert c.get_errno() == errno.EFAULT and size.value == 24
    os.write(go, b'x')
    assert os.read(out, 1) == b'n'
    head(tid, errno.ESRCH)
    head(pid, errno.EPERM)
    os.write(go, b'x')
    assert os.waitid(os.P_PID, pid, os.WNOWAIT | os.WEXITED).si_status == 0
    head(pid, errno.EPERM)
finally:
    os.close(go)
    os.close(out)
    assert os.waitpid(pid, 0) == (pid, 0)
head(pid, errno.ESRCH)

pid = os.fork()
if pid == 0:
    os._exit(0)
assert os.waitid(os.P_PID, pid, os.WNOWAIT | os.WEXITED).si_status == 0
assert head(pid) == 0
assert os.waitpid(pid, 0) == (pid, 0)
head(pid, errno.ESRCH)
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn futex_waitv_validates_all_entries_and_reports_the_woken_index() -> anyhow::Result<()> {
    python(
        r#"
import ctypes as c, errno, mmap, os, threading, time
libc = c.CDLL(None, use_errno=True)
class Waiter(c.Structure):
    _fields_ = [('value', c.c_uint64), ('address', c.c_uint64),
                ('flags', c.c_uint32), ('reserved', c.c_uint32)]
def deadline(clock, delta):
    return (c.c_long * 2)(*divmod(time.clock_gettime_ns(clock) + delta, 10**9))
def wait(v, n=2, flags=0, until=None, clock=1):
    rc = libc.syscall(449, v, n, flags, until, clock)
    return rc if rc >= 0 else -c.get_errno()
def wake(address, private):
    return libc.syscall(98, c.c_void_p(address), 1 | private, 1, 0, 0, 0)
def wake_one(address, private):
    limit = time.monotonic() + 3
    while True:
        count = wake(address, private)
        if count == 1:
            return
        assert count == 0
        assert time.monotonic() < limit
        time.sleep(0.001)

with mmap.mmap(-1, 4096) as buf:
    a = c.addressof(c.c_int.from_buffer(buf))
    b = a + 4
    v = (Waiter * 2)(Waiter(0, a, 130), Waiter(0, b, 130))
    assert wait(None) == wait(v, 0) == wait(v, 129) == wait(v, flags=1) == -errno.EINVAL
    assert wait(c.c_void_p(1)) == wait(v, until=c.c_void_p(1)) == -errno.EFAULT
    assert wait(v, until=deadline(1, 0), clock=11) == -errno.EINVAL
    assert wait(v, until=(c.c_long * 2)(0, 10**9)) == -errno.EINVAL
    for invalid in [Waiter(0, b, 130, 1), Waiter(0, b, 128),
                    Waiter(2**32, b, 130), Waiter(0, b + 1, 130)]:
        v[1] = invalid
        assert wait(v, until=deadline(1, 0)) == -errno.EINVAL
    v[1] = Waiter(0, 0, 130)
    assert wait(v) == -errno.EFAULT
    v[1] = Waiter(1, b, 130)
    assert wait(v) == -errno.EAGAIN
    assert wake(a, 128) == 0
    many = (Waiter * 128)(*(Waiter(0, a + i*4, 130) for i in range(128)))
    for clock in (0, 1):
        for _ in range(4):
            until = deadline(clock, 5_000_000)
            assert wait(many, 128, until=until, clock=clock) == -errno.ETIMEDOUT
            assert time.clock_gettime_ns(clock) >= until[0] * 10**9 + until[1]
            assert wake(a, 128) == wake(a + 127*4, 128) == 0

    results = []
    thread = threading.Thread(target=lambda: results.append(
        wait(many, 128, until=deadline(1, 5*10**9))))
    thread.start()
    wake_one(a + 127*4, 128)
    thread.join()
    assert results == [127], results
    assert wake(a, 128) == 0

    v[0] = Waiter(0, a, 2)
    v[1] = Waiter(0, b, 2)
    pid = os.fork()
    if not pid:
        os._exit(0 if wait(v, until=deadline(1, 5*10**9)) == 1 else 1)
    wake_one(b, 0)
    assert os.waitpid(pid, 0) == (pid, 0)
    assert wake(a, 0) == 0
"#,
    )
}
