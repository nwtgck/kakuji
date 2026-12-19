use std::path::Path;

use super::{image, run};

fn check(script: &str) -> anyhow::Result<()> {
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"ok\n");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn ipc_namespace_isolates_shared_memory_keys_and_posix_queue_names() -> anyhow::Result<()> {
    check(
        r#"
import ctypes as c, errno, os
libc = c.CDLL(None, use_errno=True)
name = b'/queue'
key = 12345
IPC_CREAT, IPC_EXCL, IPC_RMID = 0o1000, 0o2000, 0

def create(payload):
    segment = libc.shmget(key, 4096, IPC_CREAT | IPC_EXCL | 0o600)
    assert segment >= 0, c.get_errno()
    queue = libc.mq_open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NONBLOCK,
                         0o600, None)
    assert queue >= 0, c.get_errno()
    assert libc.mq_send(queue, payload, len(payload), 0) == 0, c.get_errno()
    return segment, queue

def receive_and_remove(segment, queue, payload):
    assert libc.shmget(key, 0, 0) == segment
    data = c.create_string_buffer(8192)
    assert libc.mq_receive(queue, data, len(data), None) == len(payload), c.get_errno()
    assert data.value == payload
    assert libc.mq_close(queue) == 0 and libc.mq_unlink(name) == 0
    assert libc.shmctl(segment, IPC_RMID, None) == 0

segment, queue = create(b'parent')
with open('/dev/mqueue/queue', 'rb') as status:
    assert status.read().startswith(b'QSIZE:')
child = os.fork()
if child == 0:
    assert libc.mq_close(queue) == 0
    assert libc.shmget(key, 0, 0) == segment
    os.unshare(os.CLONE_NEWIPC)
    assert libc.shmget(key, 0, 0) == -1 and c.get_errno() == errno.ENOENT
    assert libc.mq_open(name, os.O_RDONLY) == -1 and c.get_errno() == errno.ENOENT
    receive_and_remove(*create(b'child'), b'child')
    os._exit(0)
assert os.waitpid(child, 0) == (child, 0)
receive_and_remove(segment, queue, b'parent')
assert not os.path.exists('/dev/mqueue/queue')
print("ok")
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn sysv_semaphore_batches_undo_and_timeout() -> anyhow::Result<()> {
    check(
        r#"
import ctypes as c, errno, os, threading
libc = c.CDLL(None, use_errno=True)
GETVAL, SETVAL, IPC_RMID = 12, 16, 0
NOWAIT, UNDO = 0o4000, 0x1000
info = (c.c_int * 10)()
assert libc.semctl(0, 0, 3, info) >= 0
with open('/proc/sys/kernel/sem') as f:
    assert list(map(int, f.read().split())) == [info[4], info[2], info[5], info[1]]
sem = libc.semget(0, 2, 0o600)
assert sem >= 0 and libc.semctl(sem, 0, SETVAL, 2) == 0
def op(*args):
    return (c.c_short * len(args))(*args)
def values():
    return [libc.semctl(sem, i, GETVAL) for i in range(2)]
batch = op(0, -1, UNDO, 1, -1, NOWAIT)
assert libc.semop(sem, batch, 2) == -1 and c.get_errno() == errno.EAGAIN
assert values() == [2, 0]
timeout = (c.c_long * 2)(0, 1_000_000)
assert libc.semtimedop(sem, op(1, -1, 0), 1, timeout) == -1
assert c.get_errno() == errno.EAGAIN
assert libc.semop(sem, op(0, -1, UNDO), 1) == 0
pid = os.fork()
if pid == 0:
    def increment():
        assert libc.semop(sem, op(1, 1, UNDO), 1) == 0
    thread = threading.Thread(target=increment)
    thread.start()
    thread.join()
    # The thread shares its process's undo list. exec preserves the list.
    assert values() == [1, 1]
    os.execl('/bin/sh', 'sh', '-c', 'exit 0')
assert os.waitpid(pid, 0) == (pid, 0)
assert values() == [1, 0]
assert libc.semctl(sem, 0, IPC_RMID) == 0
print("ok")
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn sysv_message_selection_and_cross_process_delivery() -> anyhow::Result<()> {
    check(
        r#"
import ctypes as c, errno, os
libc = c.CDLL(None, use_errno=True)
info = (c.c_int * 8)()
assert libc.msgctl(0, 3, info) >= 0
for i, name in enumerate(['msgmax', 'msgmnb', 'msgmni'], 2):
    with open('/proc/sys/kernel/' + name) as f:
        assert int(f.read()) == info[i]
queue = libc.msgget(17, 0o1600)
assert queue >= 0
def send(kind, value):
    data = (c.c_long * 2)(kind, value)
    assert libc.msgsnd(queue, data, 8, 0) == 0
data = (c.c_long * 2)()
send(4, 51)
send(2, 52)
assert libc.msgrcv(queue, data, 1, c.c_long(-4), 0) == -1
assert c.get_errno() == errno.E2BIG
assert libc.msgrcv(queue, data, 8, c.c_long(-4), 0) == 8
assert list(data) == [2, 52]
pid = os.fork()
if pid == 0:
    assert libc.msgget(17, 0) == queue
    assert libc.msgrcv(queue, data, 8, 0, 0) == 8
    assert list(data) == [4, 51]
    send(1, 53)
    os._exit(0)
assert libc.msgrcv(queue, data, 8, 1, 0) == 8
assert list(data) == [1, 53]
assert os.waitpid(pid, 0) == (pid, 0)
assert libc.msgctl(queue, 0, None) == 0
assert libc.msgget(17, 0) == -1 and c.get_errno() == errno.ENOENT
print("ok")
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn sysv_idle_calls_sleep_until_the_launcher_stops() -> anyhow::Result<()> {
    for call in [
        "libc.semop(libc.semget(0,1,0o600), (c.c_short * 3)(0, -1, 0), 1)",
        "libc.msgrcv(libc.msgget(0,0o600), c.create_string_buffer(24), 16, 0, 0)",
    ] {
        super::expect_idle_guest(&format!(
            r#"
import ctypes as c
libc = c.CDLL(None)
print('ready', flush=True)
{call}
raise AssertionError('an idle IPC operation returned')
"#
        ))?;
    }
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn ipc_limits_and_invalid_proc_seeks_preserve_the_shared_offset() -> anyhow::Result<()> {
    check(
        r#"
import ctypes as c, errno, os
libc = c.CDLL(None, use_errno=True)
path = '/proc/sysvipc/sem'
fd = os.open(path, os.O_RDONLY)
other = os.dup(fd)
header = os.pread(fd, 24, 0)
assert len(header) == 24 and header[:12] != header[12:]
assert os.read(fd, 12) == header[:12]
# Set a small limit inside this guest. Linux exposes /proc/sysvipc/sem
# through seq_file, so exhausting semaphore sets still permits reads.
with open('/proc/sys/kernel/sem', 'w') as limits:
    limits.write('4 4 4 1\n')
ident = libc.semget(0, 4, 0o600)
assert ident >= 0, c.get_errno()
try:
    assert libc.semget(0, 1, 0o600) == -1 and c.get_errno() == errno.ENOSPC
    with open(path) as f:
        assert len(f.readlines()) == 2
    try:
        os.lseek(other, -1, os.SEEK_SET)
        raise AssertionError("negative offset accepted")
    except OSError as e:
        assert e.errno == errno.EINVAL
    assert os.read(fd, 12) == header[12:]
finally:
    assert libc.semctl(ident, 0, 0) == 0
assert os.lseek(other, 0, os.SEEK_SET) == 0
assert os.read(fd, 24) == header
os.close(other)
os.close(fd)
print("ok")
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn sysv_tables_follow_changes_and_keep_attached_segments() -> anyhow::Result<()> {
    check(
        r#"
import ctypes as c, os
libc = c.CDLL(None, use_errno=True)
libc.shmat.restype = c.c_void_p
libc.shmdt.argtypes = [c.c_void_p]
base = '/proc/sysvipc'
assert 'sysvipc' in os.listdir('/proc')
assert {'msg', 'sem', 'shm'} <= set(os.listdir(base))

def rows(f):
    f.seek(0)
    header, *lines = f.read().splitlines()
    return [dict(zip(header.split(), line.split(), strict=True)) for line in lines]

with open(base+'/msg') as m, open(base+'/sem') as s, open(base+'/shm') as h:
    assert rows(m) == rows(s) == rows(h) == []
    q = libc.msgget(19, 0o1600)
    sem = libc.semget(23, 3, 0o1640)
    shm = libc.shmget(29, 8192, 0o1600)
    assert min(q, sem, shm) >= 0
    assert libc.msgsnd(q, (c.c_long * 2)(1, 5), 7, 0) == 0
    msg, = rows(m)
    assert int(msg['msqid']) == q and int(msg['lspid']) == os.getpid()
    assert (msg['key'], msg['qnum'], msg['cbytes']) == ('19', '1', '7')
    group, = rows(s)
    assert int(group['semid']) == sem and group['nsems'] == '3'
    assert group['key'] == '23' and int(group['perms'], 8) == 0o640
    mem, = rows(h)
    assert int(mem['shmid']) == shm and int(mem['cpid']) == os.getpid()
    assert (mem['key'], mem['size'], mem['rss'], mem['nattch']) == ('29', '8192', '0', '0')
    addr = libc.shmat(shm, None, 0)
    assert addr and addr != c.c_void_p(-1).value
    c.c_char.from_address(addr).value = b'A'
    assert libc.shmctl(shm, 0, None) == 0
    mem, = rows(h)
    assert mem['key'] == '0' and int(mem['perms'], 8) == 0o1600
    assert mem['nattch'] == '1' and mem['rss'] == '4096' and mem['swap'] == '0'
    assert libc.shmdt(addr) == 0
    assert libc.msgctl(q, 0, None) == 0
    assert libc.semctl(sem, 0, 0) == 0
    assert rows(m) == rows(s) == rows(h) == []
print("ok")
"#,
    )
}
