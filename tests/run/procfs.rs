use super::{Path, images, run};

#[test]
fn peer_exe_keeps_the_running_file_after_replacement_and_unlink() -> anyhow::Result<()> {
    let script = r#"
import os, subprocess
base = '/tmp/proc-exe-' + str(os.getpid())
os.mkdir(base)
path = base + '/cat'
subprocess.run(['cp', '/bin/cat', path], check=True)
with subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
    child.stdin.write(b'hello\n')
    child.stdin.flush()
    assert child.stdout.readline() == b'hello\n'
    link = '/proc/%d/exe' % child.pid
    assert 'exe' in os.listdir('/proc/%d' % child.pid)
    assert os.readlink(link) == path
    inode = os.stat(path).st_ino
    os.rename(path, path + '.old')
    with open(path, 'wb') as f:
        f.write(b'replacement')
    assert os.readlink(link) == path + '.old'
    os.unlink(path + '.old')
    assert os.readlink(link) == path + '.old (deleted)'
    with open(link, 'rb') as image:
        assert os.stat(link).st_ino == inode == os.fstat(image.fileno()).st_ino
        assert os.stat(path).st_ino != inode
        assert image.read(4) == b'\x7fELF'
    assert subprocess.check_output([link], input=b'live\n') == b'live\n'
    child.stdin.close()
assert child.returncode == 0
assert not os.path.lexists(link)
os.unlink(path)
os.rmdir(base)
"#;
    let result = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(result.status.success(), "{result:?}");
    Ok(())
}

#[test]
fn proc_task_lists_only_the_target_process_threads_and_tracks_exit() -> anyhow::Result<()> {
    let script = r#"
import ctypes, os, threading
libc = ctypes.CDLL(None)
r, w = os.pipe()
ack, ready = os.pipe()
pid = os.fork()
if not pid:
    os.close(r)
    os.close(ready)
    release = threading.Event()
    def worker():
        assert libc.prctl(15, b"proc-worker", 0, 0, 0) == 0
        os.write(w, str(threading.get_native_id()).encode())
        release.wait()
    t = threading.Thread(target=worker)
    t.start()
    assert os.read(ack, 1) == b'x'
    release.set()
    t.join()
    os.write(w, b'y')
    assert os.read(ack, 1) == b'z'
    os._exit(0)
os.close(w)
os.close(ack)
tid = int(os.read(r, 32))
children = '/proc/thread-self/children'
assert open(children).read().split() == [str(pid)]
directory = f'/proc/{pid}/task'
assert set(os.listdir(directory)) == {str(pid), str(tid)}
assert os.stat(directory).st_nlink == 4
assert not os.path.exists(f'/proc/self/task/{tid}')
for path in [f'{directory}/{tid}', f'/proc/{tid}']:
    with open(path + '/comm') as f:
        assert f.read() == 'proc-worker\n'
    with open(path + '/status') as f:
        fields = dict(line.strip().split(':', 1) for line in f if ':' in line)
        assert int(fields['Tgid']) == pid and int(fields['Pid']) == tid, fields
    with open(path + '/stat') as f:
        assert f.read().startswith(f'{tid} (proc-worker) ')
os.write(ready, b'x')
assert os.read(r, 1) == b'y'
for i in range(1000):
    if os.listdir(directory) == [str(pid)]:
        break
assert os.listdir(directory) == [str(pid)]
assert not os.path.exists(f'/proc/{tid}/comm')
assert os.stat(directory).st_nlink == 3
os.write(ready, b'z')
assert os.waitpid(pid, 0) == (pid, 0)
assert not os.path.exists(directory)
assert not open(children).read().strip()
"#;
    let result = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(result.status.success(), "{result:?}");
    Ok(())
}

#[test]
fn proc_cwd_tracks_guest_directories_across_rename_fork_and_unlink() -> anyhow::Result<()> {
    let script = r#"
import os, stat, ctypes
libc = ctypes.CDLL(None)
base = '/tmp/proc-cwd-%d' % os.getpid()
os.mkdir(base)
os.chdir(base)
os.mkdir('old')
os.chdir('old')
assert os.readlink('/proc/self/cwd') == base + '/old'
assert os.readlink('/proc/self/root') == '/'
assert os.path.samefile('/proc/self/root/tmp', '/tmp')
assert os.path.samefile('/proc/self/cwd/..', base)
for name in ['cwd', 'root']:
    path = '/proc/self/' + name
    assert name in os.listdir('/proc/self')
    assert stat.S_ISLNK(os.lstat(path).st_mode)
    assert stat.S_ISDIR(os.stat(path).st_mode)
    assert os.path.samefile(path, '/proc/thread-self/' + name)
os.rename(base + '/old', base + '/new')
assert os.readlink('/proc/self/cwd') == base + '/new'
with open('/proc/self/cwd/test', 'w') as f:
    f.write("shared")
assert open('test').read() == 'shared'
parent = os.getpid()
pid = os.fork()
if not pid:
    os.chdir('/')
    link = '/proc/%d/cwd' % parent
    assert os.readlink(link) == base + '/new'
    assert os.readlink('/proc/self/cwd') == '/'
    os.chdir(link)
    assert os.getcwd() == base + '/new'
    os._exit(0)
assert os.waitpid(pid, 0) == (pid, 0)
assert libc.prctl(4, 0, 0, 0, 0) == 0
pid = os.fork()
if not pid:
    for name in ('cwd', 'root', 'exe'):
        link = '/proc/%d/%s' % (parent, name)
        assert stat.S_ISLNK(os.lstat(link).st_mode)
        for action in (os.readlink, os.stat):
            try:
                action(link)
            except PermissionError:
                continue
            os._exit(1)
    os._exit(0)
assert os.waitpid(pid, 0) == (pid, 0)
assert libc.prctl(4, 1, 0, 0, 0) == 0
os.unlink('test')
os.rmdir(base + '/new')
os.mkdir(base + '/new')
assert os.readlink('/proc/self/cwd') == base + '/new (deleted)'
assert os.path.samefile('/proc/self/cwd', '.')
assert not os.path.samefile('/proc/self/cwd', base + '/new')
os.chdir('/proc/self/root')
assert os.getcwd() == '/'
os.rmdir(base + '/new')
os.rmdir(base)
"#;
    super::run_unprivileged_python(script)
}

#[test]
fn proc_parent_follows_the_directory_and_checks_intermediate_entries() -> anyhow::Result<()> {
    let script = r#"
import os, errno
for path, target in [
    ('/proc/self/..', '/proc'),
    ('/proc/self/fd/..', '/proc/self'),
    ('/dev/fd/..', '/proc/self'),
    ('/proc/thread-self/..', '/proc/self/task'),
    ('/proc/self/task/%d/../..' % os.getpid(), '/proc/self'),
    ('/proc/self/../self/fd', '/proc/self/fd'),
    ('/proc/sys/fs/..', '/proc/sys'),
    ('/proc/..', '/'),
]:
    assert os.path.samefile(path, target), (path, target)
for path in ['/dev/fd/', '/dev/fd/.']:
    assert os.path.samestat(os.lstat(path), os.stat('/proc/self/fd'))
for path, code in [('/proc/self/absent/../comm', errno.ENOENT),
                   ('/proc/self/comm/../comm', errno.ENOTDIR)]:
    try:
        os.stat(path)
    except OSError as e:
        assert e.errno == code, (path, e)
    else:
        raise AssertionError(path)
with open('/proc/self/comm', 'rb') as f:
    comm = f.read()
fd = os.open('/proc/self/fd', os.O_DIRECTORY)
with os.fdopen(os.open('../comm', os.O_RDONLY, dir_fd=fd), 'rb') as f:
    assert f.read() == comm
os.close(fd)
os.chdir('/proc/self/fd')
assert os.getcwd() == '/proc/%d/fd' % os.getpid()
os.chdir('..')
assert os.getcwd() == '/proc/%d' % os.getpid()
with open('fd/../comm', 'rb') as f:
    assert f.read() == comm
"#;
    let result = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(result.status.success(), "{result:?}");
    Ok(())
}

#[test]
fn uts_updates_survive_guest_exec_and_are_local_to_one_guest() -> anyhow::Result<()> {
    let image = images::registry::python()?;
    let script = r#"
import ctypes, errno, os, socket, subprocess
libc = ctypes.CDLL(None, use_errno=True)
def check(call, value, size, error=0):
    ctypes.set_errno(0)
    result = call(value, size)
    assert (result, ctypes.get_errno()) == (-int(bool(error)), error), (result, ctypes.get_errno())
def read(name):
    with open('/proc/sys/kernel/' + name, 'rb') as f:
        return f.read()
assert os.uname().nodename == 'kakuji'
check(libc.sethostname, b'a' * 64, 64)
assert read('hostname') == b'a' * 64 + b'\n'
check(libc.setdomainname, b'example', 7)
assert read('domainname') == b'example\n'
check(libc.sethostname, None, 1, errno.EFAULT)
check(libc.sethostname, b'b' * 65, 65, errno.EINVAL)
check(libc.setdomainname, None, -1, errno.EINVAL)
assert socket.gethostname() == 'a' * 64
assert read('domainname') == b'example\n'
child = os.fork()
if child == 0:
    check(libc.sethostname, b'build-node', 10)
    os.execlp('uname', 'uname', '-n')
assert os.waitpid(child, 0) == (child, 0)
assert os.uname().nodename == 'build-node'
assert read('hostname') == b'build-node\n'
assert subprocess.check_output(['uname', '-n']) == b'build-node\n'
check(libc.setdomainname, None, 0)
assert read('domainname') == b'\n'
os.setuid(1234)
check(libc.sethostname, b'other', 5, errno.EPERM)
check(libc.setdomainname, b'other', 5, errno.EPERM)
assert socket.gethostname() == 'build-node'
"#;
    let output = run(
        Path::new(&image),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"build-node\n");
    let fresh = run(Path::new(&image), &["uname", "-n"], b"")?;
    assert!(fresh.status.success(), "{fresh:?}");
    assert_eq!(fresh.stdout, b"kakuji\n");
    Ok(())
}

#[test]
fn guest_proc_clock_and_load_refresh_on_rewind() -> anyhow::Result<()> {
    let script = r#"
import ctypes, os, signal, struct, time
names = ('uptime', 'stat', 'loadavg')
entries = {e.name: e.inode() for e in os.scandir('/proc')}
for name in names:
    assert os.stat('/proc/' + name).st_ino == entries[name]
assert len({entries[name] for name in names}) == len(names)

def sample(f):
    f.seek(0)
    return f.read()

def stats(f):
    return {k: list(map(int, v)) for k, *v in map(str.split, sample(f).splitlines())}

with open('/proc/uptime') as up, open('/proc/stat') as stat, open('/proc/loadavg') as load:
    a, idle = map(float, sample(up).split())
    first = stats(stat)
    time.sleep(0.04)
    b, later = map(float, sample(up).split())
    second = stats(stat)
    assert 0 <= idle <= a < b and idle < later <= b
    assert first['cpu'][3] < second['cpu'][3]
    assert first['btime'] == second['btime']
    assert first['btime'][0] <= time.time()
    assert second['cpu'] == second['cpu0']
    info = ctypes.create_string_buffer(112)
    libc = ctypes.CDLL(None)
    def counts():
        one, five, fifteen, tasks, last = sample(load).split()
        assert min(map(float, (one, five, fifteen))) >= 0
        running, total = map(int, tasks.split('/'))
        # nr_running includes kernel workers that can wake between samples.
        assert 1 <= running <= total
        assert libc.sysinfo(info) == 0
        assert total == int.from_bytes(info.raw[80:82], 'little')
        return total, int(last)
    total, last = counts()
    assert last >= os.getpid()
    pid = os.fork()
    if not pid:
        os.kill(os.getpid(), signal.SIGSTOP)
        os._exit(0)
    assert os.WIFSTOPPED(os.waitpid(pid, os.WUNTRACED)[1])
    assert counts() == (total + 1, pid)
    with open(f'/proc/{pid}/status') as status:
        assert next(line for line in status if line.startswith('State:')).split()[1] == 'T'
    assert stats(stat)['processes'][0] > first['processes'][0]
    os.kill(pid, signal.SIGCONT)
    assert os.waitpid(pid, 0) == (pid, 0)
    assert counts() == (total, pid)
    assert not os.path.exists(f'/proc/{pid}')
"#;
    let output = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
fn guest_proc_vmstat_counts_released_pages() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, mmap, os
libc = ctypes.CDLL(None, use_errno=True)

def stats(f):
    f.seek(0)
    return {k: int(v) for k, v in map(str.split, f)}

assert 'vmstat' in os.listdir('/proc')
with open('/proc/vmstat') as f:
    # Per-CPU free lists can absorb small frees without changing the
    # zone counter immediately. Check the mapping itself as well.
    pages = 2048
    length = pages * mmap.PAGESIZE
    residency = (ctypes.c_ubyte * pages)()
    before = stats(f)
    with mmap.mmap(-1, length, flags=mmap.MAP_ANONYMOUS | mmap.MAP_PRIVATE) as buf:
        start = ctypes.c_void_p(ctypes.addressof(ctypes.c_char.from_buffer(buf)))
        assert libc.mincore(start, length, residency) == 0 and not any(residency)
        for i in range(pages):
            buf[i * mmap.PAGESIZE] = 1
        assert libc.mincore(start, length, residency) == 0 and all(v & 1 for v in residency)
        held = stats(f)
        assert held['nr_free_pages'] < before['nr_free_pages']
        assert held['nr_anon_pages'] > before['nr_anon_pages']
    assert libc.mincore(start, length, residency) == -1 and ctypes.get_errno() == errno.ENOMEM
    after = stats(f)
    assert after['nr_free_pages'] > held['nr_free_pages']
    assert after['nr_anon_pages'] < held['nr_anon_pages']
    # CONFIG_VM_EVENT_COUNTERS controls the entire group.
    events = {'pgfault', 'pgmajfault', 'pgfree', 'pswpin', 'pswpout'}
    if 'pgfault' in before:
        assert all(events <= sample.keys() for sample in (before, held, after))
        # pgfree is a system-wide event counter. Linux can batch frees
        # and account for fewer pages than the range just unmapped.
        # mincore above checks the mapping independently.
        assert after['pgfree'] > held['pgfree']
        assert after['pswpin'] == after['pswpout'] == 0
    else:
        assert all(events.isdisjoint(sample) for sample in (before, held, after))
"#;
    let output = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
fn guest_proc_cmdline_reads_each_process_argument_bytes() -> anyhow::Result<()> {
    let script = r#"
import ctypes, os, sys

def cmdline(pid):
    with open(f'/proc/{pid}/cmdline', 'rb') as f:
        return f.read()

args = cmdline('self')
assert args == b'\0'.join(map(os.fsencode, sys.orig_argv)) + b'\0', (args[:64], sys.orig_argv[:2])
assert cmdline('thread-self') == args
me = os.getpid()
assert cmdline(me) == args
path = '/proc/self/stat'
# Field 48 of /proc/self/stat is the start of the guest argument bytes.
start = int(open(path).read().rsplit(')', 1)[1].split()[45])
assert start != 0
pid = os.fork()
if pid == 0:
    ctypes.c_char.from_address(start).value = b'Q'
    assert cmdline('self') == b'Q' + args[1:]
    assert cmdline(me) == args
    # setproctitle may overwrite the final argv NUL and use adjacent env space.
    title = b'T' * len(args) + b'!\0'
    ctypes.memmove(start, title, len(title))
    assert cmdline('self') == title
    ctypes.memmove(start, b'short\0', 6)
    assert cmdline('self') == b'short\0'
    assert cmdline(me) == args
    os._exit(0)
assert os.waitpid(pid, 0)[1] == 0
assert cmdline('self') == args
"#;
    let output = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script, "hello", "", "world"],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
fn guest_scheduler_queries_use_the_guest_pid_namespace() -> anyhow::Result<()> {
    let script = r#"
import errno, os
assert 'kernel' in os.listdir('/proc/sys')
entries = {e.name:e.inode() for e in os.scandir('/proc/sys/kernel')}
with open('/proc/sys/kernel/pid_max') as f:
    assert entries['pid_max'] == os.fstat(f.fileno()).st_ino
    upper = int(f.read())
assert 1 < os.getpid() < upper
for policy in (os.SCHED_FIFO, os.SCHED_RR):
    assert os.sched_get_priority_min(policy) == 1
    assert os.sched_get_priority_max(policy) == 99
for policy in (os.SCHED_OTHER, os.SCHED_BATCH, os.SCHED_IDLE):
    assert os.sched_get_priority_min(policy) == os.sched_get_priority_max(policy) == 0
for op in (os.sched_get_priority_min, os.sched_get_priority_max):
    try:
        op(4)
    except OSError as e:
        assert e.errno == errno.EINVAL
    else:
        raise AssertionError('accepted an invalid policy')
parent = os.getpid()
child = os.fork()
if child == 0:
    assert os.sched_getparam(parent) == os.sched_getparam(0)
    assert os.sched_getscheduler(parent) == os.SCHED_OTHER
    assert os.sched_getaffinity(parent) == os.sched_getaffinity(0)
    os._exit(0)
assert os.waitpid(child, 0) == (child, 0)
for pid in (child, upper):
    try:
        os.sched_getparam(pid)
    except ProcessLookupError:
        pass
    else:
        raise AssertionError('accepted an absent PID')
"#;
    let output = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn zombie_proc_files_survive_slot_reuse_until_wait() -> anyhow::Result<()> {
    let script = r#"
import ctypes, os, signal

def child(name, code):
    pid = os.fork()
    if pid == 0:
        assert ctypes.CDLL(None).prctl(15, name, 0, 0, 0) == 0
        if code:
            os._exit(code)
        os.kill(os.getpid(), signal.SIGTERM)
        os._exit(91)
    assert os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT).si_pid == pid
    return pid

def verify(pid, name, status):
    path = '/proc/' + str(pid)
    assert str(pid) in os.listdir('/proc')
    assert set(['comm','cmdline','stat','statm','status']) <= set(os.listdir(path))
    assert open(path + '/comm', 'rb').read() == name + b'\n'
    assert open(path + '/cmdline', 'rb').read() == b''
    assert list(map(int, open(path + '/statm').read().split())) == [0] * 7
    data = open(path + '/status', 'rb').read()
    assert b'State:\tZ (zombie)\n' in data and b'VmSize:' not in data
    assert b'Threads:\t1\n' in data and b'Name:\t' + name + b'\n' in data
    leader, fields = open(path + '/stat', 'rb').read().rsplit(b') ', 1)
    assert leader == str(pid).encode() + b' (' + name
    fields = [None] * 3 + fields.split()  # stat fields start at 3 after the command name.
    assert fields[3] == b'Z' and int(fields[4]) == os.getpid()
    assert fields[23:25] == [b'0', b'0']
    assert int(fields[52]) == status

first = child(b'first ) proc', 37)
second = child(b'other', 0)
verify(first, b'first ) proc', 37 << 8)
verify(second, b'other', signal.SIGTERM)
assert os.waitpid(first, 0) == (first, 37 << 8)
assert not os.path.exists('/proc/' + str(first))
assert str(first) not in os.listdir('/proc')
verify(second, b'other', signal.SIGTERM)
assert os.waitpid(second, 0) == (second, signal.SIGTERM)
assert not os.path.exists('/proc/' + str(second))
"#;
    let output = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn rewound_directories_show_current_files_and_processes() -> anyhow::Result<()> {
    let script = r#"
import os
for path in ('/tmp/review', '/dev/shm/review', '/root/review'):
    os.mkdir(path)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    assert not os.listdir(fd)
    open(path + '/file', 'wb').close()
    assert os.listdir(fd) == ['file']
    os.rename(path, path + '2')
    os.mkdir(path)
    os.rename('file', 'updated', src_dir_fd=fd, dst_dir_fd=fd)
    assert os.listdir(fd) == ['updated'] and not os.listdir(path)
    os.unlink('updated', dir_fd=fd)
    assert not os.listdir(fd)
    os.close(fd)

fd = os.open('/proc', os.O_RDONLY | os.O_DIRECTORY)
r, w = os.pipe()
pid = os.fork()
if not pid:
    os.close(w)
    os.read(r, 1)
    os._exit(0)
os.close(r)
assert str(pid) in os.listdir(fd)
os.close(w)
assert os.waitpid(pid, 0) == (pid, 0)
assert str(pid) not in os.listdir(fd)
"#;
    let result = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(result.status.success(), "{result:?}");
    Ok(())
}

#[test]
fn guest_kernel_inventory_matches_uts_mounts_and_devices() -> anyhow::Result<()> {
    let script = r#"
import gzip, os, stat
def read(path):
    with open('/proc/' + path) as f:
        return f.read()

for path in ['filesystems','devices','swaps','version','sys/kernel/hostname',
             'sys/kernel/version','sys/kernel/osrelease','net/protocols']:
    parent, name = os.path.split('/proc/' + path)
    entries = {e.name:e.inode() for e in os.scandir(parent)}
    assert entries[name] == os.stat('/proc/' + path).st_ino, path
u = os.uname()
for name, value in [('ostype',u.sysname),('hostname',u.nodename),
                    ('osrelease',u.release),('version',u.version)]:
    assert read('sys/kernel/'+name) == value+'\n', name
assert read('version').startswith(u.sysname+' version '+u.release+' ')
assert read('version').endswith(u.version+'\n')
assert read('swaps').split() == ['Filename','Type','Size','Used','Priority']
filesystems = {row.split()[-1] for row in read('filesystems').splitlines()}
assert {'squashfs', 'binfmt_misc'} <= filesystems
with gzip.open('/proc/config.gz', 'rt') as f:
    config = set(f.read().splitlines())
assert {'CONFIG_SQUASHFS_ZLIB=y', 'CONFIG_SQUASHFS_ZSTD=y'} <= config
mounts = {row[1]: row[2] for row in map(str.split, read('mounts').splitlines())}
assert mounts['/'] in filesystems and set(mounts.values()) <= filesystems
assert mounts['/proc'] == 'proc' and mounts['/dev/pts'] == 'devpts'
assert mounts['/dev/shm'] == 'tmpfs'
chars, blocks = read('devices').split('Block devices:\n')
assert chars.startswith('Character devices:\n')
majors = {int(row.split()[0]) for row in chars.splitlines()[1:] if row.strip()}
for name in ['null','tty','net/tun','pts/ptmx']:
    assert os.major(os.stat('/dev/'+name).st_rdev) in majors
block_majors = {int(row.split()[0]) for row in blocks.splitlines() if row.strip()}
for node in os.scandir('/dev'):
    info = node.stat(follow_symlinks=False)
    if stat.S_ISBLK(info.st_mode):
        assert os.major(info.st_rdev) in block_majors, node.name
if '/sys' in mounts:
    for device in os.listdir('/sys/dev/block'):
        assert int(device.split(':')[0]) in block_majors, device
"#;
    let result = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(result.status.success(), "{result:?}");
    Ok(())
}

#[test]
fn grouped_builtin_parameters_keep_values_permissions_and_write_validation() -> anyhow::Result<()> {
    let script = r#"
import errno, os, stat
directory = '/sys/module/page_reporting/parameters/'
order = directory + 'page_reporting_order'
delay = directory + 'page_reporting_delay_ms'
assert stat.S_IMODE(os.stat(delay).st_mode) == 0o644
assert stat.S_IMODE(os.stat('/sys/module/mac80211_hwsim/parameters/radios').st_mode) == 0o444
assert not os.path.exists('/sys/module/vt/parameters/dynamic_devices')
initial = int(open(delay).read())
with open(delay, 'w') as f:
    print(initial + 100, file=f)
try:
    with open(delay, 'w') as f:
        print('invalid', file=f)
    raise AssertionError('invalid parameter accepted')
except OSError as e:
    assert e.errno == errno.EINVAL
assert int(open(delay).read()) == initial + 100
assert int(open(order).read()) == 6
with open(delay, 'w') as f:
    print(initial, file=f)
assert int(open(delay).read()) == initial
"#;
    let result = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(result.status.success(), "{result:?}");
    Ok(())
}

#[test]
fn guest_binfmt_misc_can_register_and_remove_an_interpreter() -> anyhow::Result<()> {
    let script = r#"
import errno, subprocess
from pathlib import Path
root = Path('/proc/sys/fs/binfmt_misc')
subprocess.run(['mount', '-t', 'binfmt_misc', 'binfmt_misc', root], check=True)
file = Path('/tmp/sample.story')
file.write_text('guest data')
file.chmod(0o755)
def unrecognized():
    try:
        subprocess.run([file])
        raise AssertionError('disabled interpreter ran')
    except OSError as e:
        assert e.errno == errno.ENOEXEC
unrecognized()
(root / 'register').write_text(':story:E::story::/bin/cat:\n')
assert subprocess.check_output([file]) == b'guest data'
(root / 'story').write_text('-1\n')
assert not (root / 'story').exists()
unrecognized()
subprocess.run(['umount', root], check=True)
"#;
    let result = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(result.status.success(), "{result:?}");
    Ok(())
}

#[test]
fn fanotify_delivers_a_guest_descriptor_for_the_opened_file() -> anyhow::Result<()> {
    let script = r#"
import ctypes, os, struct
libc = ctypes.CDLL(None, use_errno=True)
events = libc.fanotify_init(3, os.O_RDONLY)  # FAN_CLOEXEC | FAN_NONBLOCK
assert events >= 0, ctypes.get_errno()
path = b'/tmp/observed'
with open(path, 'wb') as f:
    f.write(b'guest file')
FAN_MARK_ADD, FAN_OPEN = 1, 0x20
mask = ctypes.c_uint64(FAN_OPEN)
assert libc.fanotify_mark(events, FAN_MARK_ADD, mask, -100, path) == 0, ctypes.get_errno()
with open(path, 'rb') as f:
    data = os.read(events, 4096)
    mask, fd, pid = struct.unpack_from('=Qii', data, 8)
    assert mask & FAN_OPEN and pid == os.getpid()
    assert os.path.samestat(os.fstat(fd), os.fstat(f.fileno()))
    assert os.read(fd, 32) == b'guest file'
    os.close(fd)
os.close(events)
os.unlink(path)
"#;
    let result = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(result.status.success(), "{result:?}");
    Ok(())
}

#[test]
fn guest_protocol_counts_follow_sockets_across_dup_fork_and_rewind() -> anyhow::Result<()> {
    let script = r#"
import os, socket
f = open('/proc/net/protocols','rb',buffering=0)
def counts():
    f.seek(0)
    lines = f.read().splitlines()
    assert len({len(row.split()) for row in lines}) == 1
    return {row.split()[0]:int(row.split()[2]) for row in lines[1:]}

initial = counts()
assert set(initial) >= {b'TCP',b'TCPv6',b'UDP',b'UDPv6',b'NETLINK',b'UNIX-STREAM',b'UNIX'}
# Linux counts sockets in use by the protocol after insertion in its
# tables. Listen and bind on guest loopback before testing their lifetime.
s = socket.socket()
s.bind(('127.0.0.1', 0))
s.listen(1)
d = s.dup()
assert counts()[b'TCP'] == initial[b'TCP'] + 1
s.close()
assert counts()[b'TCP'] == initial[b'TCP'] + 1
r, w = os.pipe()
done, release = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(release)
    u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    u.bind(('::1', 0))
    os.write(w, b'a')
    os.read(done,1)
    os._exit(0)
os.close(w)
try:
    assert os.read(r,1) == b'a'
    now = counts()
    assert now[b'TCP'] == initial[b'TCP'] + 1
    assert now[b'UDPv6'] == initial[b'UDPv6'] + 1
    d.close()
    assert counts()[b'TCP'] == now[b'TCP']
finally:
    os.close(release)
assert os.waitpid(pid,0) == (pid,0)
assert counts() == initial
"#;
    let result = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(result.status.success(), "{result:?}");
    Ok(())
}

#[test]
fn kernel_log_contains_guest_printk_and_clears_only_in_its_guest() -> anyhow::Result<()> {
    let script = r#"
import ctypes as c, errno, os
libc = c.CDLL(None, use_errno=True)
def syslog(action, address, size):
    return libc.syscall(116, action, address, size)

size = syslog(10, None, 0)
assert 0 < size <= 16 * 1024 * 1024
buf = c.create_string_buffer(size)
assert syslog(3, None, 100) == -1 and c.get_errno() == errno.EINVAL
length = syslog(3, buf, size)
log = buf.raw[:length]
version = open('/proc/version', 'rb').read()
assert any(line.startswith(b'<') and line.partition(b'>')[0][1:].isdigit()
           and line.endswith(version) for line in log.splitlines(keepends=True))
# READ_ALL returns the newest complete records that fit in the buffer.
assert syslog(3, buf, 1) == 0
tail = syslog(3, buf, length - 1)
assert tail >= 0 and buf.raw[:tail] == log.partition(b'\n')[2]
assert syslog(4, c.c_void_p(1), size) == -1 and c.get_errno() == errno.EFAULT
assert syslog(3, buf, size) == length and buf.raw[:length] == log
pid = os.fork()
if pid == 0:
    os._exit(0 if syslog(4, buf, size) == length else 1)
assert os.waitpid(pid, 0) == (pid,0)
assert syslog(3, buf, size) == 0
assert syslog(9, None, 0) == length
assert syslog(2, buf, 3) == 3
assert syslog(9, None, 0) == length - 3
"#;
    for _ in 0..2 {
        let result = run(
            &images::registry::python()?,
            &["--", "python3", "-S", "-c", script],
            b"",
        )?;
        assert!(result.status.success(), "{result:?}");
    }
    Ok(())
}

#[test]
fn proc_limits_follow_prlimit_across_fork_rewind_and_exit() -> anyhow::Result<()> {
    let script = r#"
import os, resource

def nofile(data):
    lines = data.decode().splitlines()
    assert len(lines) == 17, lines
    assert lines[0] == f"{'Limit':<25} {'Soft Limit':<20} {'Hard Limit':<20} {'Units':<10}"
    assert lines[8].startswith('Max open files ') and lines[8][68:].strip() == 'files'
    return tuple(map(int, lines[8][26:68].split()))

def read(path):
    with open(path + '/limits', 'rb') as f:
        return nofile(f.read())

resource.setrlimit(resource.RLIMIT_NOFILE, (96, 128))
pid = os.getpid()
for path in ['/proc/self', f'/proc/{pid}', f'/proc/{pid}/task/{pid}', '/proc/thread-self']:
    assert 'limits' in os.listdir(path), path
    assert read(path) == (96, 128)
with open('/proc/self/limits', 'rb', buffering=0) as report:
    data = report.read(31)
    resource.setrlimit(resource.RLIMIT_NOFILE, (88, 128))
    assert nofile(data + report.read()) == (96, 128)
    report.seek(0)
    data = report.read()
    assert nofile(data) == (88, 128)
    for i, row in enumerate(data.decode().splitlines()[1:]):
        expected = ['unlimited' if v == resource.RLIM_INFINITY else str(v)
                    for v in resource.getrlimit(i)]
        assert row[26:68].split() == expected, (i, row, expected)
    r, w = os.pipe()
    child = os.fork()
    if not child:
        os.close(w)
        assert os.read(r, 1) == b'x'
        report.seek(0)
        assert nofile(report.read()) == (88, 128)
        assert read('/proc/self') == (72, 128)
        os._exit(0)
    os.close(r)
    path = f'/proc/{child}'
    with open(path + '/limits', 'rb', buffering=0) as peer:
        assert nofile(peer.read()) == (88, 128)
        assert resource.prlimit(child, resource.RLIMIT_NOFILE, (72, 128)) == (88, 128)
        peer.seek(0)
        assert nofile(peer.read()) == (72, 128)
    os.write(w, b'x')
    os.close(w)
    assert os.waitid(os.P_PID, child, os.WEXITED | os.WNOWAIT).si_status == 0
    assert read(path) == (72, 128)
    assert os.waitpid(child, 0) == (child, 0)
    assert not os.path.exists(path + '/limits')
    assert read('/proc/self') == (88, 128)
"#;
    let output = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn proc_peer_fds_use_live_descriptions_and_check_access() -> anyhow::Result<()> {
    let script = r#"
import ctypes, os, stat
libc = ctypes.CDLL(None)
r, w = os.pipe()
go, send = os.pipe()
pid = os.fork()
if not pid:
    os.close(r)
    os.close(send)
    def pause():
        os.write(w, b'x')
        assert os.read(go, 1) == b'y'
    path = '/tmp/peer-fd'
    fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
    os.write(fd, b'still open')
    os.dup2(fd, 100, inheritable=False)
    os.close(fd)
    os.unlink(path)
    pause()
    os.lseek(100, 3, os.SEEK_SET)
    pause()
    assert libc.prctl(4, 0, 0, 0, 0) == 0
    pause()
    assert libc.prctl(4, 1, 0, 0, 0) == 0
    os.close(100)
    pause()
    os._exit(0)

os.close(go)
os.close(w)
base = f'/proc/{pid}'
link = base + '/fd/100'
info = base + '/fdinfo/100'
assert os.read(r, 1) == b'x'
assert os.readlink(link) == '/tmp/peer-fd (deleted)'
assert stat.S_IMODE(os.lstat(link).st_mode) == 0o300
assert not os.path.lexists('/proc/self/fd/100')
with open(link, 'rb') as reopened:
    assert os.fstat(reopened.fileno()).st_ino == os.stat(link).st_ino
    assert reopened.read() == b'still open'
with open(info, 'rb') as report:
    fields = dict(line.split(b':', 1) for line in report.read().splitlines())
    flags = int(fields[b'flags'], 8)
    assert flags & os.O_CLOEXEC and not flags & (os.O_CREAT | os.O_TRUNC)
    assert int(fields[b'pos']) == 10 and int(fields[b'ino']) == os.stat(link).st_ino
    os.write(send, b'y')
    assert os.read(r, 1) == b'x'
    report.seek(0)
    assert report.readline().split() == [b'pos:', b'3']
os.write(send, b'y')
assert os.read(r, 1) == b'x'
for action, path in [(os.readlink, link), (os.stat, link), (open, link), (open, info)]:
    try:
        action(path)
    except PermissionError:
        continue
    raise AssertionError((action, path))
os.write(send, b'y')
assert os.read(r, 1) == b'x'
assert not os.path.lexists(link) and not os.path.exists(info)
assert '100' not in os.listdir(base + '/fd')
os.write(send, b'y')
assert os.waitpid(pid, 0) == (pid, 0)
assert not os.path.exists(base + '/fd')
"#;
    super::run_unprivileged_python(script)
}

#[test]
fn proc_unix_lists_guest_sockets_once_and_refreshes_after_close() -> anyhow::Result<()> {
    let script = r#"
import os, socket
path = b'/tmp/guest socket-\xff'
def rows():
    table.seek(0)
    assert table.readline().split() == b'Num RefCount Protocol Flags Type St Inode Path'.split()
    return [line.rstrip(b'\n').split(None, 7) for line in table if line.endswith(path + b'\n')]
with open('/proc/net/unix', 'rb') as table:
    assert 'unix' in os.listdir('/proc/self/net')
    assert not rows()
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(path)
    listener.listen()
    ino = str(os.fstat(listener.fileno()).st_ino).encode()
    duplicate = listener.dup()
    listener.close()
    row, = rows()
    assert row[3:] == [b'00010000', b'0001', b'01', ino, path], row
    with socket.socket(socket.AF_UNIX) as client:
        client.connect(path)
        assert any(row[5:7] == [b'02', b'0'] for row in rows()), rows()
        peer, _ = duplicate.accept()
        peer_ino = str(os.fstat(peer.fileno()).st_ino).encode()
        assert any(row[5:7] == [b'03', peer_ino] for row in rows())
        peer.close()
    duplicate.close()
    assert not rows()
os.unlink(path)
"#;
    let result = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(result.status.success(), "{result:?}");
    assert!(result.stderr.is_empty(), "{result:?}");
    Ok(())
}

#[test]
fn proc_maps_track_protection_offsets_names_and_unmap() -> anyhow::Result<()> {
    let script = r#"
import ctypes, mmap, os
page = mmap.PAGESIZE
path = b'/tmp/maps-\xff\n' + str(os.getpid()).encode()
fd = os.open(path, os.O_RDWR | os.O_EXCL | os.O_CREAT, 0o600)
os.ftruncate(fd, 4 * page)
stat = os.fstat(fd)
# Linux reports the mount device in maps. On overlayfs a regular file
# can have a different st_dev, even when its inode number is unchanged.
with open(f'/proc/self/fdinfo/{fd}') as info:
    mount_id = next(row.split()[1] for row in info if row.startswith('mnt_id:'))
with open('/proc/self/mountinfo') as info:
    mount = next(row for row in map(str.split, info) if row[0] == mount_id)
device = tuple(map(int, mount[2].split(':')))
if mount[mount.index('-') + 1] != 'overlay':
    assert device == (os.major(stat.st_dev), os.minor(stat.st_dev))
region = mmap.mmap(fd, 3 * page, flags=mmap.MAP_PRIVATE, offset=page)
os.close(fd)
start = ctypes.addressof(ctypes.c_char.from_buffer(region))
def rows(data):
    result = []
    previous = 0
    for line in data.splitlines():
        fields = line.split(None, 5)
        left, right = [int(v, 16) for v in fields[0].split(b'-')]
        assert previous <= left < right, line
        previous = right
        if start <= left < start + 3 * page:
            assert int(fields[4]) == stat.st_ino, line
            assert tuple(int(n, 16) for n in fields[3].split(b':')) == device, line
            result.append((left - start, right - start, fields[1], int(fields[2], 16), fields[5]))
    return result
name = path.replace(b'\n', b'\\012')
initial = [(0, 3 * page, b'rw-p', page, name)]
with open('/proc/self/maps', 'rb', buffering=0) as report:
    data = report.read()
    assert rows(data) == initial, data
    assert os.readlink(b'/proc/self/exe') in data and b'[stack]' in data
    assert b'[heap]' in data
    assert rows(open('/proc/thread-self/maps', 'rb').read()) == initial
    os.rename(path, path + b'-new')
    region[0] = 42
    libc = ctypes.CDLL(None)
    assert libc.mprotect(ctypes.c_void_p(start + page), page, 0) == 0
    report.seek(0)
    expected = [(i*page, (i+1)*page, flags, (i+1)*page, name + b'-new')
                for i, flags in enumerate([b'rw-p', b'---p', b'rw-p'])]
    assert rows(report.read()) == expected
    os.unlink(path + b'-new')
    report.seek(0)
    assert rows(report.read())[0][-1] == name + b'-new (deleted)'
    region.close()
    report.seek(0)
    assert rows(report.read()) == []
"#;
    let result = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(result.status.success(), "{result:?}");
    Ok(())
}

#[test]
fn proc_smaps_count_resident_aliases_and_private_copies() -> anyhow::Result<()> {
    let script = r#"
import ctypes, mmap, os
page = mmap.PAGESIZE
kb = page // 1024
fd = os.memfd_create('smaps-test')
os.ftruncate(fd, 4 * page)
a, b = [mmap.mmap(fd, 4 * page, flags=mmap.MAP_SHARED) for _ in range(2)]
c = mmap.mmap(fd, 4 * page, flags=mmap.MAP_PRIVATE)
os.close(fd)
a[0] = 17
assert b[0] == 17
c[0] = 19
assert a[0] == 17
def report():
    result = {}
    for line in open('/proc/self/smaps', 'rb'):
        key = line.split()[0]
        if b'-' in key:
            row = {}
            result[int(key.split(b'-')[0], 16)] = row
            row['header'] = line
        elif line.endswith(b' kB\n'):
            row[key[:-1].decode()] = int(line.split()[1])
    return result
def entry(rows, region):
    row = rows[ctypes.addressof(ctypes.c_char.from_buffer(region))]
    assert b'/memfd:smaps-test (deleted)' in row['header']
    assert row['Size'] == 4*kb and row['Rss'] == kb, row
    assert row['Private_Dirty'] + row['Shared_Dirty'] == kb, row
    return row
rows = report()
for region in [a,b]:
    row = entry(rows, region)
    assert b'rw-s' in row['header'] and row['Pss'] == kb//2 and row['Shared_Dirty'] == kb, row
row = entry(rows, c)
assert b'rw-p' in row['header'] and row['Anonymous'] == row['Pss'] == kb, row
a.close()
row = entry(report(), b)
assert row['Pss'] == row['Private_Dirty'] == kb, row
b.close()
c.close()

# Reserve address space without charging 4 GiB against the guest's commit
# limit. Reading smaps must not fault in pages from the reservation.
flags = mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS | 0x4000  # MAP_NORESERVE on arm64
with mmap.mmap(-1, 1 << 32, flags=flags) as sparse:
    base = ctypes.addressof(ctypes.c_char.from_buffer(sparse))
    row = report()[base]
    assert row['Size'] == 1 << 22 and row['Rss'] == 0, row
    sparse[-1] = 3
    row = report()[base]
    assert row['Rss'] == row['Anonymous'] == kb, row
"#;
    let result = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(result.status.success(), "{result:?}");
    Ok(())
}

#[test]
fn proc_maps_peer_access_rollup_and_exec_lifetime() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os
notify, ready = os.pipe()
go, release = os.pipe()
child = os.fork()
if not child:
    os.close(release)
    libc = ctypes.CDLL(None)
    for dumpable in [0, 1]:
        assert libc.prctl(4, dumpable, 0, 0, 0) == 0
        os.write(ready, b'1')
        assert os.read(go, 1) == b'2'
    os.dup2(go, 0)
    os.dup2(ready, 1)
    os.execl('/bin/cat', 'cat')
base = '/proc/%d/' % child
assert os.read(notify, 1) == b'1'
for item in ('maps', 'smaps', 'smaps_rollup'):
    assert item in os.listdir(base)
    try:
        open(base + item, 'rb')
    except PermissionError as e:
        assert e.errno == errno.EACCES
    else:
        raise AssertionError(item)
os.write(release, b'2')
assert os.read(notify, 1) == b'1'
def total(data, key):
    return sum(int(line.split()[1]) for line in data.splitlines() if line.startswith(key))
with open(base + 'maps', 'rb', buffering=0) as f:
    data = f.read()
    assert b'python' in data and b'[stack]' in data
    assert open(base + 'task/%d/maps' % child, 'rb').read() == data
    smaps = open(base + 'smaps', 'rb').read()
    rollup = open(base + 'smaps_rollup', 'rb').read()
    assert b'[rollup]' in rollup and total(rollup, b'Rss:') > 0
    for key in [b'Rss:', b'Anonymous:']:
        assert total(smaps, key) == total(rollup, key), key
    # The parent can COW a page shared with the sleeping child between
    # samples. Check the four categories within each sample separately.
    for sample in (smaps, rollup):
        classes = [b'Private_Dirty:', b'Private_Clean:', b'Shared_Dirty:', b'Shared_Clean:']
        assert sum(total(sample, key) for key in classes) == total(sample, b'Rss:')
    os.write(release, b'2X')
    assert os.read(notify, 1) == b'X'
    f.seek(0)
    assert f.read() == b''
    assert b'/cat' in open(base + 'maps', 'rb').read()
os.close(release)
assert os.waitpid(child, 0) == (child, 0)
"#;
    super::run_unprivileged_python(script)
}
