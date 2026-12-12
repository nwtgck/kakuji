use super::{Path, image, run};

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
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
    assert ctypes.CDLL(None).sysinfo(info) == 0
    original = int.from_bytes(info.raw[80:82], 'little')
    def counts():
        one, five, fifteen, tasks, last = sample(load).split()
        assert min(map(float, (one, five, fifteen))) >= 0
        running, total = map(int, tasks.split('/'))
        assert 1 <= running <= total
        return running, total, int(last)
    running, total, last = counts()
    assert total == original and last >= os.getpid()
    pid = os.fork()
    if not pid:
        os.kill(os.getpid(), signal.SIGSTOP)
        os._exit(0)
    assert os.WIFSTOPPED(os.waitpid(pid, os.WUNTRACED)[1])
    assert counts() == (running, total + 1, pid)
    assert stats(stat)['processes'][0] > first['processes'][0]
    os.kill(pid, signal.SIGCONT)
    assert os.waitpid(pid, 0) == (pid, 0)
    assert counts() == (running, total, pid)
"#;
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
fn guest_proc_vmstat_counts_released_pages() -> anyhow::Result<()> {
    if super::test_kwemu() {
        return Ok(());
    }
    let script = r#"
import mmap, os
def stats(f):
    f.seek(0)
    return {k: int(v) for k, v in map(str.split, f)}
assert 'vmstat' in os.listdir('/proc')
with open('/proc/vmstat') as f:
    before = stats(f)
    pages = 128
    with mmap.mmap(-1, mmap.PAGESIZE * pages, flags=mmap.MAP_ANONYMOUS | mmap.MAP_PRIVATE) as buf:
        for i in range(pages):
            buf[i * mmap.PAGESIZE] = 1
        held = stats(f)
        assert held['nr_free_pages'] <= before['nr_free_pages'] - pages
    after = stats(f)
    assert after['nr_free_pages'] > held['nr_free_pages']
    assert after['pgfree'] >= held['pgfree'] + pages
    assert after['pswpin'] == after['pswpout'] == 0
"#;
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
    os._exit(0)
assert os.waitpid(pid, 0)[1] == 0
assert cmdline('self') == args
"#;
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script, "hello", "", "world"],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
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
        Path::new(&image()?),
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
