use super::{Path, image, run, run_unprivileged_python};

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn unprivileged_user_namespace_maps_only_the_callers_ids() -> anyhow::Result<()> {
    run_unprivileged_python(
        r#"
import errno, os, tempfile
from pathlib import Path

proc = Path('/proc/self')
namespace = os.readlink(proc / 'ns/user')
assert os.getuid() == os.getgid() == 1000
with tempfile.TemporaryDirectory() as directory:
    marker = Path(directory, 'marker')
    pid = os.fork()
    if pid == 0:
        os.unshare(os.CLONE_NEWUSER)
        assert os.readlink(proc / 'ns/user') != namespace
        try:
            (proc / 'uid_map').write_text('0 0 1\n')
        except PermissionError as error:
            assert error.errno == errno.EPERM
        else:
            raise AssertionError('mapped guest root from an unprivileged account')
        (proc / 'uid_map').write_text('0 1000 1\n')
        (proc / 'setgroups').write_text('deny\n')
        (proc / 'gid_map').write_text('0 1000 1\n')
        for name in ('uid_map', 'gid_map'):
            assert (proc / name).read_text().split() == ['0', '1000', '1']
        assert os.getresuid() == os.getresgid() == (0, 0, 0)
        try:
            os.setgroups([])
        except PermissionError as error:
            assert error.errno == errno.EPERM
        else:
            raise AssertionError('setgroups succeeded after deny')
        marker.write_text('child')
        stat = marker.stat()
        assert stat.st_uid == stat.st_gid == 0
        os._exit(0)
    assert os.waitpid(pid, 0) == (pid, 0)
    assert os.readlink(proc / 'ns/user') == namespace
    assert os.getresuid() == os.getresgid() == (1000, 1000, 1000)
    stat = marker.stat()
    assert stat.st_uid == stat.st_gid == 1000
    assert marker.read_text() == 'child'
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn cgroup_v2_enforces_and_releases_the_process_limit() -> anyhow::Result<()> {
    python(
        r#"
import errno, os, signal
from pathlib import Path

root = Path('/sys/fs/cgroup')
membership = Path('/proc/self/cgroup')
assert membership.read_text().strip() == '0::/'
controllers = {'cpu', 'pids'}
assert controllers <= set((root / 'cgroup.controllers').read_text().split())
control = root / 'cgroup.subtree_control'
original = set(control.read_text().split())
added = controllers - original
if added:
    control.write_text(' '.join('+' + c for c in added))

group = root / f'limit-{os.getpid()}'
group.mkdir()
def counter(name, key):
    return int(dict(line.split() for line in (group / name).read_text().splitlines())[key])

try:
    for name, value in [('cpu.max', '50000 100000'), ('pids.max', '2')]:
        path = group / name
        path.write_text(value)
        assert path.read_text().strip() == value
    (group / 'cgroup.procs').write_text('0')
    assert membership.read_text().strip() == '0::/' + group.name
    assert counter('cgroup.events', 'populated') == 1
    assert int((group / 'pids.current').read_text()) == 1

    pid = os.fork()
    if pid == 0:
        os.kill(os.getpid(), signal.SIGSTOP)
        os._exit(0)
    assert os.WIFSTOPPED(os.waitpid(pid, os.WUNTRACED)[1])
    try:
        assert set(map(int, (group / 'cgroup.procs').read_text().split())) == {os.getpid(), pid}
        assert int((group / 'pids.current').read_text()) == 2
        denied = counter('pids.events', 'max')
        try:
            extra = os.fork()
        except OSError as error:
            assert error.errno == errno.EAGAIN, error
        else:
            if extra == 0:
                os._exit(0)
            os.waitpid(extra, 0)
            raise AssertionError('fork exceeded pids.max')
        assert counter('pids.events', 'max') == denied + 1
    finally:
        os.kill(pid, signal.SIGCONT)
        assert os.waitpid(pid, 0) == (pid, 0)

    # Reaping the child must free a slot without raising the limit.
    assert int((group / 'pids.current').read_text()) == 1
    pid = os.fork()
    if pid == 0:
        os._exit(0)
    assert os.waitpid(pid, 0) == (pid, 0)
finally:
    (root / 'cgroup.procs').write_text('0')
    assert membership.read_text().strip() == '0::/'
    assert int((group / 'pids.current').read_text()) == 0
    assert counter('cgroup.events', 'populated') == 0
    group.rmdir()
    if added:
        control.write_text(' '.join('-' + c for c in added))
assert not group.exists() and set(control.read_text().split()) == original
"#,
    )
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn cgroup_memory_limit_kills_only_the_over_budget_child() -> anyhow::Result<()> {
    python(
        r#"
import os, signal
from pathlib import Path

root = Path('/sys/fs/cgroup')
control = root / 'cgroup.subtree_control'
original = set(control.read_text().split())
control.write_text('+memory')
group = root / f'memory-{os.getpid()}'
group.mkdir()
try:
    limit = group / 'memory.max'
    limit.write_text('8388608')
    assert int(limit.read_text()) == 8 * 1024 * 1024
    pid = os.fork()
    if pid == 0:
        (group / 'cgroup.procs').write_text('0')
        buf = bytearray(20 * 1024 * 1024)
        os._exit(1)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == -signal.SIGKILL, status
    events = dict(line.split() for line in (group / 'memory.events').read_text().splitlines())
    assert int(events['oom_kill']) == 1, events
    assert Path('/proc/self/cgroup').read_text().strip() == '0::/'
finally:
    group.rmdir()
    if 'memory' not in original:
        control.write_text('-memory')
assert not group.exists() and set(control.read_text().split()) == original
"#,
    )
}

fn python(script: &str) -> anyhow::Result<()> {
    let output = run(
        Path::new(&image()?),
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(
        output.stdout.is_empty() && output.stderr.is_empty(),
        "{output:?}"
    );
    Ok(())
}
