use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::symlink;
use std::process::Stdio;

use anyhow::Context as _;
use rustix::event::{PollFd, PollFlags, Timespec, poll};

use super::{images, runner};

#[cfg(target_os = "linux")]
#[test]
fn a_shared_private_file_can_be_reopened_only_by_its_guest_creator() -> anyhow::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let temp = tempfile::tempdir()?;
    let data = temp.path().join("shared");
    fs::create_dir(&data)?;
    fs::set_permissions(&data, fs::Permissions::from_mode(0o777))?;
    // Restrict the positive test to local filesystems with reliable
    // unlink notifications. Other filesystems retain root ownership.
    let kind = rustix::fs::statfs(&data)?.f_type as u64;
    if !matches!(kind, 0xef53 | 0x0102_1994 | 0x5846_5342 | 0x9123_683e) {
        return Ok(());
    }
    let original = data.join("original");
    fs::write(&original, b"host")?;
    fs::set_permissions(&original, fs::Permissions::from_mode(0o600))?;
    let before = fs::metadata(&original)?;
    let script = r#"
import errno, os
def owner(path):
    st = os.stat(path)
    return st.st_uid, st.st_gid
def forbidden(path, flags):
    try:
        os.open(path, flags)
    except OSError as e:
        assert e.errno == errno.EACCES, (path, e)
    else:
        raise AssertionError(path)
os.setgroups([])
os.setegid(2345)
os.seteuid(1000)
os.chdir('/shared')
assert owner('original') == (0, 0)
forbidden('original', os.O_RDONLY)
fd = os.open('file', os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
assert owner(fd) == (1000, 2345)
os.close(fd)
assert owner('file') == (1000, 2345)
assert owner('/other/file') == (0, 0)
forbidden('/other/file', os.O_RDONLY)
os.chmod('file', 0o200)
with open('file', 'wb') as f:
    f.write(b'private')
os.chmod('file', 0o600)
os.rename('file', 'private')
assert open('private', 'rb').read() == b'private'
os.mkdir('dir', 0o700)
assert owner('dir') == (1000, 2345)
with open('dir/data', 'w') as f:
    f.write('nested')
assert os.listdir('dir') == ['data']
with open('public', 'w') as f:
    f.write('shared')
os.chmod('public', 0o644)
with open('public', 'a') as f:
    f.write('!')
os.seteuid(0)
os.setegid(3333)
os.seteuid(1234)
forbidden('private', os.O_RDONLY)
forbidden('private', os.O_WRONLY)
forbidden('dir/data', os.O_RDONLY)
forbidden('public', os.O_WRONLY)
assert open('public').read() == 'shared!'
"#;
    let output = runner()
        .current_dir(temp.path())
        .args([
            "--mount-rw",
            "./shared=/shared",
            "--mount",
            "./shared=/other",
        ])
        .arg(fs::canonicalize(images::registry::python()?)?)
        .args(["--", "python3", "-S", "-c", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(fs::read(&original)?, b"host");
    assert_eq!(fs::read(data.join("private"))?, b"private");
    assert_eq!(fs::read(data.join("dir/data"))?, b"nested");
    for (name, mode) in [("original", 0o600), ("private", 0o600), ("dir", 0o700)] {
        let meta = fs::metadata(data.join(name))?;
        assert_eq!((meta.uid(), meta.gid()), (before.uid(), before.gid()));
        assert_eq!(meta.mode() & 0o777, mode);
    }
    Ok(())
}

#[test]
fn a_mount_does_not_replace_the_image_account_for_launch() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    fs::write(
        dir.path().join("passwd"),
        b"root:x:0:0::/different:/bin/sh\n",
    )?;
    let output = runner()
        .arg("--mount")
        .arg(format!("{}=/etc", dir.path().display()))
        .arg(images::registry::python()?)
        .args(["--", "sh", "-c", "echo \"$HOME\"; cat /etc/passwd"])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"/root\nroot:x:0:0::/different:/bin/sh\n");
    Ok(())
}

#[test]
fn reverse_mounts_fail_before_image_lookup_or_host_changes() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    for option in ["--mount", "--mount-rw"] {
        let output = runner()
            .current_dir(temp.path())
            .args([option, "guest:/data=host:./destination"])
            .args([
                "--event-log",
                "events.jsonl",
                "--image",
                "--pull",
                "never",
                "example:1",
            ])
            .output()?;
        assert_eq!(output.status.code(), Some(125), "{output:?}");
        let error = String::from_utf8(output.stderr)?;
        assert!(
            error.contains("Guest-to-host mounts are not supported"),
            "{error}"
        );
        assert!(output.stdout.is_empty());
        assert!(!temp.path().join("destination").exists());
        assert!(!temp.path().join("events.jsonl").exists());
    }
    Ok(())
}

#[test]
fn mounts_are_read_only_by_default_for_files_and_directories() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let data = temp.path().join("data");
    fs::create_dir(&data)?;
    fs::write(data.join("source"), b"original\0data")?;
    let script = r#"
import errno, os

def read_only(fn, *args):
    try:
        fn(*args)
    except OSError as error:
        assert error.errno == errno.EROFS, (fn, args, error)
    else:
        raise AssertionError((fn, args))

assert {'data', 'single'} <= set(os.listdir('/'))
assert os.listdir('/data') == ['source']
for path in ('/data/source', '/single', '/etc/passwd'):
    assert open(path, 'rb').read() == b'original\0data'
    read_only(os.open, path, os.O_WRONLY)
    read_only(open, path, 'wb')
read_only(open, '/data/new', 'w')
read_only(os.mkdir, '/data/sub')
read_only(os.rename, '/data/source', '/data/renamed')
read_only(os.unlink, '/data/source')
assert os.listdir('/data') == ['source']
"#;
    let output = runner()
        .current_dir(temp.path())
        .args([
            "--mount",
            "./data=/data",
            "--mount",
            "host:./data/source=guest:/single",
            "--mount",
            "./data/source=/etc/passwd",
        ])
        .arg(fs::canonicalize(images::registry::python()?)?)
        .args(["--", "python3", "-S", "-c", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(fs::read(data.join("source"))?, b"original\0data");
    assert_eq!(fs::read_dir(data)?.count(), 1);
    Ok(())
}

#[test]
fn writable_mounts_reflect_updates_while_the_guest_runs() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let data = temp.path().join("data");
    fs::create_dir(&data)?;
    fs::write(data.join("input"), b"original")?;
    fs::create_dir(data.join("directory"))?;
    fs::write(data.join("directory/old"), b"")?;
    let script = r#"
import os, sys
os.chdir('/data')
assert os.getcwd() == '/data'
with open('input', 'rb', buffering=0) as held, open('input', 'ab', buffering=0) as append:
    assert held.read() == b'original'
    directory = os.open('directory', os.O_DIRECTORY)
    inode = os.fstat(directory).st_ino
    os.mkdir('out')
    with open('out/staging', 'xb') as output:
        output.write(b'from guest')
    os.rename('out/staging', 'out/ready')
    print('ready', flush=True)
    assert sys.stdin.readline() == 'continue\n'
    assert set(os.listdir('.')) == {'input', 'held', 'out', 'directory', 'moved'}
    assert os.fstat(directory).st_ino == inode
    assert os.listdir(directory) == ['old']
    assert os.listdir('directory') == ['new']
    os.fsync(directory)
    os.close(directory)
    assert os.fstat(held.fileno()).st_size == len(b'updated by host')
    assert os.lseek(held.fileno(), 0, os.SEEK_END) == len(b'updated by host')
    assert append.write(b'+guest') == 6
    assert os.fstat(held.fileno()).st_size == len(b'updated by host+guest')
    assert os.pread(held.fileno(), 32, 0) == b'updated by host+guest'
    assert open('input', 'rb').read() == b'replaced'
os.unlink('held')
with open('input', 'r+b') as changed:
    changed.truncate(3)
os.rename('out/ready', 'result')
os.rmdir('out')
"#;
    let mut child = runner()
        .current_dir(temp.path())
        .args(["--mount-rw", "host:./data=guest:/data"])
        .arg(fs::canonicalize(images::registry::python()?)?)
        .args(["--", "python3", "-S", "-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let exchange = (|| -> anyhow::Result<()> {
        let stdout = child.stdout.as_mut().context("Missing guest stdout")?;
        let mut fds = [PollFd::new(stdout, PollFlags::IN)];
        let timeout = Timespec {
            tv_sec: 30,
            tv_nsec: 0,
        };
        anyhow::ensure!(poll(&mut fds, Some(&timeout))? > 0, "Guest did not start");
        let mut ready = [0; 6];
        stdout.read_exact(&mut ready)?;
        anyhow::ensure!(&ready == b"ready\n", "Unexpected guest output {ready:?}");
        anyhow::ensure!(fs::read(data.join("out/ready"))? == b"from guest");
        // A fresh lookup must see the replacement. The open descriptor
        // must still refer to the file that the host renamed.
        fs::write(data.join("input"), b"updated by host")?;
        fs::rename(data.join("input"), data.join("held"))?;
        fs::write(data.join("input"), b"replaced")?;
        fs::rename(data.join("directory"), data.join("moved"))?;
        fs::create_dir(data.join("directory"))?;
        fs::write(data.join("directory/new"), b"")?;
        child
            .stdin
            .take()
            .context("Missing guest stdin")?
            .write_all(b"continue\n")?;
        Ok(())
    })();
    if exchange.is_err() {
        let _ = child.kill();
    }
    let output = child.wait_with_output()?;
    exchange.with_context(|| format!("Guest output {output:?}"))?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(fs::read(data.join("input"))?, b"rep");
    assert_eq!(fs::read(data.join("result"))?, b"from guest");
    assert!(!data.join("held").exists());
    assert!(!data.join("out").exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn a_full_descriptor_table_only_pauses_new_tcp_connections() -> anyhow::Result<()> {
    use rustix::process::{Pid, Resource, getrlimit, prlimit};
    use std::io::{BufRead, BufReader};
    use std::net::TcpStream;
    use std::time::Duration;

    let data = tempfile::tempdir()?;
    fs::write(data.path().join("held"), b"x")?;
    let script = r#"
import socket
held = [open('/data/held', 'rb') for _ in range(64)]
with socket.socket() as listener:
    listener.bind(('127.0.0.1', 9400))
    listener.listen()
    print('ready', flush=True)
    first, _ = listener.accept()
    with first:
        first.sendall(b'1')
        assert first.recv(1) == b'a'
        first.sendall(b'b')
        for file in held:
            file.close()
        second, _ = listener.accept()
        with second:
            second.sendall(b'2')
            assert first.recv(1) == b'c'
"#;
    let mut child = runner()
        .args(["--port", "0=9400", "--mount-rw"])
        .arg(format!("{}=/data", data.path().display()))
        .arg(images::registry::python()?)
        .args(["--", "python3", "-S", "-c", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let exchange = (|| -> anyhow::Result<()> {
        let mut line = String::new();
        BufReader::new(child.stderr.as_mut().context("Missing stderr")?).read_line(&mut line)?;
        let addr = line
            .split_whitespace()
            .nth(1)
            .context("Missing port")?
            .parse()?;
        let mut ready = [0; 6];
        child
            .stdout
            .as_mut()
            .context("Missing stdout")?
            .read_exact(&mut ready)?;
        anyhow::ensure!(&ready == b"ready\n");
        let timeout = Duration::from_secs(10);
        let mut first = TcpStream::connect_timeout(&addr, timeout)?;
        first.set_read_timeout(Some(timeout))?;
        let mut byte = [0];
        first.read_exact(&mut byte)?;
        anyhow::ensure!(&byte == b"1");

        // Change only this child's soft limit after the first connection.
        // Closing the share handles in the guest frees room for the second.
        let pid = Pid::from_raw(child.id().try_into()?).context("Missing launcher PID")?;
        let mut limit = getrlimit(Resource::Nofile);
        limit.current = Some(32);
        prlimit(Some(pid), Resource::Nofile, limit)?;
        let mut second = TcpStream::connect_timeout(&addr, timeout)?;
        second.set_read_timeout(Some(timeout))?;
        first.write_all(b"a")?;
        first.read_exact(&mut byte)?;
        anyhow::ensure!(&byte == b"b");
        second.read_exact(&mut byte)?;
        anyhow::ensure!(&byte == b"2");
        first.write_all(b"c")?;
        Ok(())
    })();
    if exchange.is_err() {
        let _ = child.kill();
    }
    let output = child.wait_with_output()?;
    exchange.with_context(|| format!("Guest output {output:?}"))?;
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    Ok(())
}

#[test]
fn shared_directories_resume_and_rewind_independent_streams() -> anyhow::Result<()> {
    let data = tempfile::tempdir()?;
    for i in 0..1025 {
        fs::write(data.path().join(format!("entry-{i:04}.txt")), b"")?;
    }
    let script = r#"
import os
expected = {f'entry-{i:04}.txt' for i in range(1025)}
fd = os.open('/data', os.O_DIRECTORY)
with os.scandir(fd) as first, os.scandir('/data') as second:
    names = [next(first).name for _ in range(300)]
    other = [entry.name for entry in second]
    names.extend(entry.name for entry in first)
    for batch in (names, other):
        assert len(batch) == len(expected) and set(batch) == expected
with open('/data/new', 'xb'):
    pass
os.lseek(fd, 0, os.SEEK_SET)
assert set(os.listdir(fd)) == expected | {'new'}
os.close(fd)
# A leaked handle would hit the per-export limit.
for _ in range(1100):
    os.close(os.open('/data', os.O_DIRECTORY))
"#;
    let output = runner()
        .arg("--mount-rw")
        .arg(format!("{}=/data", data.path().display()))
        .arg(images::registry::python()?)
        .args(["--", "python3", "-S", "-c", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert!(data.path().join("new").is_file());
    Ok(())
}

#[test]
fn mount_symlinks_resolve_in_the_guest_namespace() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let data = temp.path().join("data");
    let sibling = temp.path().join("sibling");
    fs::create_dir(&data)?;
    fs::create_dir(&sibling)?;
    fs::write(sibling.join("marker"), b"host only")?;
    fs::write(data.join("file"), b"shared")?;
    symlink("file", data.join("local"))?;
    symlink("../sibling", data.join("relative"))?;
    symlink(&sibling, data.join("absolute"))?;
    let script = r#"
import os
assert os.readlink('/data/local') == 'file'
assert open('/data/local', 'rb').read() == b'shared'
for name in ('relative', 'absolute'):
    path = '/data/' + name + '/marker'
    for flags in (os.O_RDONLY, os.O_WRONLY | os.O_TRUNC):
        try:
            os.open(path, flags)
        except OSError:
            pass
        else:
            raise AssertionError((path, flags))
"#;
    let output = runner()
        .current_dir(temp.path())
        .args(["--mount-rw", "./data=/data"])
        .arg(fs::canonicalize(images::registry::python()?)?)
        .args(["--", "python3", "-S", "-c", script])
        .output()?;
    assert_eq!(fs::read(sibling.join("marker"))?, b"host only");
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
fn guest_mount_tables_keep_shares_separate_from_guest_binds() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    fs::create_dir(temp.path().join("host-only-ro"))?;
    fs::create_dir(temp.path().join("host-only-rw"))?;
    let script = r#"
import ctypes, errno, os
libc = ctypes.CDLL(None, use_errno=True)
info = open('/proc/self/mountinfo').read()
mounts = open('/proc/mounts').read()
assert 'host-only' not in info + mounts
for path, flags in [('/from host', 'ro'), ('/tmp/shared', 'rw')]:
    escaped = path.replace(' ', r'\040')
    device = os.stat(path).st_dev
    assert bool(os.statvfs(path).f_flag & os.ST_RDONLY) == (flags == 'ro')
    row, = [s.split() for s in info.splitlines() if s.split()[4] == escaped]
    assert row[2] == f'{os.major(device)}:{os.minor(device)}'
    assert row[5].split(',')[0] == flags
    assert row[row.index('-')+1:][:2] == ['virtiofs', 'shares']
    row, = [s.split() for s in mounts.splitlines() if s.split()[1] == escaped]
    assert row[2] == 'virtiofs' and row[3].split(',')[0] == flags

# Linux permits guest bind mounts of and over shared directories. A
# non-recursive bind of a parent must not copy its submounts.
os.mkdir('/target')
assert libc.mount(b'/from host', b'/target', None, 4096, None) == 0
assert os.path.samefile('/from host', '/target')
assert os.statvfs('/target').f_flag & os.ST_RDONLY
assert libc.umount2(b'/target', 0) == 0
assert libc.mount(b'/tmp', b'/target', None, 4096, None) == 0
assert not os.path.samefile('/tmp/shared', '/target/shared')
assert libc.umount2(b'/target', 0) == 0
assert libc.mount(b'/var', b'/tmp/shared', None, 4096, None) == 0
assert os.path.samefile('/tmp/shared/log', '/var/log')
assert libc.umount2(b'/tmp/shared', 0) == 0
assert info == open('/proc/self/mountinfo').read()
"#;
    let output = runner()
        .current_dir(temp.path())
        .args([
            "--mount",
            "./host-only-ro=/from host",
            "--mount-rw",
            "./host-only-rw=/tmp/shared",
        ])
        .arg(fs::canonicalize(images::registry::python()?)?)
        .args(["--", "python3", "-S", "-c", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
fn nested_mounts_preserve_metadata_and_support_private_mappings() -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let temp = tempfile::tempdir()?;
    let data = temp.path().join("data");
    fs::create_dir_all(data.join("one/two"))?;
    fs::write(data.join("one/two/source"), b"sample file")?;
    symlink("one", data.join("alias"))?;
    let script = r#"
import errno, mmap, os
assert 'work' in os.listdir('/')
assert 'data' in os.listdir('/work/project')
os.chdir('/work/project/data')
assert os.stat('one/two/source').st_ino == os.stat('alias/two/source').st_ino
with open('alias/two/source', 'r+b') as original:
    with mmap.mmap(original.fileno(), 0, access=mmap.ACCESS_COPY) as view:
        assert view[:] == b'sample file'
        rows = [line.split(None, 5) for line in open('/proc/self/maps', 'rb') if b'two/source' in line]
        assert len(rows) == 1 and rows[0][5].strip() == b'/work/project/data/one/two/source', rows
        view[0] = ord('!')
    assert original.read() == b'sample file'
    os.rename('one/two/source', 'result')
    os.fchmod(original.fileno(), 0o640)
    os.fsync(original.fileno())
os.utime('result', (1700000000, 1700000000))
for path, expected in [('/work/project', errno.ENOTEMPTY), ('/work/project/data', errno.EBUSY)]:
    try:
        os.rmdir(path)
    except OSError as e:
        assert e.errno == expected, e
    else:
        raise AssertionError(path)
"#;
    let output = runner()
        .current_dir(temp.path())
        .args(["--mount-rw", "./data=/work/project/data"])
        .arg(fs::canonicalize(images::registry::python()?)?)
        .args(["--", "python3", "-S", "-c", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let meta = fs::metadata(data.join("result"))?;
    assert_eq!(meta.mode() & 0o777, 0o640);
    assert_eq!(meta.mtime(), 1700000000);
    assert_eq!(fs::read(data.join("result"))?, b"sample file");
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn inotify_on_a_read_only_mount_reports_host_writes_and_replacements() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let data = temp.path().join("data");
    fs::create_dir(&data)?;
    fs::write(data.join("direct"), b"old")?;
    fs::write(data.join("child"), b"old")?;
    fs::write(data.join("replace"), b"old")?;
    let script = r#"
import ctypes, os, select, struct, sys, time
paired_rename = sys.argv[1] == 'inotify'
lib = ctypes.CDLL(None, use_errno=True)
fd = lib.inotify_init1(os.O_NONBLOCK)
assert fd >= 0, ctypes.get_errno()
MODIFY, MOVED_FROM, MOVED_TO, DELETE_SELF, IGNORED = 2, 64, 128, 1024, 32768

def watch(path, mask):
    wd = lib.inotify_add_watch(fd, path, mask)
    assert wd >= 0, (path, ctypes.get_errno())
    return wd

directory = watch(b'/data', MODIFY | MOVED_FROM | MOVED_TO)
direct = watch(b'/data/direct', MODIFY)
old = watch(b'/data/replace', DELETE_SELF)
os.write(1, b'R')
required = {(directory, MODIFY, b'direct'), (direct, MODIFY, b''), (directory, MODIFY, b'child'),
            (old, DELETE_SELF, b''), (old, IGNORED, b'')}
source = destination = 0
deadline = time.monotonic() + 10
# kqueue has no paired rename cookie. Both hosts must deliver the destination.
while required or not destination or (paired_rename and not source):
    remaining = deadline - time.monotonic()
    assert remaining > 0 and select.select([fd], [], [], remaining)[0], (required, source, destination)
    data = os.read(fd, 65536)
    offset = 0
    while offset < len(data):
        wd, mask, cookie, length = struct.unpack_from('iIII', data, offset)
        offset += 16
        name = data[offset:offset+length].rstrip(b'\0')
        offset += length
        event = wd, mask, name
        required.discard(event)
        if event == (directory, MOVED_FROM, b'staging'):
            source = cookie
        if event == (directory, MOVED_TO, b'replace'):
            destination = cookie
if paired_rename:
    assert source == destination
os.close(fd)
assert open('/data/direct', 'rb').read() == b'written'
assert open('/data/child', 'rb').read() == b'child only'
assert open('/data/replace', 'rb').read() == b'replaced'
"#;
    let mut child = runner()
        .args(["--no-tty", "--mount"])
        .arg(format!("{}=/data", data.display()))
        .arg(images::registry::python()?)
        .args(["--", "python3", "-S", "-c", script])
        .arg(if cfg!(target_os = "linux") {
            "inotify"
        } else {
            "kqueue"
        })
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let exchange = (|| -> anyhow::Result<()> {
        let stdout = child.stdout.as_mut().context("Missing guest stdout")?;
        let mut fds = [PollFd::new(stdout, PollFlags::IN)];
        let timeout = Timespec {
            tv_sec: 30,
            tv_nsec: 0,
        };
        anyhow::ensure!(
            poll(&mut fds, Some(&timeout))? > 0,
            "Guest watches not ready"
        );
        let mut ready = [0; 1];
        stdout.read_exact(&mut ready)?;
        anyhow::ensure!(ready == *b"R", "Unexpected readiness marker {ready:?}");
        fs::write(data.join("direct"), b"written")?;
        fs::write(data.join("child"), b"child only")?;
        fs::write(data.join("staging"), b"replaced")?;
        fs::rename(data.join("staging"), data.join("replace"))?;
        let start = std::time::Instant::now();
        while child.try_wait()?.is_none() {
            anyhow::ensure!(start.elapsed().as_secs() < 30, "Guest did not exit");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        Ok(())
    })();
    if exchange.is_err() {
        let _ = child.kill();
    }
    let output = child.wait_with_output()?;
    exchange.with_context(|| format!("Guest output {output:?}"))?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert!(!data.join("staging").exists());
    Ok(())
}
