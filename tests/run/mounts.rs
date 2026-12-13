use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::symlink;
use std::process::Stdio;

use anyhow::Context as _;
use rustix::event::{PollFd, PollFlags, Timespec, poll};

use super::{image, runner};

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn a_mount_does_not_replace_the_image_account_for_launch() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    fs::write(
        dir.path().join("passwd"),
        b"root:x:0:0::/different:/bin/sh\n",
    )?;
    let output = runner()
        .arg("--mount")
        .arg(format!("{}=/etc", dir.path().display()))
        .arg(image()?)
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
#[ignore = "requires a linux/arm64 Python image tar"]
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
        .arg(fs::canonicalize(image()?)?)
        .args(["--", "python3", "-S", "-c", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(fs::read(data.join("source"))?, b"original\0data");
    assert_eq!(fs::read_dir(data)?.count(), 1);
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
fn writable_mounts_reflect_updates_while_the_guest_runs() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let data = temp.path().join("data");
    fs::create_dir(&data)?;
    fs::write(data.join("input"), b"original")?;
    let script = r#"
import os, sys
os.chdir('/data')
assert os.getcwd() == '/data'
with open('input', 'rb', buffering=0) as held, open('input', 'ab', buffering=0) as append:
    assert held.read() == b'original'
    os.mkdir('out')
    with open('out/staging', 'xb') as output:
        output.write(b'from guest')
    os.rename('out/staging', 'out/ready')
    print('ready', flush=True)
    assert sys.stdin.readline() == 'continue\n'
    assert set(os.listdir('.')) == {'input', 'held', 'out'}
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
        .arg(fs::canonicalize(image()?)?)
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

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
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
        .arg(fs::canonicalize(image()?)?)
        .args(["--", "python3", "-S", "-c", script])
        .output()?;
    assert_eq!(fs::read(sibling.join("marker"))?, b"host only");
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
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
for path, flags, parent in [('/from host', 'ro', 1), ('/tmp/shared', 'rw', 2)]:
    escaped = path.replace(' ', r'\040')
    device = os.stat(path).st_dev
    assert bool(os.statvfs(path).f_flag & os.ST_RDONLY) == (flags == 'ro')
    assert f' {parent} {os.major(device)}:{os.minor(device)} / {escaped} {flags} - kakuji kakuji {flags}\n' in info
    assert f'kakuji {escaped} kakuji {flags} 0 0\n' in mounts

os.mkdir('/target')
for src, dst in [(b'/from host', b'/target'), (b'/var', b'/tmp/shared'), (b'/tmp', b'/target')]:
    assert libc.mount(src, dst, None, 4096, None) == -1
    assert ctypes.get_errno() == errno.EOPNOTSUPP
assert libc.mount(b'/var', b'/target', None, 4096, None) == 0
assert os.path.samefile('/target/log', '/var/log')
assert libc.umount2(b'/target', 0) == 0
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
        .arg(fs::canonicalize(image()?)?)
        .args(["--", "python3", "-S", "-c", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
#[ignore = "requires a linux/arm64 Python image tar"]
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
for path in ('/work/project', '/work/project/data'):
    try:
        os.rmdir(path)
    except OSError as e:
        assert e.errno == errno.EBUSY, e
    else:
        raise AssertionError(path)
"#;
    let output = runner()
        .current_dir(temp.path())
        .args(["--mount-rw", "./data=/work/project/data"])
        .arg(fs::canonicalize(image()?)?)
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
