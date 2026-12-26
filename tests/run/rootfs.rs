use super::{Path, images, run, runner};

#[test]
fn disk_file_reuses_overlay_state_with_a_tar_or_prepared_copy() -> anyhow::Result<()> {
    let image = images::registry::python()?;
    let dir = tempfile::tempdir()?;
    let copy = dir.path().join("copy");
    let out = std::process::Command::new(super::KAKUJI_BIN)
        .arg("prepare")
        .arg(&image)
        .arg("-o")
        .arg(&copy)
        .output()?;
    assert!(out.status.success(), "{out:?}");
    for fs in ["ext4", "btrfs"] {
        let disk = dir.path().join(fs);
        let first = runner()
            .args(["--disk-file"])
            .arg(&disk)
            .args(["--disk", "256M", "--disk-fs", fs])
            .arg(&image)
            .args([
                "sh",
                "-ec",
                r#"
                test -f /etc/issue
                rm /etc/issue
                mv /etc/profile.d /tmp/moved
                rm -r /etc/skel
                mkdir /etc/skel
                echo kept >/tmp/value
                ln /tmp/value /tmp/link
                sleep 30 &
                exit 23
            "#,
            ])
            .output()?;
        assert_eq!(first.status.code(), Some(23), "{first:?}");
        for source in [Path::new(&image), &copy] {
            let output = runner()
                .arg("--disk-file")
                .arg(&disk)
                .arg(source)
                .args([
                    "sh",
                    "-ec",
                    r#"
                    test ! -e /etc/issue
                    test ! -e /etc/profile.d
                    test -d /tmp/moved
                    test -d /etc/skel
                    test -z "$(ls -A /etc/skel)"
                    test /tmp/link -ef /tmp/value
                    cat /tmp/value
                "#,
                ])
                .output()?;
            assert!(output.status.success(), "{output:?}");
            assert_eq!(output.stdout, b"kept\n");
        }
    }
    Ok(())
}

#[test]
fn the_guest_disk_is_independent_of_ram_and_recovers_from_enospc() -> anyhow::Result<()> {
    let image = images::registry::python()?;
    let script = r#"
import errno, os, sys

capacity = int(sys.argv[1])
disks = ['/sys/block/vda', '/sys/block/vdb']
rw, = [dev for dev in disks if open(dev + '/ro').read().strip() == '0']
assert int(open(rw + '/size').read()) * 512 == capacity
if capacity == 64 << 30:
    # PID 1 may limit ext4 allocation prefetch while mounting OverlayFS.
    # The application must see the normal multi-group policy again.
    prefetch = '/sys/fs/ext4/' + os.path.basename(rw) + '/mb_prefetch'
    if os.path.exists(prefetch):
        assert int(open(prefetch).read()) > 1
root = os.statvfs('/')
assert capacity * 9 // 10 < root.f_blocks * root.f_frsize <= capacity
assert root.f_fsid == os.statvfs('/tmp').f_fsid
assert root.f_fsid != os.statvfs('/dev/shm').f_fsid
path = '/tmp/test-guest-disk'
with open(path, 'xb') as f:
    f.truncate(1 << 30)
    assert os.fstat(f.fileno()).st_blocks == 0
    if capacity == 64 << 20:
        # Limit only this guest volume. Do not fill the host filesystem.
        try:
            os.posix_fallocate(f.fileno(), 0, capacity)
        except OSError as e:
            assert e.errno == errno.ENOSPC, e
        else:
            raise AssertionError('allocated beyond the filesystem capacity')
os.remove(path)
with open(path, 'xb') as f:
    f.write(b'usable')
    f.flush()
    os.fsync(f.fileno())
assert open(path, 'rb').read() == b'usable'
"#;
    for (options, bytes) in [
        (&[][..], 64u64 << 30),
        (&["--disk", "64M"][..], 64 << 20),
        (&["--disk", "65540K"][..], (64 << 20) + 4096),
        (&["--disk", "64M", "--disk-fs", "btrfs"][..], 64 << 20),
    ] {
        let output = runner()
            .args(["--memory", "1G"])
            .args(options)
            .arg(&image)
            .args(["--", "python3", "-S", "-c", script, &bytes.to_string()])
            .output()?;
        assert!(output.status.success(), "{options:?} {output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
    }
    Ok(())
}

#[test]
fn tmpfs_upper_uses_guest_ram_without_a_second_block_device() -> anyhow::Result<()> {
    let image = images::registry::python()?;
    let script = r#"
import errno, os, sys

assert open('/sys/block/vda/ro').read().strip() == '1'
assert not os.path.exists('/sys/block/vdb')
root = os.statvfs('/')
assert root.f_fsid == os.statvfs('/tmp').f_fsid
assert root.f_fsid != os.statvfs('/dev/shm').f_fsid
limit = root.f_blocks * root.f_frsize
if int(sys.argv[1]):
    assert limit == 64 << 20
    with open('/tmp/file', 'xb') as f:
        try:
            os.posix_fallocate(f.fileno(), 0, limit + 4096)
        except OSError as e:
            assert e.errno == errno.ENOSPC, e
        else:
            raise AssertionError('tmpfs limit not enforced')
    os.unlink('/tmp/file')
else:
    # Linux computes the default before releasing the initramfs.
    total = int(open('/proc/meminfo').readline().split()[1]) * 1024
    assert abs(2 * limit - total) < 16 << 20, (limit, total)

before = os.statvfs('/').f_bavail
with open('/tmp/file', 'xb') as f:
    f.write(b'x' * (1 << 20))
assert os.statvfs('/').f_bavail < before
os.unlink('/tmp/file')
assert os.statvfs('/').f_bavail == before
# Copy-up, deletion and rename affect only this guest's upper.
assert os.path.exists('/etc/issue')
os.unlink('/etc/issue')
assert not os.path.exists('/etc/issue')
os.rename('/etc/profile.d', '/tmp/moved')
assert not os.path.exists('/etc/profile.d')
assert os.path.isdir('/tmp/moved')
"#;
    for (options, explicit) in [(&[][..], "0"), (&["--disk", "64M"][..], "1")] {
        let output = runner()
            .args(["--disk-fs", "tmpfs", "--memory", "512M"])
            .args(options)
            .arg(&image)
            .args(["--", "python3", "-S", "-c", script, explicit])
            .output()?;
        assert!(output.status.success(), "{options:?} {output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
    }
    Ok(())
}

#[test]
fn guest_additions_merge_with_the_image_and_disappear_at_exit() -> anyhow::Result<()> {
    let script = r#"
import errno, os, subprocess, sys

def fails(code, fn, *args):
    try:
        fn(*args)
    except OSError as e:
        assert e.errno == code, (fn, args, e)
    else:
        raise AssertionError((fn, args))

assert not os.path.exists('/root/.kakuji-history')
original = set(os.listdir('/root'))
assert os.access('/root', os.W_OK)
parent = os.stat('/root')
with open('/root/.kakuji-history', 'a+') as f:
    f.write('first\n')
    f.flush()
    assert os.readlink(f'/proc/self/fd/{f.fileno()}') == '/root/.kakuji-history'
    # A regular file and its parent can have different st_dev on OverlayFS.
    assert os.path.samestat(os.fstat(f.fileno()), os.stat('/root/.kakuji-history'))
    assert os.fstatvfs(f.fileno()).f_fsid == os.statvfs('/root').f_fsid == os.statvfs('/').f_fsid
    assert os.fstatvfs(f.fileno()).f_bavail > 0
    assert set(os.listdir('/root')) == original | {'.kakuji-history'}
    subprocess.run([sys.executable, '-S', '-c', '''
with open("/root/.kakuji-history", "a+") as f:
    f.seek(0)
    assert f.read() == "first\\n"
    f.write("second\\n")
'''], check=True)
    f.seek(0)
    assert f.read() == 'first\nsecond\n'

os.makedirs('/root/.cache-kakuji/a/b')
os.chdir('/root/.cache-kakuji/a/b')
assert os.getcwd() == '/root/.cache-kakuji/a/b'
assert os.stat('../../..').st_ino == parent.st_ino
os.symlink('../../../.kakuji-history', 'history')
assert open('history').read() == 'first\nsecond\n'
os.link('history', '/etc/kakuji-link', follow_symlinks=False)
assert os.readlink('/etc/kakuji-link') == '../../../.kakuji-history'
os.unlink('/etc/kakuji-link')
os.rename('/root/.cache-kakuji', '/kakuji-moved')
assert os.getcwd() == '/kakuji-moved/a/b'
assert 'kakuji-moved' in os.listdir('/')
assert 'passwd' in os.listdir('/etc')
# /tmp is part of the root mount. /dev/shm is a separate tmpfs.
os.rename('/root/.kakuji-history', '/tmp/kakuji-history')
assert not os.path.exists('/root/.kakuji-history')
fails(errno.EXDEV, os.rename, '/tmp/kakuji-history', '/dev/shm/kakuji-history')
assert not os.path.exists('/dev/shm/kakuji-history')
os.rename('/tmp/kakuji-history', '/root/.kakuji-history')
assert open('/root/.kakuji-history').read() == 'first\nsecond\n'
fails(errno.ENOENT, open, '/root/uncreated-dir/file', 'w')
fails(errno.ENOENT, open, '/proc/kakuji-file', 'w')
fails(errno.EACCES, open, '/sys/kakuji-file', 'w')
with open('/dev/kakuji-file', 'x') as f:
    f.write('guest')
assert open('/dev/kakuji-file').read() == 'guest'
os.chdir('/')
os.chmod('/root/.kakuji-history', 0o600)
os.setuid(65534)
with open('/tmp/kakuji-user', 'x') as f:
    f.write('user')
assert open('/tmp/kakuji-user').read() == 'user'
fails(errno.EACCES, open, '/dev/kakuji-denied', 'w')
fails(errno.EACCES, open, '/etc/kakuji-denied', 'w')
fails(errno.EACCES, open, '/root/.kakuji-history', 'r')
"#;
    let image = images::registry::python()?;
    for program in [
        script,
        r#"
import os
for path in ('/root/.kakuji-history', '/kakuji-moved', '/dev/kakuji-file', '/tmp/kakuji-user'):
    assert not os.path.lexists(path), path
"#,
    ] {
        let output = run(
            Path::new(&image),
            &["--", "python3", "-S", "-c", program],
            b"",
        )?;
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
    }
    Ok(())
}

#[test]
fn guest_bind_preserves_names_inodes_and_mount_boundaries() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os
libc = ctypes.CDLL(None, use_errno=True)
def bind(src, dst, flags=4096, error=0):
    rc = libc.mount(src, dst, None, flags, None)
    assert (rc, ctypes.get_errno() if rc else 0) == (-int(bool(error)), error), (src, dst, rc, ctypes.get_errno(), error)
def unmount(dst, flags=0, error=0):
    rc = libc.umount2(dst, flags)
    assert (rc, ctypes.get_errno() if rc else 0) == (-int(bool(error)), error), (dst, rc, ctypes.get_errno(), error)
def fails(code, fn, *args):
    try:
        fn(*args)
    except OSError as e:
        assert e.errno == code, (fn, args, e)
    else:
        raise AssertionError((fn, args))
def read(path):
    with open(path, 'rb') as f:
        return f.read()
def check_mount(source, target, parent=b'/'):
    # Compare the bind with its source and parent mounts. Device numbers,
    # mount IDs and mount options depend on the guest's boot sequence.
    mounts = {row[4]: row for row in map(bytes.split, read('/proc/self/mountinfo').splitlines())}
    root, entry = mounts[b'/'], mounts[target]
    assert entry[0] != root[0] and entry[1] == mounts[parent][0]
    assert entry[2] == root[2] and entry[3] == source, entry
    assert b'rw' in entry[5].split(b',')
    kind, device = root[root.index(b'-') + 1:][:2]
    assert entry[entry.index(b'-') + 1:][:2] == [kind, device]
    listed = [row for row in map(bytes.split, read('/proc/mounts').splitlines()) if row[1] == target]
    assert len(listed) == 1 and listed[0][0:3] == [device, target, kind], listed
    assert b'rw' in listed[0][3].split(b',')

os.chdir('/')
os.mkdir('/my-test')
with open('/my-test/hidden', 'wb') as f:
    f.write(b'hidden')
bind(b'/var', b'/my-test/')
assert os.path.samefile('/var', '/my-test')
assert os.path.samefile('/var/log', '/my-test/log')
assert not os.path.exists('/my-test/hidden')
check_mount(b'/var', b'/my-test')
with open('/my-test/file', 'wb') as f:
    f.write(b'written')
    assert os.readlink('/proc/self/fd/%d' % f.fileno()) == '/my-test/file'
    unmount(b'/my-test', error=errno.EBUSY)
assert read('/var/file') == b'written'
with open('/var/file', 'ab') as f:
    f.write(b' twice')
assert read('/my-test/file') == b'written twice'
os.chdir('/my-test/log')
assert os.getcwd() == '/my-test/log', os.getcwd()
unmount(b'/my-test', error=errno.EBUSY)
os.chdir('../..')
assert os.getcwd() == '/'
unmount(b'/my-test/log', error=errno.EINVAL)
unmount(b'/var', error=errno.EINVAL)
unmount(b'/my-test')
assert read('/my-test/hidden') == b'hidden'
assert not os.path.exists('/my-test/file')
assert read('/var/file') == b'written twice'
assert b' /my-test ' not in read('/proc/self/mountinfo')

os.makedirs('/tmp/source/sub')
os.makedirs('/target/point')
os.symlink('../sibling', '/tmp/source/link')
os.symlink('point', '/target/alias')
os.mkdir('/target/sibling')
os.chdir('/target')
bind(b'/tmp/source', b'alias')
assert os.path.samefile('point/link', 'sibling')
assert os.path.samefile('point/..', '.')
assert os.path.samefile('point/sub/../..', '.')
check_mount(b'/tmp/source', b'/target/point')
fails(errno.EBUSY, os.rmdir, 'point')
fails(errno.EBUSY, os.rename, 'point', 'elsewhere')
# Both the original directory and the mount's parent may be renamed.
os.rename('/tmp/source', '/tmp/elsewhere')
assert os.path.samefile('/tmp/elsewhere/sub', 'point/sub')
check_mount(b'/tmp/elsewhere', b'/target/point')
os.rename('/tmp/elsewhere', '/tmp/source')
os.rename('/target', '/elsewhere')
assert os.getcwd() == '/elsewhere' and os.path.samefile('/tmp/source', 'point')
check_mount(b'/tmp/source', b'/elsewhere/point')
os.rename('/elsewhere', '/target')
with open('point/sub/from', 'w') as f:
    f.write('ok')
fails(errno.EXDEV, os.link, 'point/sub/from', '/tmp/source/to')
fails(errno.EXDEV, os.rename, 'point/sub/from', '/tmp/source/to')
os.rename('point/sub/from', 'point/sub/to')
assert read('/tmp/source/sub/to') == b'ok'
fd = os.open('point/sub', os.O_RDONLY | os.O_DIRECTORY)
os.rename('point/sub', 'point/moved')
assert os.readlink('/proc/self/fd/%d' % fd) == '/target/point/moved'
assert os.stat('../..', dir_fd=fd).st_ino == os.stat('.').st_ino
os.fchdir(fd)
assert os.getcwd() == '/target/point/moved', os.getcwd()
os.chdir('/target')
unmount(b'alias', error=errno.EBUSY)
os.close(fd)
unmount(b'alias', 8, error=errno.EINVAL)
unmount(b'alias')
assert os.listdir('point') == []
# A non-recursive bind on a descendant only copies the original mount.
bind(b'/tmp/source', b'/tmp/source/moved')
assert os.path.samefile('/tmp/source', '/tmp/source/moved')
assert read('/tmp/source/moved/moved/to') == b'ok'
unmount(b'/tmp/source/moved')

# MS_REC copies nested mounts too. The two trees unmount independently.
bind(b'/var', b'/tmp/source/moved')
bind(b'/tmp/source', b'/target/point')
assert read('point/moved/to') == b'ok'
unmount(b'/target/point')
bind(b'/tmp/source', b'/target/point', 4096 | 16384)
assert os.path.samefile('point/moved/log', '/var/log')
check_mount(b'/var', b'/target/point/moved', b'/target/point')
unmount(b'/target/point', error=errno.EBUSY)
unmount(b'/target/point/moved')
assert read('point/moved/to') == b'ok'
assert os.path.samefile('/tmp/source/moved/log', '/var/log')
unmount(b'/target/point')
unmount(b'/tmp/source/moved')
bind(b'/tmp/source', b'/target/missing', error=errno.ENOENT)
bind(b'/tmp/source', b'/my-test/hidden', error=errno.ENOTDIR)
bind(b'/', b'/target/point')
assert os.path.samefile('/target/point', '/')
assert os.path.samefile('/target/point/etc/passwd', '/etc/passwd')
assert not os.path.exists('/target/point/proc/self')
unmount(b'/target/point')
os.mkdir(b'/tmp/space \t\n\\\xff')
bind(b'/var', b'/tmp/space \t\n\\\xff')
check_mount(b'/var', b'/tmp/space\\040\\011\\012\\134\xff')
unmount(b'/tmp/space \t\n\\\xff')
os.makedirs('/nested/middle/new')
bind(b'/nested/middle/new', b'/target/point')
os.mkdir('/target/point/more')
assert os.path.samefile('/target/point/more', '/nested/middle/new/more')
os.chmod('/nested/middle/new', 0o700)
os.setuid(65534)
fails(errno.EACCES, os.stat, '/target/point/more')
bind(b'/var', b'/my-test', error=errno.EPERM)
unmount(b'/target/point', error=errno.EPERM)
print('ok')
"#;
    let output = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"ok\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
fn syncfs_checks_descriptors_on_guest_filesystems() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os
libc = ctypes.CDLL(None, use_errno=True)
def sync(fd, expected=0):
    result = libc.syncfs(fd)
    assert result == (0 if not expected else -1)
    if expected:
        assert ctypes.get_errno() == expected
sync(-1, errno.EBADF)
fd = os.open('/tmp', os.O_PATH)
sync(fd, errno.EBADF)
os.close(fd)
for directory in ('/', '/tmp', '/dev/shm'):
    fd = os.open(directory, os.O_DIRECTORY)
    sync(fd)
    os.close(fd)
    sync(fd, errno.EBADF)
with open('/tmp/data', 'wb') as output:
    output.write(b'persist for this guest')
    output.flush()
    sync(output.fileno())
os.sync()
assert open('/tmp/data', 'rb').read() == b'persist for this guest'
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
fn copying_an_image_file_to_its_hard_link_preserves_the_contents() -> anyhow::Result<()> {
    let script = r#"
import os, shutil, sys
kind = sys.argv[1]
if kind == 'ext4':
    assert any(name.startswith('vd') for name in os.listdir('/sys/fs/ext4'))
else:
    assert any(os.path.isdir(f'/sys/fs/btrfs/{name}/devices') for name in os.listdir('/sys/fs/btrfs'))
source = shutil.__file__
alias = '/tmp/image-alias'
with open(source, 'rb') as f:
    original = f.read()
assert original
os.link(source, alias)
try:
    shutil.copyfile(source, alias)
except shutil.SameFileError:
    pass
else:
    raise AssertionError('copy to a hard link was not rejected')
assert os.path.samefile(source, alias)
os.setxattr(alias, 'user.test', b'value')
assert os.getxattr(source, 'user.test') == b'value'
if kind == 'btrfs':
    # Both files now live on the writable layer. A reflink must be independent.
    import fcntl
    with open(alias, 'rb') as src, open('/tmp/clone', 'x+b') as dst:
        fcntl.ioctl(dst, 0x40049409, src.fileno()) # FICLONE
        assert dst.read() == original
        dst.seek(0)
        dst.write(b'changed')
for name in (source, alias):
    with open(name, 'rb') as f:
        assert f.read() == original
"#;
    let image = images::registry::python()?;
    for fs in ["ext4", "btrfs"] {
        let output = runner()
            .args(["--disk-fs", fs])
            .arg(&image)
            .args(["--", "python3", "-S", "-c", script, fs])
            .output()?;
        assert!(output.status.success(), "{fs} {output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
    }
    Ok(())
}

#[test]
fn image_changes_follow_the_inode_and_disappear_with_the_guest() -> anyhow::Result<()> {
    let script = r#"
import os, stat
os.rename('/var/log', '/var/log/')
assert os.path.isdir('/var/log')
path = '/etc/passwd'
assert os.access(path, os.W_OK)
original = os.stat(path)
assert original.st_size > 8
with open(path, 'rb', buffering=0) as opened:
    data = opened.read()
    assert data.startswith(b'root:')
    os.link(path, '/alias')
    with open('/alias', 'r+b') as writer:
        assert os.pwrite(writer.fileno(), b'abc', 5) == 3
    data = data[:5] + b'abc' + data[8:]
    fd = opened.fileno()
    assert os.pread(fd, len(data), 0) == data
    assert os.stat('/alias').st_ino == original.st_ino
    os.chown(path, 123, 456)
    os.chmod(path, 0o640)
    info = os.fstat(fd)
    assert (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (123, 456, 0o640)
    with open('/etc/replacement', 'wb') as f:
        f.write(b'new')
    os.replace('/etc/replacement', path)
    assert open(path, 'rb').read() == b'new'
    assert os.readlink('/proc/self/fd/%d' % fd) == path + ' (deleted)'
    os.unlink('/alias')
    assert os.fstat(fd).st_nlink == original.st_nlink - 1
    assert os.pread(fd, len(data), 0) == data
    os.unlink(path)
    assert 'passwd' not in os.listdir('/etc') and not os.path.exists(path)
    with open(path, 'xb') as f:
        f.write(b'recreated')
    assert open(path, 'rb').read() == b'recreated'
os.chown('/root', 123, 456)
os.chmod('/root', 0o710)
os.chdir('/root')
names = sorted(os.listdir('.'))
os.rename('/root', '/moved')
assert os.getcwd() == '/moved'
assert sorted(os.listdir('.')) == names
info = os.stat('.')
assert (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (123, 456, 0o710)
assert not os.path.exists('/root')
os.mkdir('/root')
assert not os.listdir('/root')
"#;
    let image = images::registry::python()?;
    for program in [
        script,
        "import os; assert open('/etc/passwd', 'rb').read().startswith(b'root:') and not os.path.exists('/moved')",
    ] {
        let output = run(
            Path::new(&image),
            &["--", "python3", "-S", "-c", program],
            b"",
        )?;
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
    }
    Ok(())
}

#[test]
fn image_pages_preserve_unwritten_bytes_and_zero_discarded_data() -> anyhow::Result<()> {
    let script = r#"
import mmap, os
path = os.__file__
with open(path, 'r+b') as f:
    before = f.read()
    assert len(before) > 12288
    fd = f.fileno()
    assert os.pwrite(fd, b'overlap', 4094) == 7
    expected = before[:4094] + b'overlap' + before[4101:]
    assert open(path, 'rb').read() == expected
    with mmap.mmap(fd, 8192) as pages:
        assert pages[:] == expected[:8192]
        pages[45:49] = b'maps'
        assert os.pread(fd, 4, 45) == b'maps'
        assert os.pwrite(fd, b'edit', 65) == 4
        assert pages[65:69] == b'edit'
    os.truncate(path, 8193)
    os.ftruncate(fd, 14500)
    assert os.pread(fd, 14500, 8192) == before[8192:8193] + bytes(14500 - 8193)
    os.ftruncate(fd, 0)
    os.ftruncate(fd, 4096)
    assert open(path, 'rb').read() == bytes(4096)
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
fn faccessat_override_is_temporary_and_respects_effective_ids() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os, sys
libc = ctypes.CDLL(None, use_errno=True)
def access(number, path, mode=os.R_OK, flags=0, fd=-100, error=0):
    result = libc.syscall(number, fd, path, mode, flags)
    actual = ctypes.get_errno() if result else 0
    assert actual == error, (number, path, flags, fd, actual, error)

# AArch64 faccessat and faccessat2 share Linux's access checks.
path = b'/tmp/private'
fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
os.seteuid(123)
for _ in range(100):
    access(48, path)
    access(48, b'/tmp/missing', error=errno.ENOENT)
access(48, None, error=errno.EFAULT)
access(439, path)
access(439, path, flags=512, error=errno.EACCES)  # AT_EACCESS
access(439, path, flags=0x8000, error=errno.EINVAL)
access(439, path, mode=8, error=errno.EINVAL)
access(439, b'', flags=4096, fd=fd)  # AT_EMPTY_PATH
assert os.getresuid() == (0, 123, 0)
try:
    os.open(path, os.O_RDONLY)
except PermissionError:
    pass
else:
    raise AssertionError('open retained the real IDs')
pid = os.fork()
if pid == 0:
    os.execv(sys.executable, [sys.executable, '-S', '-c', 'import os; assert os.geteuid() == 123'])
assert os.waitpid(pid, 0) == (pid, 0)
os.seteuid(0)
os.close(fd)
os.symlink('missing', '/tmp/dangling')
access(439, b'/tmp/dangling', mode=0, flags=256)  # AT_SYMLINK_NOFOLLOW
access(439, b'/tmp/dangling', mode=0, error=errno.ENOENT)

os.chmod(path, 0o040)
os.setgroups([])
os.setegid(123)
os.setresuid(124, 124, 0)
access(48, path)
access(439, path, flags=512, error=errno.EACCES)
assert os.getresgid() == (0, 123, 0)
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
fn statx_matches_guest_metadata_for_paths_and_open_files() -> anyhow::Result<()> {
    let script = r#"
import ctypes, errno, os, struct, tempfile
libc = ctypes.CDLL(None, use_errno=True)
basic, empty, nofollow = 0x7ff, 0x1000, 0x100

def statx(fd, name, flags=0, mask=basic, error=0, bad_buffer=False):
    buf = ctypes.create_string_buffer(b'\xa5' * 264, 264)
    rc = libc.syscall(291, fd, name, flags, ctypes.c_uint(mask), None if bad_buffer else buf)
    assert (rc, ctypes.get_errno() if rc else 0) == (-bool(error), error), (name, rc, ctypes.get_errno())
    if error:
        return
    assert buf.raw[256:] == b'\xa5' * 8
    return buf.raw[:256]

def check(data, normal):
    mask, block = struct.unpack_from('<II', data)
    assert mask & basic == basic and block == normal.st_blksize
    assert struct.unpack_from('<IIIH', data, 16) == (normal.st_nlink, normal.st_uid, normal.st_gid, normal.st_mode)
    assert struct.unpack_from('<QQQ', data, 32) == (normal.st_ino, normal.st_size, normal.st_blocks)
    assert struct.unpack_from('<II', data, 128) == (os.major(normal.st_rdev), os.minor(normal.st_rdev))
    assert struct.unpack_from('<II', data, 136) == (os.major(normal.st_dev), os.minor(normal.st_dev))
    for start, expected in ((64, normal.st_atime_ns), (96, normal.st_ctime_ns), (112, normal.st_mtime_ns)):
        assert struct.unpack_from('<qI', data, start) == divmod(expected, 10**9)

with tempfile.TemporaryDirectory() as d:
    directory = os.open(d, os.O_PATH | os.O_DIRECTORY)
    fd = os.open('f', os.O_CREAT | os.O_RDWR, 0o640, dir_fd=directory)
    os.write(fd, b'statx')
    os.symlink('f', 'link', dir_fd=directory)
    check(statx(directory, b'f', mask=0xfff), os.fstat(fd))
    check(statx(directory, b'link'), os.fstat(fd))
    check(statx(directory, b'link', nofollow), os.lstat('link', dir_fd=directory))
    check(statx(directory, b'', empty), os.fstat(directory))
    check(statx(-100, b'.'), os.stat('.'))
    check(statx(-100, b'/dev/null'), os.stat('/dev/null'))
    os.unlink('f', dir_fd=directory)
    statx(directory, b'f', error=errno.ENOENT)
    check(statx(fd, b'', empty), os.fstat(fd))
    check(statx(fd, None, empty), os.fstat(fd))
    statx(fd, b'', error=errno.ENOENT)
    statx(fd, b'', empty | 0x6000, error=errno.EINVAL)
    statx(fd, b'', empty, mask=0x80000000, error=errno.EINVAL)
    statx(-100, b'.', bad_buffer=True, error=errno.EFAULT)
    os.close(fd)
    statx(fd, b'', empty, error=errno.EBADF)
    os.close(directory)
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
fn successful_changes_drop_only_applicable_setid_bits() -> anyhow::Result<()> {
    let script = r#"
import errno, os, stat
os.setgid(1000)
os.setuid(1000)
name = '/tmp/regular'
fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
def mode():
    return stat.S_IMODE(os.fstat(fd).st_mode)
for before, after in [(0o4600, 0o600), (0o2600, 0o2600), (0o6610, 0o610), (0o6600, 0o2600)]:
    for change in (
        lambda: os.ftruncate(fd, 1),
        lambda: os.truncate(name, 0),
        lambda: os.pwrite(fd, b'x', 0),
        lambda: os.close(os.open(name, os.O_WRONLY | os.O_TRUNC)),
        lambda: os.fchown(fd, 1000, 1000),
        lambda: os.fchown(fd, -1, -1),
    ):
        os.fchmod(fd, before)
        assert mode() == before
        change()
        assert mode() == after, (oct(before), oct(mode()), change.__code__.co_firstlineno)
os.fchmod(fd, 0o4600)
assert os.write(fd, b'') == 0
try:
    os.fchown(fd, 2000, -1)
except PermissionError as exc:
    assert exc.errno == errno.EPERM
else:
    raise AssertionError('unexpected owner change')
assert mode() == 0o4600
os.close(fd)
os.unlink(name)
print('setid-ok')
"#;
    let output = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"setid-ok\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
fn executable_excludes_writers_until_the_last_reference_closes() -> anyhow::Result<()> {
    let script = r#"
import errno, os, subprocess, sys

def busy(fn, *args):
    try:
        fn(*args)
    except OSError as e:
        assert e.errno == errno.ETXTBSY, (e, args)
    else:
        raise AssertionError(args)

os.chdir('/tmp')
subprocess.run(['cp', '/bin/cat', 'tool'], check=True)
os.link('tool', 'alias')
subprocess.run(['cp', '/bin/cat', 'replacement'], check=True)
reader = os.open('alias', os.O_RDONLY)
with subprocess.Popen(['./tool'], stdout=subprocess.PIPE, stdin=subprocess.PIPE) as p:
    p.stdin.write(b'running\n')
    p.stdin.flush()
    assert p.stdout.readline() == b'running\n'
    busy(os.open, 'tool', os.O_WRONLY)
    busy(os.open, 'alias', os.O_RDWR)
    busy(os.open, 'alias', os.O_RDONLY | os.O_TRUNC)
    busy(os.open, f'/proc/self/fd/{reader}', os.O_WRONLY)
    busy(os.truncate, 'alias', 0)
    os.replace('replacement', 'tool')
    os.close(os.open('tool', os.O_WRONLY))
    busy(os.open, 'alias', os.O_WRONLY)
    p.stdin.close()
assert p.returncode == 0
os.close(reader)
writer = os.open('alias', os.O_WRONLY)
duplicate = os.dup(writer)
os.close(writer)
busy(subprocess.run, ['./alias', '/dev/null'])
os.close(duplicate)
subprocess.run(['./alias', '/dev/null'], check=True)
print('ok')
"#;
    let output = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"ok\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
fn proc_exe_retains_the_executed_file_across_rename_unlink_and_exec() -> anyhow::Result<()> {
    let script = r#"
import errno, os, sys
link = '/proc/self/exe'
path = '/tmp/interpreter'
if len(sys.argv) == 1:
    import subprocess
    subprocess.run(['cp', sys.executable, path], check=True)
    os.execv(path, [path, '-S', '-c', sys.orig_argv[3], 'rename'])
if sys.argv[1] == 'rename':
    inode = os.stat(path).st_ino
    assert os.readlink(link) == path
    os.rename(path, path + '.old')
    with open(path, 'wb') as f:
        f.write(b'new')
    assert os.readlink(link) == path + '.old'
    assert os.stat(link).st_ino == inode != os.stat(path).st_ino
    os.unlink(path + '.old')
    os.execv(link, [path, '-S', '-c', sys.orig_argv[3], 'deleted', str(inode)])
assert os.readlink(link) == path + '.old (deleted)', os.readlink(link)
with open(link, 'rb') as f:
    assert os.fstat(f.fileno()).st_ino == int(sys.argv[2])
    assert f.read(4) == b'\x7fELF'
try:
    os.open(link, os.O_WRONLY)
except OSError as e:
    assert e.errno == errno.ETXTBSY
else:
    raise AssertionError('writable executable')
print('ok')
"#;
    let output = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"ok\n");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
fn relative_lookup_starts_at_the_held_directory_after_chmod_or_unlink() -> anyhow::Result<()> {
    let script = r#"
import errno, os, tempfile

def fails(code, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except OSError as e:
        assert e.errno == code, (fn, args, e)
    else:
        raise AssertionError((fn, args))

if os.getuid() == 0:
    os.setuid(1000)
with tempfile.TemporaryDirectory(dir='/tmp') as top:
    sub = top + '/sub'
    os.mkdir(sub)
    parent = os.open(top, os.O_RDONLY | os.O_DIRECTORY)
    fd = os.open(sub, os.O_RDONLY | os.O_DIRECTORY)
    os.fchdir(fd)
    with open('data', 'wb') as f:
        f.write(b'ok')
    os.symlink('data', 'relative')
    os.symlink(sub + '/data', 'absolute')
    os.fchmod(parent, 0o600)
    for name in ('data', './data', 'relative'):
        child = os.open(name, os.O_RDONLY, dir_fd=fd)
        assert os.read(child, 2) == b'ok'
        assert os.path.samestat(os.stat(name), os.fstat(child))
        os.close(child)
    fails(errno.EACCES, os.stat, 'absolute')
    fails(errno.EACCES, os.stat, '../sub/data')
    fails(errno.EACCES, os.stat, sub + '/data', dir_fd=fd)
    os.mkdir('child', dir_fd=fd)
    os.rename('child', 'renamed', src_dir_fd=fd, dst_dir_fd=fd)
    os.rmdir('renamed', dir_fd=fd)
    os.fchmod(fd, 0o600)
    fails(errno.EACCES, os.stat, 'data')
    fails(errno.EACCES, os.open, 'data', os.O_RDONLY, dir_fd=fd)
    os.fchmod(fd, 0o700)
    os.fchmod(parent, 0o700)
    for name in ('data', 'relative', 'absolute'):
        os.unlink(name)
    os.rmdir(sub)
    os.mkdir(sub)
    with open(sub + '/new', 'wb') as f:
        f.write(b'other')
    fails(errno.ENOENT, os.getcwd)
    assert os.path.samestat(os.stat('.'), os.fstat(fd))
    assert not os.path.samestat(os.stat(sub), os.fstat(fd))
    assert os.listdir('.') == []
    fails(errno.ENOENT, os.open, 'new', os.O_RDONLY)
    fails(errno.ENOENT, os.open, 'other', os.O_CREAT | os.O_RDWR, dir_fd=fd)
    assert not os.path.exists(sub + '/other')
    os.chdir('..')
    assert os.path.samestat(os.stat('.'), os.fstat(parent))
    os.close(fd)
    os.close(parent)
    os.chdir('/')
"#;
    let output = run(
        &images::registry::python()?,
        &["--", "python3", "-S", "-c", script],
        b"",
    )?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    Ok(())
}

#[test]
fn persistent_disk_only_uses_kakuji_dns_while_networking_is_enabled() -> anyhow::Result<()> {
    let image = images::registry::python()?;
    let directory = tempfile::tempdir()?;
    for fs in ["ext4", "btrfs"] {
        let disk = directory.path().join(fs);
        let run = |network: bool, script: &str| -> anyhow::Result<()> {
            let mut cmd = runner();
            cmd.args(["--disk", "256M", "--disk-fs", fs, "--disk-file"])
                .arg(&disk);
            if network {
                cmd.args(["--allow-net", "127.0.0.1:443"]);
            }
            let out = cmd.arg(&image).args(["sh", "-ec", script]).output()?;
            assert!(out.status.success(), "{fs} {script}: {out:?}");
            Ok(())
        };
        let check = r#"test "$(cat /etc/resolv.conf)" = 'nameserver 198.18.0.1'"#;
        run(
            false,
            "rm -f /etc/resolv.conf; echo project > /etc/resolv.conf",
        )?;
        run(true, check)?;
        run(
            false,
            r#"
            test "$(cat /etc/resolv.conf)" = project
            echo linked > /etc/real
            ln -sf real /etc/resolv.conf
        "#,
        )?;
        run(true, check)?;
        run(
            false,
            r#"
            test "$(readlink /etc/resolv.conf)" = real
            test "$(cat /etc/resolv.conf)" = linked
            rm /etc/resolv.conf
        "#,
        )?;
        run(true, check)?;
        run(
            false,
            "test ! -e /etc/resolv.conf && test ! -L /etc/resolv.conf",
        )?;
    }
    Ok(())
}
