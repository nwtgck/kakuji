use crate::kernel::initramfs::{Filesystem, Rootfs};

// The two proc formats use the same device IDs as stat(2) and the same
// read-only flag as statfs(2). All names are guest paths, including those
// of shares explicitly provided to the launcher.
pub(super) fn table(rootfs: &Rootfs, detail: bool) -> Vec<u8> {
    let mut table = Vec::new();
    let mut entry = |id: u64, parent: Filesystem, fs: Filesystem, root: &[u8], path: &[u8]| {
        let (source, kind) = names(fs);
        let options = if fs.read_only() { "ro" } else { "rw" };
        if detail {
            table.extend(format!("{id} {} 0:{} ", parent as u32, fs as u32).bytes());
            name(&mut table, root);
            table.push(b' ');
            name(&mut table, path);
            table.extend(format!(" {options} - {kind} {source} {options}\n").bytes());
        } else {
            table.extend(source.bytes());
            table.push(b' ');
            name(&mut table, path);
            table.extend(format!(" {kind} {options} 0 0\n").bytes());
        }
    };
    for (fs, path) in [
        (Filesystem::Image, b"".as_slice()),
        (Filesystem::Temporary, b"tmp"),
        (Filesystem::Shared, b"dev/shm"),
        (Filesystem::Proc, b"proc"),
        (Filesystem::DevPts, b"dev/pts"),
    ] {
        entry(fs as u64, Filesystem::Image, fs, b"", path);
    }
    for host in &rootfs.mounts {
        let fs = if host.writable {
            Filesystem::Host
        } else {
            Filesystem::HostReadOnly
        };
        let parent = if host.target.starts_with(b"tmp/") {
            Filesystem::Temporary
        } else {
            Filesystem::Image
        };
        entry(host.mount_id(), parent, fs, b"", &host.target);
    }
    for mount in rootfs.binds.borrow().entries() {
        let prefix = match mount.filesystem {
            Filesystem::Temporary => b"tmp".as_slice(),
            Filesystem::Shared => b"dev/shm",
            _ => b"",
        };
        let root = mount.source.strip_prefix(prefix).unwrap_or(&mount.source);
        let root = root.strip_prefix(b"/").unwrap_or(root);
        entry(
            mount.id,
            mount.parent,
            mount.filesystem,
            root,
            &mount.target,
        );
    }
    table
}

// Preserve non-UTF-8 names. Fields use Linux's octal whitespace escaping.
fn name(table: &mut Vec<u8>, path: &[u8]) {
    table.push(b'/');
    for &byte in path {
        match byte {
            b' ' | b'\t' | b'\n' | b'\\' => table.extend(format!("\\{byte:03o}").bytes()),
            _ => table.push(byte),
        }
    }
}

#[test]
fn proc_mount_name_is_one_byte_preserving_field() {
    let mut table = Vec::new();
    name(&mut table, b"a b\tc\nd\\e/\xff");
    assert_eq!(table, b"/a\\040b\\011c\\012d\\134e/\xff");
}

fn names(fs: Filesystem) -> (&'static str, &'static str) {
    match fs {
        Filesystem::Image => ("rootfs", "ramfs"),
        Filesystem::Temporary => ("tmpfs", "tmpfs"),
        Filesystem::Shared => ("shm", "tmpfs"),
        Filesystem::Proc => ("proc", "proc"),
        Filesystem::DevPts => ("devpts", "devpts"),
        Filesystem::Host | Filesystem::HostReadOnly => ("kakuji", "kakuji"),
        Filesystem::Pipe => ("pipe", "pipefs"),
        Filesystem::Socket => ("socket", "sockfs"),
        Filesystem::Anonymous => ("anon_inode", "anon_inodefs"),
    }
}

// All registered guest filesystems are independent of a block device.
// Temporary and Shared both use tmpfs. Both host mount modes use kakuji.
pub(super) fn filesystems() -> String {
    let mut entries = String::new();
    for fs in [
        Filesystem::Image,
        Filesystem::Temporary,
        Filesystem::Proc,
        Filesystem::DevPts,
        Filesystem::Pipe,
        Filesystem::Socket,
        Filesystem::Anonymous,
        Filesystem::Host,
    ] {
        entries.push_str("nodev\t");
        entries.push_str(names(fs).1);
        entries.push('\n');
    }
    entries
}
