//! PID 1 mounts a raw root directly or a read-only image with an OverlayFS upper.
use super::device;
use rustix::fs::{AtFlags, Mode, OFlags, mkdirat, openat, statat, unlinkat};
use rustix::io::Errno;
use rustix::mount::{MountFlags as Flags, UnmountFlags, mount, unmount};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;

// no_prefetch_block_bitmaps controls lazy init. Limit allocator prefetch
// until OverlayFS creates its own directories too. This hint is optional.
// Keep the attribute open to restore Linux's value before launching the app.
fn limit_ext4_prefetch(disk: &str) -> Option<(File, String)> {
    let mut setting = OpenOptions::new()
        .read(true)
        .write(true)
        .open(format!("/sys/fs/ext4/{disk}/mb_prefetch"))
        .ok()?;
    let mut original = String::new();
    setting.read_to_string(&mut original).ok()?;
    if original.trim().parse::<u32>().ok()? <= 1 {
        return None;
    }
    setting.write_all_at(b"1", 0).ok()?;
    Some((setting, original))
}

fn mount_lower() -> io::Result<&'static str> {
    // Probe order is not part of the virtio ABI. Ask Linux which disk
    // holds the read-only image and whether the other supports discard.
    for name in ["/dev/vda", "/dev/vdb"] {
        device(name, true, false)?;
    }
    let (image, scratch) = match fs::read_to_string("/sys/block/vda/ro")?.trim() {
        "1" => ("vda", "vdb"),
        "0" => ("vdb", "vda"),
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    mount_image(image)?;
    Ok(scratch)
}

fn mount_image(image: &str) -> io::Result<()> {
    let lower = fs::read_to_string("/lower-fs")?;
    // A read-only mount can still attempt recovery. Never replay a journal
    // or log into the source, even before OverlayFS has been mounted.
    let options = match lower.as_str() {
        "erofs" => None,
        "ext4" => Some(c"noload"),
        "btrfs" => Some(c"rescue=nologreplay"),
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    mount(
        format!("/dev/{image}"),
        "/lower",
        lower.as_str(),
        Flags::RDONLY,
        options,
    )?;
    Ok(())
}

fn mount_tmpfs() -> io::Result<()> {
    // The only block device is the read-only lower. Let Linux apply its
    // normal tmpfs limit unless the caller requested a different ceiling.
    device("/dev/vda", true, false)?;
    mount_image("vda")?;
    let options = if Path::new("/tmpfs-size").try_exists()? {
        let mut bytes = [0; 8];
        File::open("/tmpfs-size")?.read_exact(&mut bytes)?;
        let size = u64::from_le_bytes(bytes);
        Some(std::ffi::CString::new(format!("size={size}"))?)
    } else {
        None
    };
    mount(
        "tmpfs",
        "/changes",
        "tmpfs",
        Flags::empty(),
        options.as_deref(),
    )?;
    mount_overlay(false)
}

pub(super) fn run(start: impl FnOnce(bool) -> io::Result<u8>) -> io::Result<u8> {
    mount("sysfs", "/sys", "sysfs", Flags::empty(), None)?;
    let filesystem = fs::read_to_string("/disk-fs")?;
    if filesystem == "tmpfs" {
        mount_tmpfs()?;
        unmount("/sys", UnmountFlags::empty())?;
        return start(false);
    }
    let direct = Path::new("/in-place").try_exists()?;
    let scratch = if direct {
        device("/dev/vda", true, false)?;
        "vda"
    } else {
        mount_lower()?
    };
    let discard = fs::read_to_string(format!("/sys/block/{scratch}/queue/discard_max_bytes"))?;
    let options = match (filesystem.as_str(), discard.trim() != "0") {
        // The empty disk can have thousands of unused groups. Let Linux
        // load their allocation bitmaps on demand, even on an idle guest.
        ("ext4", true) => c"discard,no_prefetch_block_bitmaps",
        ("ext4", false) => c"no_prefetch_block_bitmaps",
        ("btrfs", true) => c"discard=sync",
        ("btrfs", false) => c"nodiscard",
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    mount(
        format!("/dev/{scratch}"),
        "/changes",
        filesystem.as_str(),
        Flags::empty(),
        options,
    )?;
    // Reserve stdout before starting the RUN command, so application logs
    // and optional outputs cannot be mixed into the layer stream.
    let layer = if Path::new("/build-layer").try_exists()? {
        Some(device("/dev/vport0p1", false, true)?)
    } else {
        None
    };
    let changes = if direct || Path::new("/persistent").try_exists()? {
        // Retain the device identity in the initramfs. A guest can rename
        // or replace entries in devtmpfs before the final unmount.
        let dev = fs::metadata(format!("/dev/{scratch}"))?.rdev();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            "/saved-device",
            rustix::fs::FileType::BlockDevice,
            Mode::from_raw_mode(0o600),
            dev,
        )?;
        Some(File::open("/changes")?)
    } else {
        None
    };
    let prefetch = if filesystem == "ext4" {
        limit_ext4_prefetch(scratch)
    } else {
        None
    };
    let mut points = MountPoints::default();
    let mounted = if direct {
        // Keep the original mount for syncfs and a regular unmount once
        // the launcher's root and any nested guest mounts are gone.
        rustix::mount::mount_bind("/changes", "/merged").map_err(io::Error::from)
    } else {
        mount_overlay(layer.is_some())
    };
    if let Some((setting, original)) = prefetch {
        setting.write_all_at(original.as_bytes(), 0)?;
    }
    let mut merged = None;
    let result = mounted.and_then(|()| {
        if changes.is_some() || layer.is_some() {
            // The launcher moves this mount to the root of its filesystem.
            // Hold the mount itself so cleanup does not depend on its path.
            let root = merged.insert(File::open("/merged")?);
            if changes.is_some() {
                points.prepare(root, direct)?;
            }
        }
        unmount("/sys", UnmountFlags::empty())?;
        start(layer.is_some())
    });
    if let Some(merged) = merged {
        stop_writers(merged)?;
    }
    let cleaned = points.remove();
    if let Some(changes) = changes {
        finish(changes).map_err(|e| io::Error::other(format!("Saving guest changes: {e}")))?;
    }
    cleaned?;
    if let Some(output) = layer
        && matches!(result, Ok(0))
    {
        super::layer::write(output)
            .map_err(|e| io::Error::other(format!("Writing build layer: {e}")))?;
    }
    result
}

// Keep handles to the parent and the mount point. The launcher moves
// the root mount, and the guest may replace a path during its lifetime.
#[derive(Default)]
struct MountPoints(Vec<(File, &'static str, File)>);

impl MountPoints {
    fn directory(&mut self, parent: &File, name: &'static str) -> io::Result<File> {
        let created = match mkdirat(parent, name, Mode::from_raw_mode(0o755)) {
            Ok(()) => true,
            Err(Errno::EXIST) => false,
            Err(e) => return Err(e.into()),
        };
        let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::RDONLY;
        let dir = File::from(openat(parent, name, flags, Mode::empty())?);
        if created {
            self.0.push((parent.try_clone()?, name, dir.try_clone()?));
        }
        Ok(dir)
    }

    fn prepare(&mut self, root: &File, direct: bool) -> io::Result<()> {
        if direct {
            for name in ["dev", "proc", "sys"] {
                self.directory(root, name)?;
            }
        }
        if Path::new("/resolver").try_exists()? {
            let etc = self.directory(root, "etc")?;
            let flags = OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::WRONLY;
            match openat(&etc, "resolv.conf", flags, Mode::from_raw_mode(0o644)) {
                Ok(file) => self.0.push((etc, "resolv.conf", file.into())),
                Err(Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    fn remove(self) -> io::Result<()> {
        for (parent, name, file) in self.0.into_iter().rev() {
            let held = file.metadata()?;
            let current = match statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(meta) => meta,
                Err(Errno::NOENT) => continue,
                Err(e) => return Err(e.into()),
            };
            if (current.st_dev, current.st_ino) != (held.dev(), held.ino()) {
                continue;
            }
            if held.is_dir() {
                match unlinkat(&parent, name, AtFlags::REMOVEDIR) {
                    Ok(()) | Err(Errno::NOTEMPTY) => {}
                    Err(e) => return Err(e.into()),
                }
            } else if held.len() == 0 {
                unlinkat(&parent, name, AtFlags::empty())?;
            }
        }
        Ok(())
    }
}

fn mount_overlay(build: bool) -> io::Result<()> {
    const UPPER: &str = "/changes/upper";
    for path in [UPPER, "/changes/work"] {
        match fs::create_dir(path) {
            // OverlayFS takes root attributes from the upper directory.
            // Inherit them on a new upper only. An existing one may
            // contain changes the guest made to / on a previous run.
            Ok(()) if path == UPPER => {
                let lower = fs::metadata("/lower")?;
                if (lower.uid(), lower.gid()) != (0, 0) {
                    std::os::unix::fs::chown(UPPER, Some(lower.uid()), Some(lower.gid()))?;
                }
                fs::set_permissions(UPPER, lower.permissions())?;
                File::open(UPPER)?.set_modified(lower.modified()?)?;
            }
            Ok(()) => {}
            Err(e)
                if e.kind() == io::ErrorKind::AlreadyExists
                    && fs::symlink_metadata(path)?.is_dir() => {}
            Err(e) => return Err(e),
        }
    }
    // A Docker layer must stand alone. Keep all changed data in the
    // upper tree and let Linux return EXDEV for lower directory renames.
    // The index can leave hard links accessible only via the work dir.
    let options = if build {
        c"lowerdir=/lower,upperdir=/changes/upper,workdir=/changes/work,index=off,redirect_dir=nofollow,metacopy=off"
    } else {
        // Preserve hard links on copy-up and let Linux rename image
        // directories without copying entire trees.
        c"lowerdir=/lower,upperdir=/changes/upper,workdir=/changes/work,index=on,redirect_dir=on"
    };
    mount("overlay", "/merged", "overlay", Flags::empty(), options)?;
    Ok(())
}

// Only guest PID 1 calls this, after the launcher (including any control
// session) has exited. Reap background writers before syncing or exporting.
fn stop_writers(merged: File) -> io::Result<()> {
    use rustix::process::{Pid, Signal, WaitOptions, fchdir, kill_process_group, wait};
    use std::time::{Duration, Instant};
    let start = Instant::now();
    loop {
        match wait(WaitOptions::NOHANG) {
            Ok(None) => {
                // kill(-1, SIGKILL) excludes PID 1 and kernel threads.
                match kill_process_group(Pid::INIT, Signal::KILL) {
                    Ok(()) | Err(Errno::SRCH) => {}
                    Err(e) => return Err(e.into()),
                }
                if start.elapsed() > Duration::from_secs(1) {
                    return Err(io::Error::other("Guest writers are still active"));
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Ok(Some(_)) | Err(Errno::INTR) => continue,
            Err(Errno::CHILD) => break,
            Err(e) => return Err(e.into()),
        }
    }
    fchdir(&merged)?;
    unmount(".", UnmountFlags::DETACH)?;
    std::env::set_current_dir("/")
}

// A loop can keep an unlinked backing file open after every userspace
// process is gone. Ask the guest's loop driver to detach each bound loop
// before syncfs, so Linux can release that inode and write the final state.
fn detach_loops() -> io::Result<()> {
    mount("sysfs", "/sys", "sysfs", Flags::empty(), None)?;
    for entry in fs::read_dir("/sys/block")? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(index) = name.to_str().and_then(|s| s.strip_prefix("loop")) else {
            continue;
        };
        if !entry.path().join("loop").try_exists()? {
            continue;
        }
        match fs::write("/sys/class/misc/loop-control/detach", index) {
            Ok(()) => {}
            // An autoclearing device can disappear on its own.
            Err(e) if e.raw_os_error() == Some(Errno::NXIO.raw_os_error()) => {}
            Err(e) => return Err(io::Error::other(format!("Detaching loop{index}: {e}"))),
        }
    }
    Ok(())
}

// The status port stops the VM. Commit the filesystem before notifying it.
fn finish(changes: File) -> io::Result<()> {
    let detached = detach_loops();
    rustix::fs::syncfs(&changes)?;
    drop(changes);
    unmount("/changes", UnmountFlags::empty())?;
    detached?;
    // A successful umount only removes this mount. Another kernel owner,
    // e.g. a device-mapper volume above a loop, can still pin a detached
    // mount. Require Linux to release the block device before reporting
    // success. Allow deferred close work a short time to finish.
    let flags = OFlags::RDONLY | OFlags::EXCL | OFlags::CLOEXEC;
    for _ in 0..100 {
        match rustix::fs::open("/saved-device", flags, Mode::empty()) {
            Ok(_) => return Ok(()),
            Err(Errno::BUSY) => std::thread::sleep(std::time::Duration::from_millis(1)),
            Err(e) => return Err(e.into()),
        }
    }
    Err(io::Error::other("Guest disk is still in use after unmount"))
}
