use super::{images, runner};

// Only the guest shell sees the disk image, loop device and mount point.
const SCRIPT: &str = r#"
fs=$1
shift
dir=$(mktemp -d /tmp/filesystem.XXXXXX)
disk=$dir/disk.img
mnt=$dir/mnt
mkdir "$mnt"
case "$fs" in
    ext4)
        truncate -s 32M "$disk"
        mkfs.ext4 -q -F "$@" "$disk"
        ;;
    btrfs)
        truncate -s 128M "$disk"
        mkfs.btrfs -q -f "$@" "$disk"
        ;;
    exfat)
        # A preformatted volume lets us run the test with BusyBox alone.
        cp /exfat.img "$disk"
        ;;
esac

check_exfat_unloaded() {
    test ! -d /sys/module/exfat
    test "$(grep -c '^exfat ' /proc/modules)" = 0
    test "$(grep -cw exfat /proc/filesystems)" = 0
}

attach() {
    if test "$fs" = exfat; then
        check_exfat_unloaded
        insmod /exfat.ko
        grep -q '^exfat .* Live ' /proc/modules
        grep -qw exfat /proc/filesystems
    fi
    mount -t "$fs" -o loop "$disk" "$mnt"
    device=$(awk -v path="$mnt" -v fs="$fs" '$2 == path && $3 == fs {print $1}' /proc/self/mounts)
    case "$device" in
        /dev/loop[0-9]*) ;;
        *) echo "Missing $fs loop mount at $mnt" >&2; exit 1 ;;
    esac
    test -b "$device"
    backing=/sys/class/block/${device##*/}/loop/backing_file
    test -n "$(cat "$backing")"
    if test "$fs" = exfat; then
        if rmmod exfat; then
            echo "Unloaded exfat while mounted" >&2
            exit 1
        fi
        test "$(awk '$1 == "exfat" {print $3}' /proc/modules)" -gt 0
    fi
}

detach() {
    umount "$mnt"
    test ! -e "$mnt/marker"
    # Linux may finish releasing an autoclear loop device asynchronously.
    retries=20
    while test -e "$backing"; do
        if test "$retries" -eq 0; then
            echo "$device is still attached after umount" >&2
            exit 1
        fi
        retries=$((retries - 1))
        sleep 0.1
    done
    if test "$fs" = exfat; then
        rmmod exfat
        check_exfat_unloaded
    fi
}

attach
printf 'persisted\n' > "$mnt/marker"
if test "$fs" = btrfs; then
    btrfs subvolume create "$mnt/live"
    # Use data larger than an inline extent and require a real clone.
    dd if=/dev/zero of="$dir/expected" bs=4096 count=16 status=none
    printf 'original\n' >> "$dir/expected"
    cp "$dir/expected" "$mnt/live/original"
    cp --reflink=always "$mnt/live/original" "$mnt/clone"
    btrfs subvolume snapshot -r "$mnt/live" "$mnt/snapshot"
    printf 'changed\n' > "$mnt/live/original"
fi
detach

attach
test "$(cat "$mnt/marker")" = persisted
if test "$fs" = btrfs; then
    test "$(cat "$mnt/live/original")" = changed
    cmp "$dir/expected" "$mnt/clone"
    cmp "$dir/expected" "$mnt/snapshot/original"
    if (echo unexpected > "$mnt/snapshot/new") 2>/dev/null; then
        echo "Read-only snapshot accepted a write" >&2
        exit 1
    fi
    test ! -e "$mnt/snapshot/new"
    rm "$dir/expected"
fi
detach
rm "$disk"
rmdir "$mnt" "$dir"
echo "$fs remounted and released"
"#;

fn check_filesystem(fs: &str, mkfs_args: &[&str]) -> anyhow::Result<()> {
    let mut command = runner();
    if fs == "exfat" {
        let mut module = images::exfat_module()?.into_os_string();
        module.push("=/exfat.ko");
        command.arg("--mount").arg(module);
    }
    let output = command
        .args(["--memory", "1G"])
        .arg(images::custom::debian_tools()?)
        .args(["--", "sh", "-euc", SCRIPT, "filesystem", fs])
        .args(mkfs_args)
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert!(
        output
            .stdout
            .ends_with(format!("{fs} remounted and released\n").as_bytes()),
        "{output:?}"
    );
    Ok(())
}

#[test]
fn ext4_persists_files_across_loop_mounts() -> anyhow::Result<()> {
    check_filesystem("ext4", &[])
}

#[test]
fn exfat_module_cannot_unload_while_mounted_and_can_reload() -> anyhow::Result<()> {
    check_filesystem("exfat", &[])
}

#[test]
fn lvm_grows_a_mounted_ext4_filesystem_across_two_loop_devices() -> anyhow::Result<()> {
    let script = r#"
dir=$(mktemp -d /tmp/lvm.XXXXXX)
mkdir "$dir/mnt"
# Have LVM create the device nodes itself. The guest runs no udev daemon.
export LVM_SYSTEM_DIR="$dir"
echo 'activation { udev_rules=0 }' > "$dir/lvm.conf"
truncate -s 128M "$dir/a.img" "$dir/b.img"
first=$(losetup --find --show "$dir/a.img")
second=$(losetup --find --show "$dir/b.img")
vgcreate demo "$first"
lvcreate -n data -l 100%FREE demo
lv=/dev/demo/data
mkfs.ext4 -q "$lv"
mount "$lv" "$dir/mnt"
echo persisted > "$dir/mnt/marker"
before=$(stat -f -c %b "$dir/mnt")

# With all extents allocated, a failed extension must preserve the live volume.
if lvextend -L +4M "$lv"; then
    echo "Unexpected free extents" >&2
    exit 1
fi
test "$(cat "$dir/mnt/marker")" = persisted
vgextend demo "$second"
lvextend -l +100%FREE "$lv"
resize2fs "$lv"
after=$(stat -f -c %b "$dir/mnt")
test "$after" -gt "$before"
test "$(cat "$dir/mnt/marker")" = persisted
umount "$dir/mnt"

vgchange -an demo
test ! -b "$lv"
vgchange -ay demo
mount "$lv" "$dir/mnt"
test "$(stat -f -c %b "$dir/mnt")" = "$after"
test "$(cat "$dir/mnt/marker")" = persisted
umount "$dir/mnt"
vgchange -an demo
losetup -d "$first" "$second"
echo "LVM extended and remounted"
"#;
    let output = runner()
        .args(["--memory", "1G"])
        .arg(images::custom::debian_tools()?)
        .args(["--", "sh", "-euc", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert!(
        output.stdout.ends_with(b"LVM extended and remounted\n"),
        "{output:?}"
    );
    Ok(())
}

#[test]
fn btrfs_preserves_reflinks_and_read_only_snapshots_across_loop_mounts() -> anyhow::Result<()> {
    check_filesystem("btrfs", &[])
}

#[test]
fn btrfs_verifies_sha256_checksums_across_loop_mounts() -> anyhow::Result<()> {
    // Exercise the kernel's SHA-256 path when the guest CPU advertises SHA instructions.
    check_filesystem("btrfs", &["--csum", "sha256"])
}

#[test]
fn posix_acls_control_inheritance_and_access_across_filesystems() -> anyhow::Result<()> {
    let script = r#"
umask 077
dir=$(mktemp -d /acl.XXXXXX)
chmod 755 "$dir"
mnt=$dir/mnt
disk=$dir/disk.img
mkdir -m 755 "$mnt"

as_user() {
    setpriv --reuid="$1" --regid=12345 --clear-groups sh -euc "$2" acl "$sub"
}

for fs in overlay tmpfs ext4 btrfs; do
    echo "Checking $fs"
    case "$fs" in
        overlay) grep -q ' / overlay ' /proc/self/mounts ;;
        tmpfs) mount -t tmpfs tmpfs "$mnt" ;;
        ext4)
            truncate -s 32M "$disk"
            mkfs.ext4 -q -F "$disk"
            mount -t "$fs" -o loop "$disk" "$mnt"
            ;;
        btrfs)
            truncate -s 128M "$disk"
            mkfs.btrfs -q -f "$disk"
            mount -t "$fs" -o loop "$disk" "$mnt"
            ;;
    esac
    mkdir -m 755 "$mnt/shared"
    setfacl -m d:u::rwx,d:u:12345:rwx,d:g::---,d:m::rwx,d:o::--- "$mnt/shared"
    sub=$mnt/shared/sub
    mkdir "$sub"
    printf original > "$sub/file"
    case "$fs" in
        ext4|btrfs)
            umount "$mnt"
            mount -t "$fs" -o loop "$disk" "$mnt"
            ;;
    esac

    # The inherited ACL overrides umask but cannot grant execute on a new regular file.
    getfacl -cnp "$sub" | grep -qx 'default:user:12345:rwx'
    test "$(stat -c %a "$sub/file")" = 660
    as_user 12346 'test ! -r "$1/file"'
    setfacl -k "$sub"
    printf private > "$sub/private"
    as_user 12345 'test ! -r "$1/private"; test "$(cat "$1/file")" = original; printf changed > "$1/file"'
    test "$(cat "$sub/file")" = changed
    setfacl -b "$sub/file"
    as_user 12345 'test -x "$1"; test ! -r "$1/file"'

    rm -r "$mnt/shared"
    if test "$fs" != overlay; then umount "$mnt"; fi
    rm -f "$disk"
done
rmdir "$mnt" "$dir"
echo "ACLs checked"
"#;
    let output = runner()
        .args(["--memory", "1G"])
        .arg(images::custom::debian_tools()?)
        .args(["--", "sh", "-euc", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stdout.ends_with(b"ACLs checked\n"), "{output:?}");
    Ok(())
}

#[test]
fn device_mapper_fault_is_local_to_one_block_and_repairable() -> anyhow::Result<()> {
    let script = r#"
truncate -s 1M /tmp/disk
disk=$(losetup --find --show /tmp/disk)
dmsetup create test --table "0 2048 dust $disk 0 4096"
dmsetup mknodes test
dev=/dev/mapper/test
read_block() {
    dd if="$dev" of=/tmp/read bs=4096 count=1 skip="$1" iflag=direct status=none
}
dmsetup message test 0 addbadblock 1
read_block 1
dmsetup message test 0 enable
read_block 0
if read_block 1; then exit 1; fi
read_block 2
echo repaired >/tmp/data
truncate -s 4096 /tmp/data
dd if=/tmp/data of="$dev" bs=4096 count=1 seek=1 oflag=direct status=none
read_block 1
cmp /tmp/data /tmp/read
# Switch targets on the same disk without relying on wall clock timing.
dmsetup reload test --table "0 2048 delay $disk 0 10"
dmsetup resume test
read_block 1
cmp /tmp/data /tmp/read
dmsetup remove test
losetup -d "$disk"
"#;
    let output = runner()
        .arg(images::custom::debian_tools()?)
        .args(["--", "sh", "-euc", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    Ok(())
}

#[test]
fn loop_devices_are_created_on_demand_and_released_independently() -> anyhow::Result<()> {
    let script = r#"
dir=$(mktemp -d /tmp/loops.XXXXXX)
test -c /dev/loop-control
test -b /dev/loop0
test ! -e /dev/loop1
for i in 0 1 2 3 4 5 6 7 8; do
    disk=$dir/$i.img
    truncate -s 1M "$disk"
    device=$(losetup --find --show "$disk")
    test "$device" = "/dev/loop$i"
    test -b "$device"
    test "$(cat /sys/class/block/loop$i/loop/backing_file)" = "$disk"
    printf "value%s" "$i" | dd of="$device" status=none conv=fsync
done
for i in 0 1 2 3 4 5 6 7 8; do
    test "$(head -c 6 /dev/loop$i)" = "value$i"
    losetup -d "/dev/loop$i"
    test "$(head -c 6 "$dir/$i.img")" = "value$i"
    test ! -e "/sys/class/block/loop$i/loop/backing_file"
    rm "$dir/$i.img"
done
rmdir "$dir"
echo released
"#;
    let output = runner()
        .arg(images::custom::debian_tools()?)
        .args(["--", "sh", "-euc", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"released\n");
    Ok(())
}

#[test]
fn persistent_disk_releases_loop_backing_files_before_shutdown() -> anyhow::Result<()> {
    let image = images::custom::debian_tools()?;
    let dir = tempfile::tempdir()?;
    let disk = dir.path().join("upper.img");
    let output = runner()
        .args(["--disk", "128M", "--disk-file"])
        .arg(&disk)
        .arg(&image)
        .args([
            "sh",
            "-euc",
            r#"
truncate -s 16M /loop.img
losetup /dev/loop0 /loop.img
rm /loop.img
# Only the initramfs supervisor may use the shutdown interface. This
# includes denying a process that is PID 1 in its own PID namespace.
endpoint=/sys/class/misc/loop-control/detach
test -e "$endpoint"
if echo 0 > "$endpoint"; then exit 1; fi
unshare --pid --fork --mount-proc sh -ec '
    test "$$" = 1
    if echo 0 > "$1"; then exit 1; fi
' sh "$endpoint"
test -e /sys/block/loop0/loop
echo saved > /message
exit 23
"#,
        ])
        .output()?;
    assert_eq!(output.status.code(), Some(23), "{output:?}");

    // Inspect the saved filesystem before a remount can perform recovery.
    // Use the guest's e2fsck against a read-only share, even on macOS.
    let check = runner()
        .arg("--mount")
        .arg(format!("{}=/check", dir.path().display()))
        .arg(&image)
        .args(["e2fsck", "-fn", "/check/upper.img"])
        .output()?;
    assert!(check.status.success(), "{check:?}");
    let again = runner()
        .arg("--disk-file")
        .arg(disk)
        .arg(image)
        .args(["cat", "/message"])
        .output()?;
    assert!(again.status.success(), "{again:?}");
    assert_eq!(again.stdout, b"saved\n");
    Ok(())
}

#[test]
fn persistent_disk_rejects_an_unfinished_unmount() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let result = runner()
        .args(["--disk", "128M", "--disk-file"])
        .arg(dir.path().join("disk.img"))
        .arg(images::custom::debian_tools()?)
        .args([
            "sh",
            "-euc",
            r#"
truncate -s 16M /loop.img
losetup /dev/loop0 /loop.img
dmsetup create hold --table '0 32768 linear /dev/loop0 0'
echo attached
"#,
        ])
        .output()?;
    assert_eq!(result.stdout, b"attached\n", "{result:?}");
    assert_eq!(result.status.code(), Some(125), "{result:?}");
    assert!(String::from_utf8(result.stderr)?.contains("Guest disk is still in use"));
    Ok(())
}
