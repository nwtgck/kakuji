use super::{images, runner};

#[cfg(not(host_hvf))]
#[test]
fn unavailable_host_hvf_fails_before_image_resolution_or_outputs() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let events = dir.path().join("events");
    let disk = dir.path().join("disk");
    let output = runner()
        .args(["--host-hvf", "--event-log"])
        .arg(&events)
        .arg("--disk-file")
        .arg(&disk)
        .args(["--image", "--pull", "never", "missing-image"])
        .output()?;
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let error = String::from_utf8(output.stderr)?;
    assert!(
        error.contains("--host-hvf") && error.contains("macOS"),
        "{error}"
    );
    assert!(!events.exists());
    assert!(!disk.exists());
    Ok(())
}

#[test]
fn guest_kvm_is_opt_in() -> anyhow::Result<()> {
    let output = runner()
        .arg(images::registry::alpine()?)
        .args(["--", "test", "!", "-e", "/dev/kvm"])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    Ok(())
}

#[test]
fn minimal_devices_keeps_the_console_and_pty_on_both_software_boards() -> anyhow::Result<()> {
    let image = images::registry::python()?;
    let script = r#"
import os, pty, sys
assert os.path.exists('/dev/kvm') == bool(int(sys.argv[1]))
assert os.path.exists('/dev/tty0') and os.path.exists('/dev/console')
assert not any(os.path.exists(f'/dev/tty{i}') for i in range(1, 64))
assert not os.listdir('/sys/class/ieee80211')
assert not os.path.exists('/sys/class/net/wlan0')
assert not os.path.exists('/sys/class/net/wlan1')
master, slave = pty.openpty()
assert os.isatty(slave)
os.write(master, b'hello\n')
assert os.read(slave, 6) == b'hello\n'
"#;
    for (options, el2) in [(&["--no-host-hvf"][..], "0"), (&["--kvm"][..], "1")] {
        let output = runner()
            .args(["--minimal-devices", "--disk-fs", "tmpfs"])
            .args(options)
            .arg(&image)
            .args(["--", "python3", "-S", "-c", script, el2])
            .output()?;
        assert!(output.status.success(), "{options:?} {output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
    }
    Ok(())
}

#[test]
fn guest_kvm_runs_arm64_and_exits_for_mmio() -> anyhow::Result<()> {
    // Use Linux's arm64 KVM UAPI directly, without a guest compiler or KVM tools.
    let script = r#"
import ctypes, mmap, os, signal, struct
from fcntl import ioctl

kvm = os.open('/dev/kvm', os.O_RDWR)
assert ioctl(kvm, 0xae00) == 12  # KVM_GET_API_VERSION
vm = ioctl(kvm, 0xae01)          # KVM_CREATE_VM
ram = mmap.mmap(-1, 0x20000, flags=mmap.MAP_PRIVATE)
addr = ctypes.addressof(ctypes.c_char.from_buffer(ram))
base = 0x40000000
# Read the answer from MMIO, add seven, store in RAM, then write it to MMIO.
struct.pack_into('<7I', ram, 0,
    0xd2a20001,  # mov x1, #0x10000000
    0xb9400022,  # ldr w2, [x1]
    0x11001c42,  # add w2, w2, #7
    0xd2a80023,  # mov x3, #0x40010000
    0xb9000062,  # str w2, [x3]
    0xb9000422,  # str w2, [x1, #4]
    0x14000000)  # b .
ioctl(vm, 0x4020ae46, struct.pack('<IIQQQ', 0, 0, base, len(ram), addr))  # KVM_SET_USER_MEMORY_REGION
cpu = ioctl(vm, 0xae41)  # KVM_CREATE_VCPU
init = bytearray(32)
ioctl(vm, 0x8020aeaf, init)   # KVM_ARM_PREFERRED_TARGET
ioctl(cpu, 0x4020aeae, init)  # KVM_ARM_VCPU_INIT
pc = ctypes.c_uint64(base)
ioctl(cpu, 0x4010aeac, struct.pack('<QQ', 0x6030000000100040, ctypes.addressof(pc)))  # KVM_SET_ONE_REG

run = mmap.mmap(cpu, ioctl(kvm, 0xae04))  # KVM_GET_VCPU_MMAP_SIZE
signal.alarm(15)
for write in (0, 1):
    ioctl(cpu, 0xae80)  # KVM_RUN
    assert struct.unpack_from('<I', run, 8)[0] == 6  # KVM_EXIT_MMIO
    assert struct.unpack_from('<Q8xIB', run, 32) == (0x10000000 + 4*write, 4, write)
    if not write:
        struct.pack_into('<I', run, 40, 35)
assert struct.unpack_from('<I', run, 40)[0] == 42
assert struct.unpack_from('<I', ram, 0x10000)[0] == 42
"#;
    let output = runner()
        .args(["--kvm", "--memory", "256M"])
        .arg(images::registry::python()?)
        .args(["--", "python3", "-S", "-c", script])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    Ok(())
}

#[cfg(all(target_os = "linux", target_arch = "aarch64", not(debug_assertions)))]
#[test]
fn requested_host_kvm_fails_before_guest_setup_without_a_device() -> anyhow::Result<()> {
    // A normal guest gives the inner CLI a predictable host without /dev/kvm,
    // even on a runner with KVM hardware and permissions.
    let output = runner()
        .args(["--memory", "256M", "--mount"])
        .arg(format!("{}=/kakuji", super::KAKUJI_BIN))
        .arg(images::registry::python()?)
        .args([
            "--",
            "sh",
            "-ec",
            r#"
test ! -e /dev/kvm
status=0
/kakuji run --host-kvm --event-log /tmp/events --disk-file /tmp/disk \
    --image --pull never missing-image || status=$?
test "$status" = 125
test ! -e /tmp/events
test ! -e /tmp/disk
"#,
        ])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let error = String::from_utf8(output.stderr)?;
    assert!(
        error.contains("--host-kvm") && error.contains("/dev/kvm"),
        "{error}"
    );
    Ok(())
}

#[cfg(all(target_os = "linux", target_arch = "aarch64", not(debug_assertions)))]
#[test]
fn nested_kakuji_explicitly_uses_guest_kvm() -> anyhow::Result<()> {
    // The outer image provides glibc for the very same executable under test.
    let output = runner()
        .args(["--kvm", "--memory", "768M"])
        .arg("--mount")
        .arg(format!("{}=/kakuji", super::KAKUJI_BIN))
        .arg("--mount")
        .arg(format!(
            "{}=/inner.tar",
            images::registry::alpine()?.display()
        ))
        .arg(images::registry::python()?)
        .args([
            "--",
            "/kakuji",
            "run",
            "--host-kvm",
            "--event-log",
            "/dev/stderr",
            "--memory",
            "128M",
            "/inner.tar",
            "--",
            "sh",
            "-ec",
            "test ! -e /dev/kvm; echo $((6*7)); exit 37",
        ])
        .output()?;
    assert_eq!(output.status.code(), Some(37), "{output:?}");
    assert_eq!(output.stdout, b"42\n");
    let log = String::from_utf8(output.stderr)?;
    let event: serde_json::Value = serde_json::from_str(log.lines().next().unwrap_or_default())?;
    assert_eq!(event["event"], "host.sandbox");
    assert_eq!(event["cpu"], "kvm");
    Ok(())
}
